# Sealed batches, step 4: SDK batch clients and the command-line tool

**Amended on 2026-12-17 by [the first launch](sealed-batches-first-launch.md).**
Where the two disagree, that document is right until this text is corrected.

Status: the batch library is built, first in the Go, Python and JavaScript
SDKs and after them in the Java, Rust and Swift SDKs. The first launch left
deleting and partial results out, and no client offers them. The JavaScript
SDK has the X25519 suite alone and no batch commands; what is said below
about its X-Wing suite and its commands is design. This document stands on
step 3 (`sealed-batches-step-3.md`), whose Appendix C fixes every byte a
client produces and checks, and on `sealed-batches.md` for the sealing key
and the custody list. `sealed-batches-rollout.md` says when it ships.

## What this step adds

A sealed batch is not something a customer can reasonably make by hand: it
takes an attestation check, a signature check of the custody list, two HPKE
suites, canonical bytes and four signature checks on the way back. This
step makes all of that one call.

1. **A batch client in the Go, Python and JavaScript SDKs**
   (`trusted-router-go`, `trusted-router-py`, `trusted-router-js`). It
   creates, reads, waits for and deletes batches, managed and Pool. It
   seals by default.
2. **A `batch` command in the `trustedrouter` tool** that the Python and
   JavaScript SDKs already install, and the same command in Go, for people
   who use plain HTTP or a language without an SDK.
3. **One set of test vectors**, made by the gateway repository and run by
   every SDK, so that the clients and the gateway cannot drift apart
   unnoticed.

The Java, Rust and Swift SDKs follow the same document after those three,
with the library's calls and without the command. Nothing in the gateway
changes in this step.

## Rules for a client

1. **Sealed unless told otherwise.** `create` seals. An unsealed batch has
   to be asked for by name, and the SDK's documentation says what the
   difference is in the words of step 3, "What a batch says about itself".
2. **No check is optional and none is skipped quietly.** A client that
   cannot make a check (no verifier for the custody list in this build, a
   clock it does not trust) refuses to seal and says why. There is no
   switch that turns a check off; there is a separate, plainly named
   unsealed call.
3. **The result key's private half never leaves the customer's machine.**
   It is not sent, not logged, not put into an error, and not kept by the
   SDK anywhere but in the sealed job file the caller chose.
4. **The sealed job file is the job.** It holds what names the batch and
   what its answers are checked with. Fetching them also takes the owner's
   API key, and opening them the result key: its seed is in the file, or
   the file names a key that the caller keeps elsewhere. Nothing on our
   side can replace the file. The SDK writes it, and the sealed body beside
   it, before it sends the create, and tells the caller where they are.
5. **Never seal twice by itself.** A create whose outcome is not known is
   sent again byte for byte, from the stored body. An answer over TLS is
   not evidence: whoever has the gateway's TLS key can make any status
   code. And no answer, the epoch's signed refusal included, tells a
   client that a batch does not exist (step 3, "What an answer proves").
   So the SDK never seals the same requests a second time on its own. It
   does so on the caller's explicit word only, and says that there may
   then be two batches.
6. **Everything that comes back is checked before it is shown.** The
   receipt, the summary, every answer. An answer that does not verify is
   an error, never a result.
7. **The same bytes everywhere.** Each SDK passes the shared vectors for
   the operations and suites that it has, and writes the same bytes for
   the same job file ("The file's bytes", below). One SDK can open the
   answers of a batch that another one sealed, from its job file, if it has
   the suite of the result key, and the key itself where the caller keeps
   it outside of the file. "Suites" says what it can do without.

## The calls

The names below are the Python SDK's; Go and JavaScript have the same
calls in their own style (`client.Batches.Create(ctx, ...)`,
`client.batches.create({...})`).

    job = client.batches.create(
        endpoint="/v1/chat/completions",
        model="...",
        requests=[{"custom_id": "a", "body": {...}}, ...],
        job_file="orders-2026-12.sealed.json",     # where the job is kept
        pool=None,                                  # or the Pool terms
    )
    job.id                      # "batch_..."
    status = job.refresh()      # status and counts; verified where it can be
    job.wait(timeout=...)       # polls until the job has ended
    for result in job.results():    # verified and opened, in request order
        result.custom_id, result.response, result.error
    job.delete()                # removes the answers from our storage

    job = client.batches.open("orders-2026-12.sealed.json")   # later, elsewhere

| Call | What it does |
| --- | --- |
| `create` | Gets and checks the sealing key, makes the result key, builds the header, seals, **writes the job file and the sealed body**, sends the create, checks the receipt ("What the client does when the gateway says no"), marks the job file as accepted and removes the stored body. Returns the job |
| `open` | Loads a job file. No network |
| `refresh` | Reads the job with the two headers of step 3. For a job that is running it returns the status and counts as they come: they are not signed, and are shown as unchecked. It checks the receipt in the answer ("What the client does when the gateway says no") if the job file holds none yet; one that does not verify is reported, not raised. The job counts as ended only from a summary that verifies; a summary that fails check 1 is an error |
| `wait` | `refresh` until the job has ended, pausing between reads for the longer of its own pause and the `Retry-After` the server sends. Verified acceptance evidence for this job (such as transitioning to `accepted` and removing its body file) persists to the job file immediately, including when `wait` times out. For a job with `replaces`, see "Sealing again" |
| `results` | Reads the finished job, checks the summary and every answer as step 3 says under "What the client checks", opens each answer and yields it. Nothing is yielded before the whole set has passed checks 1 to 3; an answer that then fails to open ends the iteration with an error |
| `partial_results` | For a job that was given up before it ended: one read with `partial=1` (step 3, "A lost key and a sealed job"), which answers `200` with `{"id":..,"sealed":true,"partial":true,"results":[..]}` and no `final`, where a plain read of the job answers `410 sealing_key_lost` with `"partial":true`. It yields verified answers marked as partial and reports rejected entries ("Partial results") |
| `delete` | Deletes a finished job's answers on our side. The job file stays |
| `create_unsealed` | An unsealed batch, as today's API has it. No job file. Its results come back as today's `results` do |

One read returns every answer of a job, and `results` holds that read
whole while it checks the set; it opens and yields one answer at a time.
Bounding that memory needs a read that streams or pages, which step 3 does
not have.

**Partial results.** `partial_results` checks every entry returned in
`results` in order. Each entry that fails parsing, verification, or
opening is reported with only its original 0-based position in `results`
and a stable reason. Avoid echoing untrusted item indexes or Pool run
text from rejected entries. For a Pool job, distinct valid runs for the
same item index suffice once, producing one output and no error for the
additional valid runs. Invalid entries are still checked and reported
with their position and reason even after a valid run for that index has
already been accepted. Any verified answer marks the job file `accepted`.

**Large inputs.** `create` takes an iterable of requests and seals them one
after another, so the caller does not need them all in memory twice. The
10 MiB full HTTP create-body limit holds (roughly 7.5 MiB of requests
before base64 minus overhead). The SDK enforces this cap on the complete
serialized wire bytes, including the JSON envelope, `seal` block,
optional `pool` block, base64 ciphertexts, and item framing. It stops
with a clear error before sending an oversized body and reports how many
requests fit in that complete envelope.

## The sealed job file

One JSON file. On Linux and macOS it and the body file beside it are
written with permissions that let only their owner read them. Windows keeps
no such mode: there both take the permissions of their folder, so it has to
be a folder that only their owner can read, and the SDK's documentation
says so.

    {"v":1,
     "batch_id":"batch_..","endpoint":"..","model":"..","count":2,
     "header":"<base64>","enc":"<base64>",
     "result_key":{"suite":"..","public_key":"<base64>",
                   "private_seed":"<base64 of 32 bytes>"},
     "epoch":{"id":"<32 hex>","result_signing_key":"<base64>",
              "seal_not_after":..,"open_not_after":..},
     "key_evidence":{"document":"<base64>","att":"..",
                     "custody_list":"<base64>","custody_bundle":"<base64>"},
     "state":"sealed" | "accepted" | "refused",
     "body":"orders-2026-12.sealed.body",
     "receipt":"<base64>", "refusal":"<base64>",
     "replaces":{"batch_id":"batch_..","header":"<base64>","enc":"<base64>",
                 "epoch":{"id":"<32 hex>","result_signing_key":"<base64>"},
                 "job_file":"orders-2026-12.sealed.json"},
     "custom_ids":["a","b"]}

- `header`, `enc` and the result key are what step 3 calls the sealed job
  file. Without them the answers cannot be fetched or read.
- `key_evidence` is what the client verified before it sealed: the key
  document with its attestation token, and the custody list with its
  bundle. It is kept so that the customer can show later what they relied
  on, and so that a second party can repeat the check.
- `custom_ids` lets the caller match answers to requests without opening
  them. It is the one piece of request content in the file, and the caller
  can leave it out.
- `receipt` is the base64 of the receipt's 64 bytes. `refusal` is the
  base64 of the signed refusal's bytes in its one spelling (step 3,
  Appendix C), which the client writes from the `refusal` of the `409`
  body and checks.
- `state` is `sealed` from the moment the file is written. It becomes
  `accepted` once a receipt, final summary, or answer has verified
  ("What the client does when the gateway says no"). It becomes `refused`
  once a signed refusal has verified and a read of the batch by its id
  has found none of those. `refused` means that an instance that holds
  the key refused the body. It is not the last word: a later `refresh`
  that finds the batch makes the job `accepted`.
- `replaces` is in a job file that was made by sealing the requests of
  another job again ("What the client does when the gateway says no").
  It holds, copied from the file of the job it replaces: the id, the
  header and the `enc`, which is what a read of that job needs; that
  job's epoch id and `result_signing_key`, which is what checking the
  read's answer needs; and the name of that job's file as the caller
  gave it. It holds nothing of that job's result key.
- `body` names a second file beside the job file, named as the job file
  with `.body` in place of `.json` (`.body` added to a name that does not
  end in `.json`): **the exact bytes of the create's body**, as sealed.
  The sealing cannot be repeated (the sender's side of the HPKE context is
  gone when sealing ends, by design), so sending the same body again means
  sending these bytes. The SDK writes the body file and then the job file,
  each to a temporary name that it renames, before the first byte goes to
  the gateway. It removes the body file when the state becomes `accepted`.
  A job file that says `sealed` is safe to pass to `create` again in any
  later process: the SDK sends the stored body. Before it sends it, the SDK
  checks that the body is this job's: the body's `seal` block, endpoint and
  model, with the owner (the hash of the key it sends), rebuild the job
  file's `header` and `enc`. A body that does not is not sent, and the SDK
  says so. If the body file is gone while the state is `sealed`, the SDK
  cannot send again and says so; it reads the batch by its id instead. A
  read that finds the batch tells that it was accepted. A read that finds
  nothing tells nothing.
- The body file holds ciphertext only, up to 10 MiB of serialized create
  body. It needs no more care than the network gets.
- The file does not hold the requests, the API key, or anything of an
  answer.
- `body` is present while the state is `sealed` or `refused`, `refusal`
  while it is `refused`, and `receipt` once a receipt has verified;
  `replaces` and `custom_ids` are there when they apply. A member that does
  not apply is absent, never `null`.

**The file's bytes.** Every writer spells the file the same way, so that
two SDKs write the same bytes for the same job: compact JSON with no white
space, the members in the order shown above, a member that is absent left
out, and ASCII only. `"` and `\` are written `\"` and `\\`, U+0008,
U+0009, U+000A, U+000C and U+000D as `\b`, `\t`, `\n`, `\f` and `\r`, and
every other character outside U+0020 to U+007E as `\u` and four
lower-case hex digits (a character above U+FFFF as its two surrogates),
which is what Python's `json.dumps` writes with `ensure_ascii`. No other
character is escaped: `&`, `<` and `>` stay as they are. A Go writer turns
off `encoding/json`'s HTML escaping (`SetEscapeHTML(false)`) and escapes
the characters above U+007E itself, which `encoding/json` writes as UTF-8.
This holds for texts that are well-formed Unicode. A caller could give half
of a surrogate pair in a custom id or in the name of a key kept elsewhere;
some languages keep it, others read it as U+FFFD, and then write that.
A reader takes the file in any JSON spelling, as the SDK's stock parser
reads it: of a member given twice the last counts, as in the gateway's
answers, and the checks below catch a last value that does not fit. It
refuses a file with an unknown or a missing member, or a member of another
form (`null` among them, and a result key with both `private_seed` and
`external`). It then checks that the parts agree: `v` is 1; the batch id is
the hash of `header` and `enc`; `endpoint`, `model` and `count` are the
header's; `result_key` is the header's result key, and `private_seed` gives
`public_key`; the epoch is one that `key_evidence`'s document names, with
the same result-signing key and times, and the header's sealing key is
one of its keys; the state agrees with `body`, `receipt` and `refusal`, and
a receipt or a refusal verifies ("What the client does when the gateway
says no"); `custom_ids` holds `count` ids; and
`replaces` names a batch whose id is the hash of its own `header` and
`enc`, not this one. `v` is how a later format is told apart: a file of
another `v` is refused (as newer when higher), never read as this one. A
file that the SDK cannot check here, such as one with an X-Wing seed
where the SDK has no ML-KEM-768 to derive the key pair, is refused for
every call, `refresh` and `delete` included.

**The result key in the file.** `private_seed` is 32 random bytes, and
the key pair is what the suite's `DeriveKeyPair` makes of them, the way
step 1 derives an epoch's key pairs: RFC 9180, section 7.1.3, for X25519;
for X-Wing, draft-ietf-hpke-pq's `DeriveKeyPair` as Go 1.26's
`crypto/hpke` implements it, which is a SHAKE256 `LabeledDerive` with the
suite id `KEM` 0x647a and the label `DeriveKeyPair` to 32 bytes, then
X-Wing's expansion of that private key (not the X-Wing draft's own
`SHAKE256(ikm, 32)`). So one form serves both suites and every language,
and no library's own private-key encoding is in the file. A reader
derives the pair from the seed and refuses the file if the public key it
gets is not the stored `public_key`. The vectors hold a job file for each
suite with its seed, public key and one opened answer.

The seed is in this file in the clear. It is as secret as the answers.
The SDK says so where the file is made, never prints it, and leaves it to
the caller to put the file where their secrets live.

A caller can instead hand in a result key whose private half is kept
elsewhere, for instance in a hardware key store that the language's
crypto library can use. Then `result_key` is
`{"suite":"..","public_key":"..","external":"<a name the caller chose>"}`,
with no `private_seed`, and the SDK asks the caller's key for each
opening. A file has exactly one of `private_seed` and `external`.

## Getting and checking the sealing key

`create` makes every check below for every batch. An SDK may keep the
costly parts of a check it has made (the token's signature, the bundle's
verification) for 30 minutes, keyed by the exact bytes they were made
on. It never keeps a conclusion that time can change: for every seal it
looks again at the token's time window, the list's expiry and its
`issued_at` against the client's clock, the newest list the client has
accepted (a kept document that names an older list than that is dropped),
and the epoch's seal window with its minute to spare. A kept result is
dropped at the earliest of the token's expiry, the list's expiry and the
30 minutes.

| Step | What | With what |
| --- | --- | --- |
| 1 | `GET /sealing-key` from the API host, and the answer's form: at most 1 MiB, exactly `document`, `att` and `att_kind`, and `att_kind` `gcp-cs-jwt` | the SDK's own transport |
| 2 | The attestation token: signature, issuer, the audience `trustedrouter-sealing-key-v1`, the time window, the production Confidential Space claims | the SDK's existing verifier for attestation tokens, with this audience and the claim rules of `sealed-batches.md`, "Verifying" |
| 3 | The token's single nonce is the binding of the exact document bytes, and the document is in its form (step 1, "Publishing the key") | SHA-256 over Appendix A's canonical bytes |
| 4 | A custody list from either of the two trust hosts, whose Sigstore bundle verifies for the compiled signer identity and issuer, in the accepted bundle format (a Sigstore bundle that carries a signing certificate, not a bare public key, nor the old cosign format); not expired; its `issued_at` not more than 5 minutes ahead of the client's clock or of the log's time for its signature; at least as new as the one the document names, and the same bytes if it is the same `issued_at` | a Sigstore verifier (below) |
| 5 | The token's image digest is in that list | |
| 6 | The preferred epoch is inside its seal window by the client's clock, with a minute to spare: `now + 60 < seal_not_after` | |

These six numbers are the contract: a refusal names its check by them, and
the vectors (`sealing-document.json`) carry them, with a case for each
rule that breaks only that rule and the seal window's minute at its
boundary.

The reference check (`tools/sealing_key_check.py`) uses these numbers in
its documentation and reports reason codes. Its CLI verifies the supplied
custody list and bundle with cosign before querying instances. It checks
the nonce before list freshness and parses the bound document afterward.
For check 6 it reports `now < seal_not_after` for each advertised epoch.
The monitor flags expired windows. The extra minute applies when sealing.

The fetches of check 4 (the custody list from the trust hosts, and the key
set for the token) take no CA certificates and no proxy from the
environment: the transport the SDK uses for them ignores it (in Python,
httpx's `trust_env=False`). The SDK asks both `https://trust.trustedrouter.com`
and `https://trust.quill.lorehex.co` for the custody list and its bundle.
The second host is a mirror for availability only. The SDK checks each
list against its own bundle and uses a list only if it passes every rule
of check 4. Neither host can vouch for a list.

The client then knows what `sealed-batches.md` says a client knows: when
the token was minted, an enclave running an image named in an unexpired
list from the release pipeline held the private half.

**The signer identity, the issuer, the trust hosts and the token rules are
compiled into the SDK.** They are not options. The token rules are the
production ids that `sealed-batches.md` gives under "Verifying" and the
reference check compiles in: the issuer, the project number and the
service account. The Key document vectors carry these rules and the
custody list's signer identity (`policy`), and a test holds them to the
reference check's, so that a change to one that is not made to the other
fails. A build of the SDK that is pointed at another API host (a test
stand, a private deployment) has to be given all of them together, by a
call whose name says that it leaves production's trust.

**The Sigstore verifier.** Five of the SDKs use the Sigstore project's
library for their language (`sigstore-go`, `sigstore-python`,
`sigstore-js`, `sigstore-java`, `sigstore-rust`). These libraries are
heavy, so they are not dependencies of the SDK's core:

| SDK | Sealed batches come with |
| --- | --- |
| Python | the extra `trustedrouter[sealed]`, beside today's `[attestation]` |
| JavaScript | an optional peer dependency that the batch client loads when `create` seals |
| Go | The Sigstore verifier lives in its own module (`trusted-router-go/sealed`). The protocol code can use a `//go:build go1.26` constraint in the main module, which keeps its lower Go version and its short dependency list. |
| Java | an optional dependency (`dev.sigstore:sigstore-java`) that the application adds to its own build. Only the internal class `SigstoreLibrary` uses it, with the class nested in it. A fresh `create` loads `SigstoreLibrary` by name before it asks for the sealing key |
| Rust | the Cargo feature `sealed-batches`, which is off by default |
| Swift | the SDK itself, with nothing to add (below) |

A client without the verifier refuses to seal (rule 2) and says which
package or feature is missing. Opening a job, reading its answers and
sending a stored create again need no Sigstore verifier. Two platforms are
left out for other reasons. Swift's sealed calls need Apple's CryptoKit, so
none of them works on Linux. Java's fresh `create` needs the list of
certificate authorities where the Java runtime keeps it, and Android has
none there.

**Swift's own verifier.** The Swift SDK uses no Sigstore library. It
verifies the bundle itself, with CryptoKit's hashes and signatures. It
takes one form and refuses every other, also one that another SDK's library
would verify. So `custody-list-gcp.yml` has to go on publishing this form
while a supported version needs it:

- a bundle of version 0.3 with one signature over the list's SHA-256 and
  one signing certificate, which has a P-256 key and carries exactly one
  timestamp of a certificate log;
- one entry of the kind `hashedrekord` 0.0.1 in the first version of
  Sigstore's transparency log. In it are the log's signed promise, whose
  time is the log time of check 4, and the proof that the entry is in the
  tree of a head that this log signed and nobody else;
- P-256 keys of both logs;
- no timestamp of a timestamp authority.

It checks the promise, the proof and the head, that the entry records this
certificate, signature and digest, the certificate's path to an authority
of Sigstore's trust root at the log time, the certificate log's timestamp
in it, the signature over the list, and then the signer and the issuer.
Sigstore's trust root and the root metadata of Sigstore's update repository
ship with the SDK, and a release has to bring the newest of both. The SDK
updates the trust root itself. Each update starts from the shipped
metadata, not from the update before it. It checks the signatures and the
version of each newer root, the expiry of the last one and of the other
metadata, and the length and the hash of the file. When an update fails,
the root that was verified last stays in use, or the shipped one before the
first success.

**A change of what the workflow publishes** has to wait for everybody who
reads it. Before cosign, its signing options or the log's version change, a
bundle from the new workflow is checked against the gateway and every
supported SDK. The gateway takes the new form first (`sealed-batches.md`,
"Verification"). Then every SDK that refuses it gets a release: Swift's for
any other form, and the others too where something is missing that they ask
for themselves, such as the log's signed promise. A release does not change
what is installed already. So until no supported version needs the old
form, a current list has to come with it at the address where those
versions fetch it.

**The trust root of Sigstore** changes over time. The SDK ships the root
it was released with and lets the library refresh it in the way that
library does. A client that cannot verify because its root is too old says
exactly that; it does not fall back to an unverified list.
Java's library brings the start of Sigstore's update chain and no finished
root, so the Java SDK refuses to seal until a first update has succeeded.

**The API key.** A client sends the key as the bearer value and hashes
exactly what it sends into the header's owner. It never trims the key, and
refuses one that holds white space or any character outside U+0021 to
U+007E rather than change it.

**A client that keeps state** remembers the newest `issued_at` it has
accepted (beside its job files, or where the caller says) and never goes
back to an older list. One that keeps none still makes every check above.

## Suites

| | X25519 suite | X-Wing suite |
| --- | --- | --- |
| Gateway | opens both, seals answers to both | |
| Go (1.26, `crypto/hpke`) | yes | yes |
| Python (`cryptography`) | yes | where `cryptography` has ML-KEM-768; else not offered |
| JavaScript (Node 20 and later) | yes | where the runtime has ML-KEM-768, and SHAKE256 and SHA3-256, which X-Wing also needs: Node's `crypto` has both, WebCrypto neither; else not offered |
| Java, Rust, Swift | yes | not offered. A job file that holds an X-Wing seed is refused when it is opened, since the seed cannot be checked. A job whose X-Wing key is kept elsewhere can be followed and verified, but its answers are not opened |

- An SDK uses X-Wing for the create and for the result key where it has
  it, and X25519 otherwise. It says which it used in the job file.
- Every SDK whose library's HPKE cannot seal the create carries RFC
  9180's base mode, its key schedule and its context (the nonce of each
  message from its sequence number, the additional data), for each suite
  that it has, on top of its library's KEM and AEAD, checked against RFC
  9180's vectors, draft-ietf-hpke-pq's and ours; the Go SDK carries it in
  its tests (below).
  A library's own HPKE may limit the length of `info` or seal single
  messages only; the create stays one context with many messages, and
  `info` stays as step 3's Appendix C makes it.
- An SDK takes every primitive (X25519, ML-KEM-768, SHAKE256, SHA3-256,
  HKDF-SHA-256, AES-256-GCM) from its language's standard or maintained
  crypto library, and never carries a KEM of its own. Composing X-Wing
  from the library's ML-KEM-768 and X25519 is not a KEM of its own, and
  is allowed: `DeriveKeyPair` (as under "The result key in the file"),
  the SHAKE256 expansion of the private key and the SHA3-256 combiner,
  checked against draft-ietf-hpke-pq's vectors and ours.
- Go's `crypto/hpke` has both suites and neither limit, so the Go SDK
  seals and opens with it, as the gateway does. The key schedule it
  carries is for its tests, which seal with given randomness through
  `crypto/mlkem/mlkemtest.Encapsulate768` and `crypto/ecdh`, as the
  gateway's tests do (step 3, "Tests for step 3").
- The suite of the create and the suite of the result key are
  independent. A client that can only do X25519 loses the protection
  against a later quantum computer for that batch, and nothing else. The
  SDK's documentation says so in one sentence, and the tool prints the
  suite.

## What the client does when the gateway says no

At the SDK level, an API receipt (`seal` object) or signed refusal
(`refusal` object) verifies only when its `epoch` label matches the saved
`epoch.id` byte-for-byte and its signature verifies with the saved
`epoch.result_signing_key`. A matching label with a missing or invalid
signature is never proof. A valid signature with a wrong `epoch` label
fails verification.

A create has three outcomes for the client, and only the first is
certain:

- **accepted**: the client holds a receipt, final summary, or answer that
  verifies for this batch;
- **refused by a holder of the key**: the client holds a signed refusal
  that verifies. One instance refused the body. Whether the batch exists
  all the same is not known from that (step 3, "What an answer proves");
- **uncertain**: anything else, including a receipt or refusal with a
  wrong `epoch` label or a matching label with a missing or invalid
  signature. The batch may exist and may be running.

| Answer to a create | The client |
| --- | --- |
| `202` or `200` with a receipt that verifies, from the instance's own check or handed on from storage | **accepted** |
| `409 sealing_key_expired` with a signed refusal that verifies | **refused by a holder of the key**. It reads the batch by its id once: a receipt, a summary or an answer that verifies makes the job accepted after all. If the read finds none, it stops sending, marks the job file `refused`, and reports the reason, and that the batch may exist all the same if an earlier attempt got through. It does not seal again by itself |
| `409 sealing_key_expired` without a refusal that verifies | uncertain. The refusal could not be checked, so it says nothing; it sends the same body again |
| No answer, a `5xx`, a broken connection | uncertain. It sends the same body again, with pauses, for up to the time the caller allows. The batch id is the same, so this is safe |
| `409 sealing_key_unknown` | uncertain. It sends the same body again: another instance may hold the key |
| `503 sealing_key_unavailable` | uncertain. It waits as `Retry-After` says and sends the same body again |
| `202` or `200` without a receipt that verifies | uncertain. It sends the same body again; an instance that holds the key answers with the receipt |
| `400 sealed_request_rejected` | It checks the detail's signature and opens it. If both hold, it reports the request's position, the rule and the text, and stops: the caller's own requests are wrong. If not, it reports that the gateway's answer could not be checked. Either way it does not seal again by itself |
| `400 sealed_request_invalid`, any other `400` | uncertain in principle, since the answer is not signed. It reports the answer and stops. It does not seal again by itself |
| `410 batch_deleted`, `410 sealing_key_lost` | reports it. For a lost key it offers `partial_results` |
| `401`, `403`, `404`, `413` | stops and reports it. The job file stays `sealed` with its body, and `create(job_file=...)` can send the same bytes later, once the cause is put right |
| `409 batch_id_conflict` | stops and reports it: a job under this id carries another header, which does not happen by accident |
| `429` | uncertain. It sends the same body again after the longer of its own pause and `Retry-After` |

**A create that stays uncertain** when the caller's time is up, or that
was refused, is returned as that: the job file says `sealed` or
`refused`, the body file is kept, and the SDK says in plain words that
the batch may exist. From there the caller can run `create` on the job
file again (the same bytes), `refresh` it, or seal the requests again as a
new job that names the first: `create(job_file=NEW, requests=...,
replaces=OLD)` (`--replaces OLD` in the tool), knowing that a second batch
may then run and be charged beside the first. A `replaces` that names a job
file in state `accepted` is refused: that batch exists. After the
epoch's `seal_not_after` has passed by more than two minutes, no new
attempt passes the epoch's check at an instance that keeps to step 3. An
attempt that passed it before can still write its record afterwards, and
with that write the batch is accepted. So a batch can be accepted later
than the cutoff, and only something that the epoch signed for it tells.

**Sealing again** is a new create in every respect: the key document is
got and checked again, and there is a new `enc`, so a new batch id, a
new job file and a new body file. The new job file names the job it
replaces (`replaces`). From then on `refresh` and `wait` of the new job
also read the replaced batch by its id, with its header and `enc`, and
check what comes back against `replaces.epoch.id` and
`replaces.epoch.result_signing_key` (applying the same receipt, summary,
and answer verification rules). No key is taken from the answer itself,
and a matching label with a missing or invalid signature is never proof.
If one of the three verifies, the first batch was accepted after all. On
the same open handle, `refresh` and `wait` retain that first verified
evidence about the replaced batch across later empty reads, errors, and
timeout and report it to the caller. The SDK keeps the old job file
unchanged, adds no new v1 job-file fields, and does not require this
history to persist across process restarts. The SDK reports that, names both
job files (the first by the name in `replaces`), and reports the new job
by its own state, which only its own evidence changes: it says that both
batches were accepted only when it holds evidence for both. It does
nothing more by itself: which of the two the caller keeps, and whether
they delete the other's answers, is theirs to decide. The first job's
file stays as it is, under its own name: it alone opens that batch's
answers. If it has been moved or lost since, the SDK still reports that
the first batch was accepted, and says that it cannot find the file.

| Answer to a read or a delete | The client |
| --- | --- |
| `503 batch_format_newer`, `503 sealing_key_unavailable` | waits and reads again; another instance answers better |
| `410 batch_expired` | reports that the answers' 7 days are over |
| `404` to a read, for a job file in state `accepted` | reports it as it is: the client holds proof that the batch was accepted, and the gateway says it has no such batch |
| `404` to a read, for a job file in state `sealed` or `refused` | uncertain still. A `404` is not signed and proves nothing |
| `404` to a delete | reports that nothing was deleted: the gateway does not delete batches at this time (step 3, `sealedDeleteMode`), or says it has no such batch |
| `409 batch_format_old` to a delete | reports that this batch is older than deleting and is removed by age |

Every wait is bounded by what the caller allows, and every give-up says
which answer it gave up on.

## The command-line tool

`trustedrouter batch` in each SDK that has a tool. The three behave the
same; the vectors include the tool's file formats.

    trustedrouter batch key                         # get and check the sealing key; print what was checked
    trustedrouter batch create requests.jsonl \
        --endpoint /v1/chat/completions --model ... \
        [--pool-max-price 50% --pool-finish-within 2d ...] \
        [--job orders.sealed.json] [--replaces old.sealed.json] [--dry-run] [--unsealed]
    trustedrouter batch status  orders.sealed.json
    trustedrouter batch wait    orders.sealed.json
    trustedrouter batch results orders.sealed.json [--out answers.jsonl] [--partial]
    trustedrouter batch delete  orders.sealed.json
    trustedrouter batch verify  orders.sealed.json saved-response.json    # offline
    trustedrouter batch inspect orders.sealed.json                        # what is in the file, without secrets

- `requests.jsonl` has one request on each line, `{"custom_id":..,
  "body":{..}}`, the item form of today's create. The plaintext of a
  request is its line's exact bytes, without the line ending (a line
  feed, or a carriage return and a line feed); the tool never writes a
  request again in its own spelling. The last line may have no line
  ending, and an empty last line is not a request.
- `create --dry-run`, `results` and `verify` each print one line of
  compact JSON on stdout, with the members in this order, so that the
  three tools print the same bytes: `create --dry-run` prints
  `{"dry_run":true,"batch_id":..,"count":..,"suite":..,"result_suite":..,"job_file":..,"body_file":..}`,
  `suite` being the create's and `result_suite` the result key's;
  non-partial `results` and `verify` keep their exact outputs:
  `{"verified":true,"batch_id":..,"status":..,"count":..}`
  (`results` adds `"written":..` after `count`) or `{"verified":false,"check":..}`,
  `check` being the number of step 3's check that refused, or `null` for a
  read that is not of step 3's form. `results --partial` never prints
  `"verified":true`. It prints
  `{"partial":true,"verified":false,"batch_id":..,"count":..,"written":..,"refused":[..]}`,
  where `refused` lists each rejected entry as
  `{"position":<0-based index in results>,"reason":..}` with no echoed
  item index or Pool run text ("Partial results"). Why an answer or entry
  refused goes to stderr, in words for a person; stderr is not part of
  what the tools agree on. The line's strings are spelled as the job file
  spells text ("The file's bytes"): ASCII, `"` and `\` and the characters
  outside U+0020 to U+007E escaped, and nothing else, so a name with `&`
  prints as it is.
- `create --dry-run` does everything `create` does up to the send: it
  checks the key, seals, and writes the job file (state `sealed`) and the
  body file. It sends nothing.
- `results` writes decrypted answers to a file and never to stdout. When
  `--out` is omitted, it writes to a default file beside the job file
  (replacing `.json` with `.answers.jsonl`, or `.partial.answers.jsonl`
  for `--partial`, and appending that suffix when the name does not end
  in `.json`). The default output file uses owner-only permissions and
  exclusive create-only publication (for example linking a private
  temporary file without replacing an existing destination, or opening
  with `O_EXCL` after verification) so it fails if the path exists and
  cannot overwrite another file even across concurrent writers. `--out`
  writes to the chosen path with owner-only permissions. It writes one
  line per answer, in request order:
  `{"custom_id":..,"response":{..},"error":null}`, followed by a line
  feed. Non-partial `results` writes nothing until the set has verified.
  `results --partial` writes only verified opened answers (writing
  distinct valid Pool runs for one index once), reports every rejected
  entry under "Partial results" in `"refused"` and on stderr, and exits
  `1` when `refused` is non-empty (`0` when `refused` is empty, still
  with `"partial":true,"verified":false`).
- `key` prints the image digest, the list's `issued_at`, the epochs and
  their windows, and each check with its result. It is the tool form of
  the reference check in the gateway repository, and has to agree with it.
- `verify` and `inspect` stay unchanged. `verify` repeats checks 1 to 3
  of step 3 on a saved response with nothing but the job file. `inspect`
  prints what is in the job file without secrets.
- The API key comes from the environment or the tool's existing
  configuration, never from the command line.
- Exit codes: 0 done; 1 refused by a check; 2 wrong usage; 3 the gateway
  said no and sending again would not help; 4 not finished in the time
  allowed.

## Test vectors

`testdata/sealed-batches/` in the gateway repository, made by the second
implementation that step 3's tests name, and copied into each SDK by a
script that fails when the copy is stale.

| Set | Holds |
| --- | --- |
| Header and id | inputs and the exact header bytes, header hash and batch id, for managed and Pool, both suites |
| Sealing | a fixed recipient key pair and fixed sender randomness, the requests, `enc` and every ciphertext |
| Receipt, refusal, detail | an epoch's signing key pair; a receipt that verifies, and ones that must not (another id, another header, another key, a wrong `epoch` label with a valid signature under the saved key expecting refusal as unverified, and a matching label with a missing or invalid signature expecting refusal as unverified); a stored receipt as an instance without the epoch hands it on, also with its members in another order; a signed refusal that verifies, with the body of its `409` (also with its members in another order) and the job file's `refusal`, and ones that must not (including a wrong `epoch` label with a valid signature under the saved key, expecting refusal as unverified); the 409 body, the handed-on answer and the `400` body as a client may receive them (not UTF-8, a byte order mark, a member name in another case or with an escape; for the `400` body another order, a member given twice and its size limit); the reply to a create at its 64 KiB and one byte over, a `200` with a `status` and one without (a stored receipt handed on, held to its 4 KiB), and the body of a `400` of another code at its 16,438 bytes and one byte over; a validation error's sealed detail with its plaintext, and the same detail under another batch, which must not verify |
| Answers | a result key pair, stored answers, the summary, a read of the finished job (also with its members in another order, and as a client may receive it: not UTF-8, a byte order mark, a member name in another case or with an escape, integers in another form); the whole set in another order, which is accepted; for each rule of "What the client checks" one set that breaks only that rule; run names at the bound of int64's range; and a read with `partial=1` covering rejected entries (including after a valid Pool run) and distinct valid Pool runs for one index ("Partial results") |
| Key document | `sealing-document.json`: a document, a token signed by a test issuer, a custody list with a bundle made against a test trust root; and one case for each rule of "Getting and checking the sealing key" that breaks only that rule, with the accepted cases at each boundary |
| Job file | `job-file.json`: for each suite, a job file in each state with its seed, the key pair derived from it, an answer that opens under it, a file with `external` and one with `replaces`; a file whose seed does not give its public key, which must be refused; a member given twice, whose last value counts; files that break one rule of the reader each; and for each the bytes every writer makes of it |
| Tool | `tool.json`: preserved input and output files for `create --dry-run` (also with job files whose names hold `&` and characters outside ASCII), non-partial `results` and `verify`, plus a `results --partial` case (refused entries with `position` and `reason` only, `"partial":true,"verified":false`, safe non-overwriting default output file) |

Sealing is random by nature. The vectors fix the randomness, so an SDK
needs a way to seal with given randomness **in its tests only**: an
internal entry point that the public API does not reach, pinned by a test
that the released package does not export it.

The vectors' conventions:

- Sender randomness is given as `ikm_e`, as the published HPKE vectors
  give it. For X25519 the ephemeral key pair is `DeriveKeyPair(ikm_e)`;
  for X-Wing, `ikm_e` is ML-KEM-768's encapsulation randomness `m` (32
  bytes) followed by the ephemeral X25519 private key (32 bytes).
- An X25519 private key is listed unclamped, the 32 bytes that
  `DeriveKeyPair` gives, as RFC 9180's vectors list them. Go's
  `crypto/hpke` returns it clamped from `Bytes()`; the public key is the
  same either way. An X-Wing private key is its 32 bytes, as
  `crypto/hpke` takes it and draft-ietf-hpke-pq's vectors list it.
- Each sealed message carries the KEM's output and the key schedule that
  sealed it: `enc`, the shared secret, the key, the base nonce and the
  exporter secret. An SDK that composes the key schedule itself checks
  each value on its own.
- An SDK whose library's ML-KEM-768 takes no given randomness cannot make
  an X-Wing `enc` from `ikm_e`. It checks the X-Wing create vectors from
  the receiving side: it decapsulates `enc` with the vector's private key,
  checks the X25519 half of `enc` against the ephemeral key that `ikm_e`
  gives, and then checks the key schedule and every ciphertext from that
  KEM output. Its own encapsulation it checks by a round trip. Its CI has
  a leg whose library has ML-KEM-768, so that these vectors run.
- `sealing-document.json` stands a test issuer and a test Sigstore in for
  Google's keys and the public Sigstore: an SDK's tests give its checks
  that trust, through a call whose name says that it leaves production's
  trust.

## What ships, and in what order

1. The vectors and the reference client, in the gateway repository, with
   step 3's reader.
2. The three SDKs' batch clients, unsealed calls included, released as a
   preview while the gateway's `sealedCreateMode` is still `off`. Until
   then the gateway answers a create that has a `seal` block as it
   answers an unknown field, and `create` reports that plainly: the
   gateway does not take sealed batches yet. The job file and body file it
   wrote can be removed only when that answer came to the first `POST` of
   a body sealed fresh, with no attempt before it unanswered; once any
   instance runs `accept`, an earlier attempt may have been accepted, and
   this no longer holds.
3. When `accept` is on: one batch from each SDK against production, sealed
   by one and read by another from its job file, before the preview label
   comes off (`sealed-batches-rollout.md`).
4. Java, Rust and Swift, from the same vectors. Before its first release
   with sealed batches, each exchanges batches with the Go, Python or
   JavaScript SDK in production, one in each direction and both with an
   X25519 result key: each side verifies the other's batch and opens its
   answers from the other's job file.

An SDK that is older than this step keeps working: it has no batch client,
and nothing else changes.

## Tests for step 4

- **Vectors**: every SDK accounts for every vector, in CI. It runs each
  case of the suites and the operations that it has. A case that it does
  not run, or not to its end, fails the build unless its tests name the
  case and the reason: it needs a suite, the command or another operation
  that this SDK does not have, or it is about the gateway alone. One more
  has a reason of its own: the accumulated ML-KEM-768 vector
  (`primitives/mlkem768-accumulated.json`) needs ML-KEM with given
  randomness and an expanded decapsulation key, so an SDK whose ML-KEM is
  its library's does not run it, and draft-ietf-hpke-pq's vector for
  ML-KEM-768 (KEM 0x0041, in `primitives/hpke-pq.json`) is its check of
  ML-KEM.
- **Across SDKs**: a batch sealed by each of the Go, Python and JavaScript
  SDKs is read by each other one from its job file, against a stand-in
  gateway made from the reference implementation. For Java, Rust and Swift
  the vectors' job files and item 4 above take the place of this test.
- **Each check alone**: for every step of "Getting and checking the
  sealing key" and every rule of "What the client checks", a case that
  breaks only that one is refused, and the refusal names the check.
- **No quiet way around**: without the verifier package `create` refuses;
  no option, environment variable or host setting makes it seal after a
  failed check; the unsealed call never writes a job file and never sends
  a `seal` block.
- **The private half**: a seed that the SDK made is in the job file and
  nowhere else. Of a key that the caller keeps elsewhere, the file has the
  suite, the public key and the name, and nothing more. No private half is
  in a log line, an error text or a request, at any log level.
- **Sending again**: at each point where a create can be interrupted, the
  process stopped and a new one started on the same job file, the bytes
  that go to the gateway are the stored body's; with the body file gone
  the SDK reads the id and does not seal. It never seals anew by itself:
  not after a signed refusal that verifies, and not after an unsigned
  `sealing_key_expired`, an unknown key, a `400` or a forged `202`, each of
  which a stand-in gateway with the TLS key and without the epoch
  produces in the test. With a stand-in that accepts a body on one
  instance and signs a refusal for it on another, the SDK ends with one
  batch, found by its id. A receipt handed on from storage that does not
  verify leaves the create uncertain. After sealing again on the caller's
  word (`replaces`), under another epoch than the first job's, a first
  batch that turns out to exist is reported by `refresh` of the new job in
  a later process that was given the new job file alone, checked with the
  first job's signing key from `replaces`. An answer that says the first
  batch exists and holds nothing that verifies under that key is not
  believed. When the first batch is found and the new one has no evidence
  of its own, the report says that the first was accepted and that the new
  one is uncertain, and the new job file's state does not change. A
  `replaces` that names an accepted job file is refused.
- **A validation error**: the detail is shown only when its signature
  verifies and it opens; a detail of another batch, a changed byte and a
  detail without one of its three members are each reported as an answer
  that could not be checked.
- **Kept checks**: a kept verification is not used past the token's
  expiry, the list's expiry or a newer accepted list, each tested with
  the clock moved between two seals.
- **Results, `wait` and create-body limit**: sealing enforces the 10 MiB
  full serialized wire body (including envelope, `seal`, `pool`, and item
  framing) and reports the exact fit count before sending. Receipts and
  refusals with a wrong `epoch` label or a matching label with a missing
  or invalid signature fail verification. Verified acceptance evidence
  for that job observed during `wait` persists to its job file even on
  timeout. For a job with `replaces`, `refresh` and `wait` on the same
  open handle retain the first verified evidence about the replaced batch
  across later empty reads, errors, and timeout and report it to the
  caller, keeping the old job file unchanged, adding no new v1 fields,
  and requiring no persistence of that history across process restarts.
  Nothing is yielded from a full set that fails a check, and partial sets
  come only from `partial_results`. In `partial_results`, rejected
  entries report only 0-based `position` and stable `reason` with no
  echoed untrusted index or Pool run text. Invalid entries are diagnosed
  even after a valid Pool run, and distinct valid Pool runs for one index
  produce one output with no false invalidity.
- **The tool**: the same inputs give the same files and exit codes in the
  three SDKs. `results` writes decrypted answers to a safe non-overwriting
  default file (safe across concurrent writers) and never to stdout.
  `results --partial` emits `"partial":true,"verified":false` with
  `refused` positions and reasons. `verify`, `inspect`, and non-partial
  `results` vector outputs are preserved.
- **The seal-with-given-randomness entry** is not reachable from the
  released package.

## Decisions this document takes

| Decision | Taken here | The other way |
| --- | --- | --- |
| Sealed by default | `create` seals; unsealed is a call of its own | One call with a flag; then one wrong default sends plaintext |
| The job file | a plain file that only its owner can read (on Windows whoever can read its folder), written with the sealed body before the create is sent | Keep it in memory and return it; then a stopped process loses the answers of a batch that was accepted |
| Sealing again | only on the caller's explicit word, `replaces=` naming the job it replaces, which the new job keeps looking for; never for a job already accepted | By itself after the epoch's signed refusal; a refusal is one instance's word, and whoever holds back an acceptance and passes a refusal on would make a client run and pay for a batch twice |
| The private half's form | a 32-byte seed for the suite's `DeriveKeyPair` | Each library's own key encoding; then a file written by one SDK does not open in another |
| Where the private half is | in the job file, or with the caller if they bring their own key | Wrap it under a passphrase by default; adds a prompt to every automated use |
| The verifier | an extra, a peer dependency, a module of its own | Part of the core; every user of the SDK then carries Sigstore |
| X-Wing | where the language's own crypto library has ML-KEM-768; the SDK composes X-Wing from it and X25519 | Carry an ML-KEM implementation in the SDK; we do not want to own one |
| The HPKE key schedule | carried, on its library's KEM and AEAD, by every SDK whose library's HPKE cannot seal the create; the Go SDK in its tests | A library's own HPKE alone; some limit `info` or seal single messages only, which would change the create |
| Preview before `accept` | the SDKs ship first and refuse clearly | Ship after; then the first sealed batch waits for three releases |
