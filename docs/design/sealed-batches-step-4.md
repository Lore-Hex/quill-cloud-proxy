# Sealed batches, step 4: SDK batch clients and the command-line tool

Status: design, not built. It stands on step 3
(`sealed-batches-step-3.md`), whose Appendix C fixes every byte a client
produces and checks, and on `sealed-batches.md` for the sealing key and
the custody list. `sealed-batches-rollout.md` says when it ships.

## What this step adds

No SDK has a batch client today. A sealed batch is not something a
customer can reasonably make by hand: it takes an attestation check, a
signature check of the custody list, two HPKE suites, canonical bytes and
four signature checks on the way back. This step makes all of that one
call.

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

The Java, Rust and Swift SDKs follow the same document later. Nothing in
the gateway changes in this step.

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
4. **The sealed job file is the job.** Everything needed to fetch, verify
   and open the answers is in it, and nothing on our side can replace it.
   The SDK writes it before it sends the create, and tells the caller
   where it is.
5. **Never seal twice to find out what happened.** A create whose reply
   was lost is sent again byte for byte. Only an answer that says the
   create was not accepted (`409 sealing_key_expired`, a `400`) lets the
   client seal the same requests again, which makes another batch.
6. **Everything that comes back is checked before it is shown.** The
   receipt, the summary, every answer. An answer that does not verify is
   an error, never a result.
7. **The same bytes everywhere.** The three SDKs pass the same vectors,
   and a batch sealed by one can be read by another from its job file.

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
| `create` | Gets and checks the sealing key, makes the result key, builds the header, seals, **writes the job file**, sends the create, checks the receipt, and marks the job file as accepted. Returns the job |
| `open` | Loads a job file. No network |
| `refresh` | Reads the job with the two headers of step 3. For a job that is running it returns the status and counts. For one that has ended it checks the summary |
| `wait` | `refresh` until the job has ended, with the pauses the server suggests |
| `results` | Reads the finished job, checks the summary and every answer as step 3 says under "What the client checks", opens each answer and yields it. Nothing is yielded before the whole set has passed checks 1 to 3; an answer that then fails to open ends the iteration with an error |
| `partial_results` | For a job that was given up before it ended: the answers that exist, each verified, and clearly not the whole job |
| `delete` | Deletes a finished job's answers on our side. The job file stays |
| `create_unsealed` | An unsealed batch, as today's API has it. No job file. Its results come back as today's `results` do |

`results` holds one answer in memory at a time unless the caller collects
them.

**Large inputs.** `create` takes an iterable of requests and seals them one
after another, so the caller does not need them all in memory twice. The
32 MiB limit of the create's body still holds: the SDK counts as it seals
and stops with a clear error before it sends a body the gateway would
refuse, and says how many requests fit.

## The sealed job file

One JSON file, written with permissions that let only its owner read it.

    {"v":1,
     "batch_id":"batch_..","endpoint":"..","model":"..","count":2,
     "header":"<base64>","enc":"<base64>",
     "result_key":{"suite":"..","public_key":"<base64>",
                   "private_key":"<base64>"},
     "epoch":{"id":"<32 hex>","result_signing_key":"<base64>",
              "seal_not_after":..,"open_not_after":..},
     "key_evidence":{"document":"<base64>","att":"..",
                     "custody_list":"<base64>","custody_bundle":"<base64>"},
     "state":"sealed" | "accepted",
     "receipt":"<base64>",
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
- `state` is `sealed` from the moment the file is written and `accepted`
  once the receipt has verified. A file that says `sealed` after a failed
  run is safe to pass to `create` again: the SDK sends the same body and
  does not seal anew.
- The file does not hold the requests, the API key, or anything of an
  answer.

The private half of the result key is in this file in the clear. It is as
secret as the answers. The SDK says so where the file is made, never
prints it, and leaves it to the caller to put the file where their secrets
live. A caller can also hand in a result key pair of their own, for
instance one whose private half is in a hardware key store that the
language's crypto library can use; then the file holds only the public
half and a note that the private half is elsewhere.

## Getting and checking the sealing key

`create` does this once for each batch, and an SDK may reuse a checked
document for other batches while the document is less than 30 minutes old
and its epoch is inside its seal window.

| Step | What | With what |
| --- | --- | --- |
| 1 | `GET /sealing-key` from the API host | the SDK's own transport |
| 2 | The attestation token: signature, issuer, the audience `trustedrouter-sealing-key-v1`, the time window, the production Confidential Space claims | the SDK's existing verifier for attestation tokens, with this audience and the claim rules of `sealed-batches.md`, "Verifying" |
| 3 | The token's single nonce is the binding of the exact document bytes | SHA-256 over Appendix A's canonical bytes |
| 4 | A custody list from the trust hosts, both asked, whose Sigstore bundle verifies for the compiled signer identity and issuer, in the accepted bundle format; not expired; its `issued_at` not more than 5 minutes ahead of the client's clock or of the log's time for its signature; at least as new as the one the document names, and the same bytes if it is the same `issued_at` | a Sigstore verifier (below) |
| 5 | The token's image digest is in that list | |
| 6 | The preferred epoch is inside its seal window by the client's clock, with a minute to spare | |

The client then knows what `sealed-batches.md` says a client knows: when
the token was minted, an enclave running an image named in an unexpired
list from the release pipeline held the private half.

**The signer identity, the issuer, the trust hosts and the token rules are
compiled into the SDK.** They are not options. A build of the SDK that is
pointed at another API host (a test stand, a private deployment) has to be
given all of them together, by a call whose name says that it leaves
production's trust.

**The Sigstore verifier.** Each language has a maintained Sigstore
library (`sigstore-go`, `sigstore-python`, `sigstore-js`). They are heavy,
so they are not dependencies of the SDK's core:

| SDK | Sealed batches come with |
| --- | --- |
| Python | the extra `trustedrouter[sealed]`, beside today's `[attestation]` |
| JavaScript | an optional peer dependency that the batch client loads when `create` seals |
| Go | a module of its own inside the repository (`trusted-router-go/sealed`), so that the main module keeps its lower Go version and its short dependency list |

A client without the verifier refuses to seal (rule 2) and says which
package is missing.

**The trust root of Sigstore** changes over time. The SDK ships the root
it was released with and lets the library refresh it in the way that
library does. A client that cannot verify because its root is too old says
exactly that; it does not fall back to an unverified list.

**A client that keeps state** remembers the newest `issued_at` it has
accepted (beside its job files, or where the caller says) and never goes
back to an older list. One that keeps none still makes every check above.

## Suites

| | X25519 suite | X-Wing suite |
| --- | --- | --- |
| Gateway | opens both, seals answers to both | |
| Go (1.26, `crypto/hpke`) | yes | yes |
| Python (`cryptography`) | yes | where the installed version has X-Wing as an HPKE KEM; else not offered |
| JavaScript (Node 20 and later, WebCrypto) | yes | where the runtime has ML-KEM-768; else not offered |

- An SDK uses X-Wing for the create and for the result key where it has
  it, and X25519 otherwise. It says which it used in the job file.
- An SDK implements a suite only on its language's standard or
  maintained crypto library. HPKE base mode itself is small: where the
  library has X25519, HKDF-SHA-256 and AES-256-GCM and no HPKE, the SDK
  carries RFC 9180's base mode for the X25519 suite, checked against the
  RFC's own vectors and ours. It never carries a KEM of its own.
- The suite of the create and the suite of the result key are
  independent. A client that can only do X25519 loses the protection
  against a later quantum computer for that batch, and nothing else. The
  SDK's documentation says so in one sentence, and the tool prints the
  suite.

## What the client does when the gateway says no

| Answer | The client |
| --- | --- |
| No answer, a `5xx`, a broken connection | sends the same body again, with pauses, for up to the time the caller allows. The batch id is the same, so this is safe |
| `409 sealing_key_unknown` | sends the same body again: another instance may hold the key. After a minute of this it gets the key document again; if the epoch is no longer in it, it treats the answer as `sealing_key_expired` |
| `409 sealing_key_expired` | gets and checks the key again, seals again (a new `enc`, so a new batch id and a new job file state) and sends that |
| `503 sealing_key_unavailable` | waits as `Retry-After` says and sends the same body again |
| `400 sealed_request_invalid`, any other `400` | stops and reports it. Sending again would not help |
| `202` without a receipt that verifies | does not treat the batch as accepted. It reads the job (`refresh`); a gateway that accepted it answers with the same receipt when the body is sent again |
| `410 batch_deleted`, `410 sealing_key_lost` | reports it. For a lost key it offers `partial_results` |
| `503 batch_format_newer`, `503 sealing_key_unavailable` on a read | waits and reads again; another instance answers better |

Every wait is bounded by what the caller allows, and every give-up says
which answer it gave up on.

## The command-line tool

`trustedrouter batch` in each SDK that has a tool. The three behave the
same; the vectors include the tool's file formats.

    trustedrouter batch key                         # get and check the sealing key; print what was checked
    trustedrouter batch create requests.jsonl \
        --endpoint /v1/chat/completions --model ... \
        [--pool-max-price 50% --pool-finish-within 2d ...] \
        [--job orders.sealed.json] [--unsealed]
    trustedrouter batch status  orders.sealed.json
    trustedrouter batch wait    orders.sealed.json
    trustedrouter batch results orders.sealed.json [--out answers.jsonl] [--partial]
    trustedrouter batch delete  orders.sealed.json
    trustedrouter batch verify  orders.sealed.json saved-response.json    # offline
    trustedrouter batch inspect orders.sealed.json                        # what is in the file, without secrets

- `requests.jsonl` has one request on each line, `{"custom_id":..,
  "body":{..}}`, the item form of today's create.
- `results` writes one line for each request, in request order:
  `{"custom_id":..,"response":{..},"error":null}`. It writes nothing
  until the set has verified (the same rule as the SDK call), unless
  `--partial` is given for a job that was given up.
- `key` prints the image digest, the list's `issued_at`, the epochs and
  their windows, and each check with its result. It is the tool form of
  the reference check in the gateway repository, and has to agree with it.
- `verify` repeats checks 1 to 3 of step 3 on a saved response with
  nothing but the job file. It is what a second party runs.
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
| Receipt | an epoch's signing key pair, a receipt that verifies, and ones that must not (another id, another header, another key) |
| Answers | a result key pair, stored answers, the summary; and for each rule of "What the client checks" one set that breaks only that rule |
| Key document | a document, a token signed by a test issuer, a custody list with a bundle made against a test trust root; and one case for each check of "Getting and checking the sealing key" that breaks only that check |
| Job file | a job file in each state, and what each tool command prints for it |
| Tool | input and output files for `create --dry-run`, `results` and `verify` |

Sealing is random by nature. The vectors fix the randomness, so an SDK
needs a way to seal with given randomness **in its tests only**: an
internal entry point that the public API does not reach, pinned by a test
that the released package does not export it.

## What ships, and in what order

1. The vectors and the reference client, in the gateway repository, with
   step 3's reader.
2. The three SDKs' batch clients, unsealed calls included, released as a
   preview while the gateway's `sealedCreateMode` is still `off`. Until
   then the gateway answers a create that has a `sealed` block as it
   answers an unknown field, and `create` reports that plainly: the
   gateway does not take sealed batches yet. The job file it wrote is
   harmless and can be removed.
3. When `accept` is on: one batch from each SDK against production, sealed
   by one and read by another from its job file, before the preview label
   comes off (`sealed-batches-rollout.md`).
4. Java, Rust and Swift, from the same vectors.

An SDK that is older than this step keeps working: it has no batch client,
and nothing else changes.

## Tests for step 4

- **Vectors**: every set, in every SDK, in CI. A vector that an SDK does
  not run fails the build.
- **Across SDKs**: a batch sealed by each SDK is read by each other one
  from its job file, against a stand-in gateway made from the reference
  implementation.
- **Each check alone**: for every step of "Getting and checking the
  sealing key" and every rule of "What the client checks", a case that
  breaks only that one is refused, and the refusal names the check.
- **No quiet way around**: without the verifier package `create` refuses;
  no option, environment variable or host setting makes it seal after a
  failed check; the unsealed call never writes a job file and never sends
  a `sealed` block.
- **The private half**: it is in the job file and nowhere else. It is in no
  log line, no error text, no request, at any log level.
- **Sending again**: at each point where a create can be interrupted, a
  second run with the same job file sends the same bytes; after
  `sealing_key_expired` it seals anew and says so.
- **Results**: nothing is yielded from a set that fails a check; a
  partial set is only ever returned by the call that is named for it.
- **The tool**: the same inputs give the same files and exit codes in the
  three SDKs.
- **The seal-with-given-randomness entry** is not reachable from the
  released package.

## Decisions this document takes

| Decision | Taken here | The other way |
| --- | --- | --- |
| Sealed by default | `create` seals; unsealed is a call of its own | One call with a flag; then one wrong default sends plaintext |
| The job file | a plain file that only its owner can read, written before the create is sent | Keep it in memory and return it; then a stopped process loses the answers of a batch that was accepted |
| The private half | in the job file, or with the caller if they bring their own key | Wrap it under a passphrase by default; adds a prompt to every automated use |
| The verifier | an extra, a peer dependency, a module of its own | Part of the core; every user of the SDK then carries Sigstore |
| X-Wing | where the language's own crypto library has it | Carry an ML-KEM implementation in the SDK; we do not want to own one |
| Preview before `accept` | the SDKs ship first and refuse clearly | Ship after; then the first sealed batch waits for three releases |
