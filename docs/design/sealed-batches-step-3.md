# Sealed batches, step 3: sealed requests and answers

**Amended on 2026-12-17 by [the first launch](sealed-batches-first-launch.md).**
Where the two disagree, that document is right until this text is corrected.

Status: design, not built. It stands on step 1 (key custody) and step 2
(storage), which `sealed-batches.md` specifies in full, and it replaces that
document's outline of step 3. Terms, the epoch, the custody list, format 3,
the manifest, the record envelope, the permission and the marker are used
here as they are defined there. `sealed-batches-rollout.md` says in which
order everything ships.

## What this step adds

1. **A sealed create.** The customer encrypts every request on their own
   machine to a key that exists only inside attested gateway enclaves. The
   gateway opens the requests in an enclave's memory, and nowhere else.
2. **Sealed answers.** Each answer is encrypted, inside the enclave, to a
   key that only the customer holds, and signed by the epoch. The enclave
   keeps nothing that opens a finished answer.
3. **A receipt.** The create's reply is signed by the epoch, so the client
   knows that a holder of the key it sealed to accepted exactly its batch.
4. **Finished answers that outlive the key.** Fetching and deleting the
   finished answers of a sealed job needs no epoch.
5. **An end to every job, and to its data.** A job has a hard end, fixed
   at create. Its input is deleted when it ends. Its answers are deleted 7
   days later, or earlier when the customer asks.

The API surface stays `POST /api/beta/batches` and
`GET /api/beta/batches/{id}`. One route is new:
`DELETE /api/beta/batches/{id}`. Unsealed creates stay accepted and work as
in step 2, with items 5 and the labels of "What a batch says about itself"
added.

Not in this step: SDK clients and the command-line tool (step 4; this
document fixes the bytes they produce), image and video batches (step 5),
a cancel route, a list route, and a stricter recipient rule.

## What a sealed job gives, and what it does not

It gives, with the qualification that `sealed-batches.md` makes under "What
can be claimed":

- The requests are readable only inside an enclave whose image is on a
  custody list that the client itself verified, from the moment they leave
  the customer's machine until the job has run. In storage they are under
  the held key.
- The answers are readable only by the holder of the result key, which the
  customer made and never sent. That holds from the moment the enclave has
  sealed an answer: nothing in our storage, and no later release of ours,
  opens it.
- The client can tell a real answer from a made-up one, and a complete set
  of answers from a partial one, without trusting storage or the network:
  every answer and the job's final state are signed by the epoch whose key
  the client verified.

It does not give:

- **Secrecy from a provider below the confidential level.** The enclave
  sends each request to a provider: to a confidential one, unless the
  request asks for a lower level in `provider.min_privacy`. (A sealed Pool
  job has the level `confidential` and no other.) A provider below that
  level can see the request, and so may the operator through its account
  with that provider.
- **Secrecy of the shape.** Counts, sizes, timing, the model or grade, the
  owner's key hash, token totals and the status stay visible ("What stays
  visible for a sealed job").
- **A result if the key is lost while the job runs.** A job whose epoch is
  lost before it ended is given up (step 2). The answers it had already
  sealed can still be fetched; the rest has to be submitted again.
- **Forward secrecy against the epoch.** Whoever held the epoch's seed
  while the job was accepted could open a copy of the create's ciphertext
  until the epoch's `open_not_after`. The seed never leaves an enclave, and
  is destroyed at that time.
- **Deletion of copies.** Deleting a job's objects removes them from our
  storage. It does not erase a copy someone took. For the requests, the
  epoch's expiry does that. For the answers nothing has to: only the
  customer's key opens them.

## Rules for this code

1. **Sealed stays sealed.** A sealed create is never served through an
   unsealed path, in any switch position and on any error. Its plaintext
   exists in an enclave's memory while it is validated and while an item
   runs, and in storage under the held key. It is never logged, never part
   of an error text, and never sent to the control plane. **TLS is not
   the boundary of a sealed batch.** Whoever has the gateway's TLS key can
   read what the gateway answers and can send a sealed create again. So
   nothing that comes from a sealed request is ever in an answer in the
   clear: not a `custom_id`, not a field's value, not a type name the
   customer wrote, and not which request was wrong or which rule it
   broke. What an answer about a sealed batch says in the clear is
   limited to what "What stays visible for a sealed job" lists.
2. **Nothing opens a finished answer.** The enclave seals an answer to the
   customer's key and keeps neither the answer nor anything derived from
   its content. What it keeps of an item is the item's state: finished or
   failed, and the numbers that billing needs.
3. **The client can check everything it relies on.** The key (step 1's
   attested document), the acceptance (the receipt), every answer (its
   signature) and the job's final state (the signed summary). No check of
   the client's rests on storage or on TLS.
4. **One identity for a sealed batch.** The batch id is a hash of the
   header and the encapsulation that the client made. Who owns the batch is
   in the header. So the id cannot be given to another owner, and sending
   the same sealed body again is the same batch.
5. **No provider-native path, no labels.** A sealed job is never uploaded
   to a provider as a file, and nothing the client put into a sealed
   request is forwarded to the control plane.
6. **The finished-answers branch needs no key and trusts no object.** It
   acts only on objects whose names follow from the batch id, is authorized
   by what the caller sends, and returns bytes that the client verifies.
7. **Reader before writer.** The format of this step is a new `schema`.
   Images of step 2 pass such jobs over. The image that reads it ships
   before the first image that writes it. The deletion marker is new too:
   the image that honours one ships before the first that writes one.

## The switches

| `sealedCreateMode` | A create with a `seal` block | New jobs |
| --- | --- | --- |
| `off` | refused exactly as an unknown field is today (`400`) | as step 2 |
| `accept` | accepted | every new job, sealed or not, is written in schema 2 |

| `sealedDeleteMode` | `DELETE /api/beta/batches/{id}` | The 7 days |
| --- | --- | --- |
| `off` | answered as an unknown route is today (`404`) | not applied: no read is refused for a job's age, and the deletion task marks nothing and removes nothing by its own decision |
| `on` | open | applied |

Both are compiled constants in `cmd/enclave`. `sealedCreateMode` is
`accept` only in an image whose `sealedStorageMode` is `held` (or
`closed`, once the end of the cloud key has brought that position); a
test refuses every combination of the switches that
`sealed-batches-rollout.md` does not list.

What an image with this code does **whatever its switches say**: it reads
schema 2, it serves the finished-answers branch, and it honours a
deletion marker that it finds. Honouring means: a read of that job is
`410 batch_deleted`, no worker writes for it ("clear", below), and the
deletion task removes what the marker names. The switches are about what
an image may start, as in step 2. An image with `sealedDeleteMode` `off`
starts no deletion, and it still completes one that an image with `on`
began and answered. That is what lets deleting be turned back without
taking back a deletion that a customer was told of.

## What the client does

The client needs three things before it can seal: the gateway's sealing
key, its own API key, and a result key.

1. **The sealing key.** `GET /sealing-key`, checked as `sealed-batches.md`
   says under "What a client checks" (the token, the binding, a custody
   list the client verified itself, the image digest in that list, the seal
   window). The client takes the epoch marked `preferred`, and of its two
   keys the one whose suite it implements; X-Wing where it can. It keeps
   the epoch's `result_signing_key` for later.
2. **The result key.** An HPKE key pair of one of the two suites, made by
   the client. The SDKs make a new one for every batch. The public half
   goes into the header. The private half stays with the customer; whoever
   has it can read the answers, and without it nobody can. A client does
   not seal to a public key that its suite cannot seal to, which the
   gateway refuses (`400 result_key_unusable`, "What the enclave does with
   a sealed create", step 2).
3. **The header.** The canonical bytes of what must never change about the
   batch (Appendix C): the suite and the id of the sealing key, the
   endpoint, the model, the number of requests, the owner (step 2's: the
   SHA-256, in lower-case hex, of the API key as the gateway takes it from
   the request, which is the value after `Bearer ` in `Authorization`, or
   the trimmed `x-api-key`), a random 16-byte seal id, the result key, and
   the `pool` block if there is one. A client hashes exactly the key it
   sends as the bearer value: it never trims it, and refuses a key that
   holds white space or any character outside U+0021 to U+007E.

Then:

4. One HPKE sender context (RFC 9180, base mode) to the sealing key, with
   the header as `info`. Its encapsulation is `enc`.
5. Each request is sealed in order with that context. The plaintext of
   request `i` is the JSON of one item as today's create has it
   (`{"custom_id":"..","body":{..}}`). Its additional data is its index
   (Appendix C). The context counts the messages, so a request cannot be
   left out, repeated or moved without the next one failing to open, and
   the index in the additional data says so in the open.
6. The batch id is a hash of the header and `enc` (Appendix C).

The client keeps, for the life of the job: the header, `enc`, the result
key's private half, and the epoch's id and `result_signing_key`. Together
they are the **sealed job file**. Without the header and `enc` the finished
answers cannot be fetched once the key is gone; without the private half
they cannot be read at all.

What the header binds, and why:

| In the header | So that |
| --- | --- |
| suite and key id | the ciphertext opens under one key only |
| endpoint, model | the job cannot be run against another endpoint or model |
| count | a truncated batch is not accepted as the whole one |
| owner | the batch id belongs to one API key, and the gateway refuses a create whose caller is another |
| seal id | two batches with the same content are two batches |
| result key | answers cannot be redirected to another key |
| `pool` | the price limit, the lifetime, what happens at the deadline and the least privacy accepted are the customer's, not storage's |

## The create request

    {"endpoint":"/v1/chat/completions","model":"..",
     "seal":{"v":1,"suite":"xwing-hkdf-sha256-aes-256-gcm",
             "key_id":"<32 hex>","enc":"<base64>","seal_id":"<32 hex>",
             "result_key":{"suite":"..","public_key":"<base64>"},
             "count":2},
     "pool":{..},
     "requests":["<base64 ciphertext 0>","<base64 ciphertext 1>"]}

- The top-level fields are `endpoint`, `model`, then `seal`, then `pool`
  if there is one, then `requests`, in that order and with exactly those
  names: no other field, and none twice. White space between the create's
  tokens is as today's. With a `seal` block every element of `requests`
  is a JSON string, the base64 of one ciphertext with no escape in it;
  without one, every element is an object, as today. A mix is refused.
- The `seal` block has exactly the fields shown, in that order, and is in
  its one spelling (Appendix B) and at most 4 KiB, wherever it sits in the
  body. Base64 is the standard alphabet with padding. `count` equals the
  length of `requests`.
- A text of the header (the endpoint, the model, a Pool term) is the
  create's JSON string as decoded.
- The owner is not sent: the gateway computes it from the caller's API key
  and builds the same header. A client that sealed under another key's
  hash gets a ciphertext that does not open.
- Limits: the 10 MiB full HTTP create body and the 50,000 requests of
  today. Base64 makes the ciphertext a third larger, so roughly 7.5 MiB
  of requests fit before base64, minus envelope and per-item overhead. A
  `pool` block is allowed under the rules of today's Pool batches, and
  its fields are bound by the header.

## What the enclave does with a sealed create

1. Authenticates the caller as today.
2. Reads the body strictly ("The create request"). A `seal` block while
   the switch is `off`, a field out of place, a wrong length or a mix of
   kinds is `400`. So is a result key that the suite cannot seal to:
   `400 result_key_unusable`. The enclave makes a trial encapsulation to
   the key, which fails for an X25519 key of small order (the all-zero key
   among them), for an X-Wing key whose ML-KEM-768 part fails FIPS 203's
   modulus check, and for an X-Wing key whose X25519 half is of small
   order. That is a rule about the clear part, applied before anything is
   opened: no answer of such a job could ever be sealed.
3. Builds the header from the request and the caller's key hash, and
   computes the batch id. Neither needs a key.
4. **Looks for what is stored under that id, before it tries to open
   anything.**
   - A deletion marker or a lost marker: `410 batch_deleted` or
     `410 sealing_key_lost`. A batch that was deleted or given up is not
     started again by sending its body again.
   - Otherwise, what the instance does depends on whether it may use,
     now, the epoch that the create names (step 2).
     - **It may, and a record or a final summary is there.** A job with
       this id exists, and no create is made: nothing is opened and
       nothing is registered. The instance establishes, by the checks of
       a read, that an enclave holding the epoch made this job for this
       header: the manifest opens and carries this header's hash and the
       record verifies beside it, or the final summary verifies for this
       id and header hash ("Finishing a sealed job"). A job under this id
       whose manifest carries another header hash is
       `409 batch_id_conflict`, which cannot happen by accident; an
       object that fails its check is step 2's failed check,
       `500 batch_state_invalid`. Then the instance knows what the
       receipt says. It answers `200` with the batch as it is now and the
       receipt, in the form of step 11, and makes sure of the stored
       receipt (step 10).
     - **It may, and neither is there.** A manifest without a record is a
       create of this batch that was begun and did not get to its record:
       it is taken up again in step 9. Nothing at all is a new create. A
       stored receipt changes neither: an instance that can check the job
       itself decides nothing by one.
     - **It may not** (it does not hold the epoch, or holds it without
       permission). It cannot check a job, so it says nothing of its own
       about one, whatever else is stored. If a stored receipt is there,
       in its form and for this id and header hash, the instance **hands
       it on**: `200` with `{"id":"batch_..","sealed":true,"seal":{..}}`,
       the `seal` object holding the stored epoch, header hash and
       receipt, and no status. The client checks the receipt as always;
       one that somebody put there fails that check. If no stored receipt
       is there, the instance goes on with step 5, whose answers for such
       an instance say nothing about the batch.
5. Opens a recipient context for `key_id` with `enc` and the header (step
   1's `NewRecipient`).
   - No held epoch has that key: `409 sealing_key_unknown`, and the
     instance asks its peers for epochs (step 1's request, at most once in
     30 seconds). This says nothing about the batch: another instance may
     hold the key, and may have accepted this very create.
   - The epoch's seal window closed more than two minutes ago, or the
     epoch cannot take the job's hard end ("Epochs"): the enclave, which
     found neither a record nor a summary under the id in step 4, answers
     `409 sealing_key_expired` with a **signed refusal**: the epoch's
     signature over the batch id, the header hash and the reason
     (Appendix C). The body is
     `{"error":{"code":"sealing_key_expired","refusal":{..}}}`, the
     refusal object in its one spelling; its `reason` is said inside the
     refusal and nowhere else in the body. It is this instance's word that
     it refused this body, and why. It is not a statement that the batch
     does not exist ("What an answer proves").
   - The instance holds the epoch and has no permission for it (step 2):
     `503 sealing_key_unavailable`, `Retry-After: 5`.
6. Opens the requests in order. One that does not open ends the create with
   `400 sealed_request_invalid` and the index. That is also the answer to
   a body that was sealed for another owner, endpoint, model, count or
   result key: the header differs, so nothing opens.
7. Validates the opened requests by the rules of today's create, with the
   rules of Pool batches where there is a `pool` block. What it answers
   when a request is not valid is not today's error text, which quotes the
   request (a `custom_id`, a tool's type, a content type). It is

       {"error":{"code":"sealed_request_rejected",
                 "detail":{"enc":"..","ciphertext":"..","sig":".."}}}

   The clear part is the same bytes whatever was wrong. It says that a
   request was not valid, and not which request and not which rule: both
   would tell whoever reads the answer something about the requests
   (that two of them have the same `custom_id`, that one asks for
   streaming). Everything else is in `detail`, which is sealed to the
   result key as an answer is and signed by the epoch (Appendix C). Its
   plaintext is JSON:

       {"index":<i>,"rule":"duplicate_custom_id","message":".."}

   `index` is the position of the first request that is not valid.
   `rule` is a short word for the rule it broke, and `message` is today's
   error text, cut at a character boundary to fit (Appendix C, which also
   says how a client reads the plaintext). Both are for people to read:
   the list of rules is open, and a client shows them and decides nothing
   by them. Nothing of the detail is logged. That a create was refused at
   this stage, and the length of the sealed detail, stay visible ("What
   stays visible for a sealed job").

   A rule about the clear part of the create (the endpoint, the model,
   the `pool` block, the sizes) is answered as today. Nothing of that
   answer comes from a sealed request.
8. Fixes the job's hard end and checks it against the epoch ("The hard
   end", "Epochs").
9. Writes the manifest, the input and the record, and for a Pool job
   registers the order, in the order and under the rules of
   step 2, "Creating a job", with one difference. (The first version of
   sealed Pool jobs, `sealed-pool-orders.md`, writes the three in that
   order and leaves the registration to the worker that holds the job.) Step 2's ids are random, so an
   object of a create that never got its record is simply left. Here the
   id is fixed by the body, and the same create comes again:
   - A manifest that is already there is **adopted** if it opens under the
     epoch and carries this header's hash: its create time, its epoch and
     its `end_bound` are the job's, whatever this attempt would have
     chosen. One that does not is step 2's failed check, and the create
     ends with `500 batch_state_invalid`.
   - An input that is already there is used if it opens under that
     manifest and has the header's count of requests; otherwise it is
     replaced at its generation.
   - The record is written create-only. If it is already there, another
     attempt got there first, and this one answers from it.
   - Where the create registers the order, only the attempt whose write
     created a Pool job's registering record does. Any other answers from
     the record as it is.
   Two attempts at once settle by these create-only writes, and neither
   removes an object of the other. The input is the opened requests under
   the held key, as an unsealed job's input is. The recipient context and
   the opened requests are dropped from memory when the create returns.
10. Makes sure of the **stored receipt** at `accepted/<batch id>.json`,
    beside `active/`, `jobs/` and `lost/`: the batch id, the header
    hash, the epoch and the receipt, in the clear. It holds nothing that
    the record does not show. It is there for the instances that cannot
    use the epoch (step 4), and the job does not depend on it: a job is
    accepted from the moment its record is written.
    - Nothing at the name: the object is written create-only.
    - An object that is byte for byte what this instance would write: it
      stands. The receipt is an Ed25519 signature, which has one value
      for a key and a message, so the object has one spelling.
    - Anything else at the name: it is replaced at its generation, and
      the line `batch.receipt_repaired` is written.

    The same is done by every instance that has checked the job with the
    epoch: one that answers a create for a job that is there (step 4), a
    worker when it claims a sealed job, and the finisher before it writes
    the summary. So a stop between the record and the stored receipt, a
    stored receipt that was removed and one that somebody put there are
    each put right by the first holder that touches the job.
11. Answers `202` with the batch and the receipt:

       {"id":"batch_..","status":"validating", ..,"sealed":true,
        "seal":{"epoch":"<32 hex>","header_hash":"<64 hex>",
                "receipt":"<base64 of 64 bytes>"}}

The receipt is the epoch's signature over the batch id and the header hash
(Appendix C). A client that verifies it with the `result_signing_key` of
the document it sealed to knows that an enclave holding that epoch accepted
this header, and so this batch, since nothing else opens under it. A reply
without a valid receipt is not an acceptance, whatever its status code
says. An instance signs a receipt only for a job that it has just written
or has just checked with the epoch. It never signs one because an object
is at a name.

If the reply is lost, the client sends the same body again (rule 4). It
never seals the same requests a second time to find out what happened.

**What an answer proves.** An answer over TLS proves nothing by itself:
whoever has the gateway's TLS key can make any status code and any body.
What the epoch signed is evidence, and of exactly what it says:

- **The receipt, a final summary and an answer** each say that an enclave
  holding the epoch took this batch with this header. Any one of them
  that verifies proves that the batch was accepted.
- **The signed refusal** says that one instance that holds the epoch
  refused this body at one moment, and why. It does **not** say that the
  batch does not exist. Another instance may have accepted the same body
  just before the seal window closed, or may be writing it at that very
  moment, and whoever can write the bucket can take away what the
  refusing instance would otherwise have found. Nothing in this design
  can say "this batch was never accepted" so that such a party could not
  make it false: that would take a note of every create in a place they
  cannot write, which is not part of this design (step 2, "What the MAC
  does not give", has the same limit).
- **The signed detail of a validation error** says that an instance that
  holds the epoch found a request not valid. It says nothing about
  whether the batch exists either.

Everything else, `sealing_key_unknown` and a missing reply among it,
leaves the create **uncertain**: the batch may exist and may be running.

So no answer lets a client conclude by itself that a batch does not exist
and seal the same requests again as if nothing had been sent. A client
keeps an uncertain or refused create as it is and reads its id; while the
outcome is uncertain it sends the same body again. Sealing the same
requests a second time is the customer's decision, taken knowing that the
first batch may exist and may be charged. Step 4 says what the SDKs do.

## Schema 2

Every job that an image with `sealedCreateMode` `accept` creates has a
manifest with `v` 2 and a record envelope with `schema` 2. The manifest
gains, after `epoch`:

    "end_bound":<unix>,
    "seal":{"header_hash":"<64 hex>","result_suite":"..",
            "result_key":"<base64>"}

The word `sealed` is a true or false, here and everywhere: in the
manifest (the field step 2 gave it, which is now true for a sealed job), in
the record and in every batch object the API returns. What belongs to a
sealed job's sealing is in an object named `seal`: in the create, in the
manifest and in the API's answers.

- `end_bound` is the job's hard end. It is in every schema 2 manifest.
- The `seal` object is present exactly when the manifest's `sealed` is
  true. `header_hash` is the SHA-256 of the header. The result key is here
  because the worker needs it for every answer; it is under the held key
  like the rest of the manifest.
- Everything else is as in step 2, and so are the five checks. A sixth is
  added for a sealed job: on a read, the header that the caller sent
  hashes to the manifest's `header_hash`.
- A reader of a `v` 2 manifest keeps step 2's rules (the id's form
  follows `kind`, `pool` is present exactly for a Pool job,
  `deadline_bound`, the forms of texts and integers) and adds two: `seal`
  is present exactly when `sealed` is true, and the result key has its
  suite's length. It does not check what a Pool term says (that an
  `instant` order has `finish_within` `60s`), nor the value of
  `end_bound`.

The record inside the envelope keeps today's fields and gains `sealed`
(true or false) and `end_bound`, which have to equal the manifest's, like
the other copies. A finished record also gains `ended_at`, the time the
job counts as ended ("The seven days"), set as the summary's is.

An image of step 2 answers a read of a schema 2 job with
`503 batch_format_newer` and its workers pass the job over (step 2, "The
job record"). That is why this step's reader ships first.

## Running a sealed job

A sealed job is a format 3 job and runs as step 2 says: the permission, the
clearance, the claim, the lease and the writes are the same. What differs:

- **Never provider-native.** The worker does not try the provider-native
  path for a job whose manifest says `sealed`, and the code that submits
  to a provider's batch API refuses such a job by itself.
- **No labels.** Nothing from a sealed request is forwarded to the control
  plane as a label. The control plane gets what it gets for any request:
  the key's tag, the model, token counts, timing and the provider chosen.
- **The stored receipt.** A worker that claims a sealed job makes sure
  of its stored receipt, as the create's step 10 says.
- **The answer.** When an item has run, its result (the object that
  today's reply has in `results`) is sealed to the manifest's result key
  with an encapsulation of its own, and the epoch signs it. The signature
  binds the batch id, the header hash, the item's index, the count, for a
  Pool job the run, and the hashes of the encapsulation and of the
  ciphertext (Appendix C). The plaintext is dropped from memory as soon as
  it is sealed.
- **The item's state.** Beside the sealed answer, in the same object, goes
  the item's state under the held key: finished or failed, and the numbers
  billing needs (tokens, cost, the generation id, provider and region).
  One create-only write stores both, so there is no moment at which an
  answer exists and the enclave does not know what it cost. Today's
  separate state object stays as the index it is, and is rebuilt from this
  one when it is missing, as it is rebuilt from the result today.

The stored answer of item `i`:

    {"v":1,"index":<i>,"run":"<run, or empty>","enc":"<base64>",
     "ciphertext":"<base64>","sig":"<base64 of 64 bytes>",
     "state":{<a format 3 artifact>}}

at `artifacts/<batch id>/answers/<8 digits>.json` for a managed job and,
for a Pool job, under the Pool artifact prefix at
`<batch id>/answers/<8 digits>/<run>.json`. It is written create-only, as
results are today. An answer is at most 64 MiB before sealing, as today.

Which requests are run again after a stop, and what that costs, is decided
as today from what is stored: an item with a stored answer is done. The one
thing that changes is that the enclave cannot look into a stored answer;
it does not have to, because the state beside it says what it needs.

**Errors are answers.** An item that failed has a result too (today's
`error` object). It is sealed and signed like any other, so that a finished
sealed job has exactly one answer for every index and a client can tell
"failed" from "missing".

## Finishing a sealed job

A sealed job is finished when its **final summary** exists and verifies.
The steps, in this order, each of which any instance that may use the
epoch can take or repeat:

1. The stored receipt is made sure of (the create's step 10), and every
   index has an answer that counts. For an item that never ran, or whose
   run did not end before the hard end, the worker writes an error answer
   saying so (`batch_item_not_run`), sealed and signed like the others
   ("The hard end" says when it may). For a managed job that write is
   create-only at the item's one name: if an answer is already there,
   that answer is the item's, and the worker reads its state and counts
   the item by it. For a Pool job the error answer is written under the
   worker's own run, and the record's kept list names it for that item,
   as it names every answer that counts.
2. The final summary is written create-only at `final/<batch id>.json`,
   beside `active/`, `jobs/` and `lost/`:

       {"v":1,"batch_id":"..","header_hash":"<64 hex>","epoch":"<32 hex>",
        "status":"completed","count":<n>,"completed":<a>,"failed":<b>,
        "created_at":<unix>,"finalized_at":<unix>,"ended_at":<unix>,
        "usage":{"prompt_tokens":..,"completion_tokens":..,
                 "cost_microdollars":..,"is_byok":false},
        "kept":[{"run":"..","items":"0-41,43"}],
        "sig":"<base64 of 64 bytes>"}

   `finalized_at` is the time the summary was made. `ended_at` is the
   time the job counts as ended, which the 7 days run from: `finalized_at`,
   or the job's hard end if that is earlier ("The seven days").
   `completed` and `failed` count the answers that count, by their
   states.
   `kept` is present exactly for a Pool job and says, in the form the
   record keeps it (Appendix C), which run's answer counts for each item.
   The epoch signs the summary's bytes (Appendix C). The summary is not
   encrypted: it holds what the job record shows in the clear today, and
   nothing of a request or an answer. A managed job's summary is under
   1 KiB. A Pool job's grows with `kept` as its record does: for 50,000
   requests, each kept from another run, about 2.4 MB. The limit is 4 MiB.
3. The finished record is written, as step 2's "Finishing a job writes a
   new record" says.
4. The job's input is deleted, and its separate state objects.
5. The active record is deleted, last.

The active record is there until everything else is done, so a stop
between any two steps leaves the job where the next worker finds it.
What that worker does depends on the summary:

- **No summary:** it takes up step 1.
- **A summary that verifies.** The worker holds the epoch, so it checks
  the signature with the epoch's signing key, and that the summary's
  batch id, header hash, count and epoch are the manifest's. Then the job
  is finished: steps 3 to 5 are completed from the summary, and nothing
  is run.
- **Something at the summary's name that does not verify, or names another
  batch, header, count or epoch.** It is not this job's summary. It
  finishes nothing and deletes nothing: the worker replaces it at its
  generation with the summary it makes itself, as step 2 replaces a
  finished record that does not verify.

The read of "The finished-answers branch" hands a summary on without
checking it, because the client checks it. A worker never does that: what
it writes into a record or deletes rests on a summary only after the
check above.

Two instances that finish the same job write the same answers or lose the
create-only write, and only one summary that verifies is ever stored. For
a Pool job the summary's `kept` is the kept list of the record as the
finisher itself last wrote it. A worker whose rewrite of the record was
refused has lost the job, as today, and writes no summary.

Every write and every deletion of these steps asks first what step 2 asks
of a worker: the permission, and that the job is clear. From this step on
a job is **clear** only when it has neither a lost marker nor a deletion
marker; the look that gives a worker its 90 seconds looks for both. Each
write, deletion and signature is decided, with the worker's lease, as
`sealed-batches.md` says under "A holder stops itself", and what a read
returns is accepted only once the lease is decided again.

Once the summary exists, **nothing about the job's answers needs the
epoch any more**. If the epoch is lost after the summary was written and
before steps 3 to 5 were done, the deletion task (below) removes the
input and the state objects by their names an hour after the summary's
time (where `sealedDeleteMode` is `on`; otherwise they stay until the
bucket's age); the finished record is then never written, and nothing
needs it.

An unsealed job of schema 2 is finished as in step 2, and then its input
and state objects are deleted and its active record last, in the same
order. A job of schema 1 is finished exactly as in step 2.

## Reading

A read of a sealed job carries the create's header and encapsulation in
two request headers:

    TR-Sealed-Header: <base64 of the header>
    TR-Sealed-Enc: <base64 of enc>

Both together stay under 8 KiB, well inside the gateway's limits for
request headers. What an instance does with `GET /api/beta/batches/{id}`:

| Step | What | Answer if it fails |
| --- | --- | --- |
| 1 | The caller is authenticated as today | as today |
| 2 | With either of the two headers: both must be present, hash to the id asked for, and name the caller as the owner | `404`, as for an unknown batch, before revealing marker, summary, or record errors |
| 3 | The job's deletion marker, with a look at most five minutes old (precedes summary, lost marker, expiry, `partial=1`, and record checks) | if there is one: `410 batch_deleted` to the owner, `404` to anyone else. The owner is checked first by step 2 when headers were sent, and by the marker's `owner` when neither header was sent ("Deleting") |
| 4 | With the two headers: the final summary | if it exists, the **finished-answers branch** below. With `sealedDeleteMode` `on`, `410 batch_expired` after 7 days from the earlier of `ended_at` and store time ("The seven days") |
| 5 | The job's lost marker, as in step 2 | owner checked first (`404` to non-owners). With `sealedDeleteMode` `on`, `410 batch_expired` to the owner after 7 days from the earlier of marker `at` and store time ("The seven days"). Otherwise `410 sealing_key_lost` to the owner, or with the two headers see "A lost key and a sealed job" |
| 6 | The record, by the table of step 2, "Which path a job takes", with the six checks | as in step 2. Check 5 (owner) runs before `400 sealed_header_required` and `410 batch_expired` (`404` to non-owners). Finished unsealed jobs of schema 1 and 2 follow "The seven days" |

Without the two headers, steps 2 and 4 are left out and the read is the
read of step 2. For a sealed job that read ends at check six with
`400 sealed_header_required`: the manifest says the job is sealed, and the
caller did not show the header.

**The finished-answers branch.** It needs no epoch and no manifest. The
instance returns the summary as stored and then the answers in index order,
each as stored but without its `state`:

    {"id":"batch_..","status":"completed", ..,
     "sealed":true,"final":{<the summary, with its signature>},
     "results":[{"index":0,"run":"","enc":"..","ciphertext":"..","sig":".."},
                ..]}

The answer may hold other members of a batch object. A client reads it
as Appendix C says of every answer of the API, and so gets the summary's
stored bytes and each answer as returned back from `final` and
`results`.

- The names it reads follow from the batch id, the index and, for a Pool
  job, the run that the summary's `kept` names for that index, which has
  to be a run's name in the form of Appendix C. That form is stricter
  than today's check of a run's name, which lets a leading zero through,
  and the branch takes no other. It reads nothing else.
- It verifies nothing about the summary or the answers itself. It cannot:
  that would need the epoch. The client does (below). What the instance
  did check is in steps 2 and 3: the caller is the owner that the batch id
  is bound to.
- If an answer is missing, or an object is not in its one spelling, the
  read fails as a storage failure does today. It never returns a partial
  set as if it were whole.

**A job that is still running** is read through step 6 and answered with
its status and counts and no results, as today, with
`"sealed":true,"seal":{"epoch":"..","header_hash":"..","receipt":".."}`
added. The instance has made the six checks with the epoch, so it knows
what the receipt says and signs it for the answer. A client whose create
stayed uncertain learns from such a read that the batch was accepted.

**What the client checks** on a finished job, with nothing but its sealed
job file:

1. The summary: its `batch_id`, `header_hash` and `epoch` are the
   client's own, and its `count` is the header's; then its signature, with
   the epoch's `result_signing_key`. For a Pool job its `kept` names every
   index from 0 to `count` minus 1 exactly once. No other relation between
   the summary's numbers is checked beyond Appendix C's `ended_at` not
   later than `finalized_at`.
2. There is exactly one answer for every index from 0 to `count` minus 1.
   The client checks the set of answers, not the order in which they
   come.
3. Each answer's signature, which binds the batch id, the header hash, the
   index, the count and the run; for a Pool job the run is the one that
   the summary's `kept` names for that index.
4. Each answer opens under the result key's private half with the `info`
   of Appendix C.

A client that has done this holds the complete set of answers that an
enclave holding the epoch produced for exactly its batch. Storage and the
network could withhold them. They could not change them, shorten the set
unnoticed, or pass off another batch's or another run's answer.

## Deleting

`DELETE /api/beta/batches/{id}`, with the two headers for a sealed job.
The route is open where `sealedDeleteMode` is `on`.

**A job that is already deleted.** The instance authenticates the caller
and looks for the job's deletion marker first. If there is one, the
deletion has happened, and all that is left to check is whether the
caller is the one to be told. Which check is made follows from the
request, not from the kind of job, which nothing may be left to tell:

- The request has one of the two headers: it has to have both, and they
  have to hash to the id and name the caller as the owner, as step 2 of
  "Reading" says.
- The request has neither: the marker's `owner` has to be the hash of
  the caller's API key. This holds whatever kind of job the marker was
  written for. A marker says only that a job is gone, and telling its
  owner so gives nothing of the job.

The owner is answered `200` with `{"id":"..","deleted":true}`, and
anyone else `404`. Nothing else of the job has to be there for this, and
no epoch. A read that finds a marker is decided in the same way, with
`410 batch_deleted` for the owner; it is not asked for the two headers
first, so the `400 sealed_header_required` of a sealed job's read never
comes before a marker. If there is no marker:

1. The caller is authenticated, and is the owner: for a sealed job by step
   2 of "Reading", which needs no epoch; for an unsealed job by the five
   checks of step 2, which need it. So an unsealed job whose epoch is lost
   cannot be deleted by its owner; the seven days remove it. A job of
   format 2 (created before `held`) has no manifest to check and is not
   deleted this way: `409 batch_format_old`. The bucket's age removes
   it, as today.
2. The job has ended, and nobody is finishing it: its final summary or
   its finished record exists **and its active record is gone**; or it
   has a lost marker. Otherwise `409 batch_not_finished`, with a
   `Retry-After` when the job is being finished. Stopping a running job
   is a cancel, and this step adds none.
3. The **deletion marker** is written create-only at
   `deleted/<batch id>.json`:

       {"v":1,"batch_id":"..","owner":"<64 hex>","by":"owner","at":<unix>}

   `owner` is the key hash of the job's owner, as step 1 established it.
   It is in the marker for one purpose: to know the owner once the job's
   objects are gone.
4. Once a write or a read has shown the marker, the answer is `200` with
   `{"id":"..","deleted":true}`. From the first look that sees the marker,
   every read of the job is `410 batch_deleted` for its owner and `404`
   for anyone else, whatever else is there: a deletion marker comes
   before a lost marker.
5. The instance removes the job's objects: everything under the job's
   artifact prefix, its final summary, its stored receipt, its finished
   record, and an active record if one is there. What it does not get
   done, the deletion task does.

The marker stays until the bucket's deletion age, so that a later read by
the owner is answered with `410` and not with `404`. It holds no content.
Deleting is idempotent: a second `DELETE` finds the marker and answers
its owner `200`, on any instance and whatever is left of the job.

No worker writes anything for a job that has a deletion marker ("clear",
above). A write that was already on its way when the marker was written
can still land; the deletion task removes what it left, as it removes an
active record that appears under a deleted job.

Whoever can write the bucket can write a deletion marker, as they can
delete the objects. The marker authorizes nothing but the removal of the
objects of the job it names, by name, and its `owner` gives nobody
anything of the job: it decides who is told that the job is gone. A
marker counts only under the name `deleted/<batch id>.json` of a
well-formed batch id that is also its `batch_id`.

## The seven days

The answers of a job that has ended are served for 7 days, and then
removed. This section is what an image does with `sealedDeleteMode`
`on`.

**When a job ended.**

| Job | Ended at | Written in |
| --- | --- | --- |
| a sealed job that was finished | its `ended_at` | the final summary, under the epoch's signature |
| an unsealed job of schema 2 that was finished | its `ended_at` | the finished record, under the MAC |
| an unsealed job of schema 1 that was finished | its `finalized_at` | the finished record, under the MAC |
| a job that was given up | the marker's `at` | the lost marker, which nothing signs |

`ended_at` is set by the instance that finishes the job: the time at
which it does, or the job's hard end if that is earlier. So a job that is
finished late does not get more days for it, and the summary and the
finished record carry the end themselves: whoever reads them needs
neither the manifest nor the epoch to know it. The hard end of this
step's jobs is the manifest's `end_bound`.

Beside that, the store's own time of the object (the summary, the
finished record, the lost marker) is an upper bound. The 7-day clock runs
from the **earlier** of the object's own time (`ended_at`, `finalized_at`,
or the lost marker's `at`) and the store's own time of that object. In an
honest run an object's own time is never later than the store's time of
it. The bound is for a clock that was wrong when the object was written.

**Reads stop by themselves.** With `sealedDeleteMode` `on`, a read of any
ended job compares that earlier time with step 1's clock and answers
`410 batch_expired` to the owner once 7 days have passed, without waiting
for a deletion marker or the deletion task. This covers finished sealed
jobs (the summary), finished unsealed jobs of schema 1 and schema 2 (the
verified finished record), and given-up jobs with a lost marker, for
unsealed, sealed plain, and `partial=1` reads alike. Owner checks run
before revealing `410 batch_deleted`, `410 batch_expired`,
`410 sealing_key_lost`, `400 sealed_header_required`, or partial read
errors. A non-owner receives `404`. A deletion marker takes precedence
over expiry, summaries, and lost markers, answering `410 batch_deleted`
to the owner and `404` to others, including on `partial=1`. With
`sealedDeleteMode` `off`, no read is refused for age.

**The deletion task** removes what the reads no longer serve. It is a
fourth task beside step 2's three, of the same kind: a run of at most
four minutes, in name order from where the last one stopped, over
`final/`, the two prefixes of finished records, `lost/` and `deleted/`.

- For a deletion marker: it removes what is left of that job. This is
  the one thing it also does with `sealedDeleteMode` `off`.
- For an ended job whose 7 days are over: it writes the deletion marker
  (`"by":"age"`) and removes the job's objects, as "Deleting" does. The
  marker's `owner` is the one that the job's record states, as it is
  stored: the finished record, or an active record if that is all there
  is, or the lost marker of a job that was given up. When nothing states
  one it is 64 zeros, which no caller's key hashes to. A sealed job's
  owner is known from the two headers in any case.
- For a lost marker, at once: the job's input and state objects, by name.
  The answers that the job had sealed stay for its 7 days ("A lost key
  and a sealed job").
- For a final summary that is an hour old while the job's input or state
  objects are still there: those objects, by name.
- A finished record that is not a format 3 envelope belongs to a job of
  format 2 and is passed over.
- It needs no epoch for any of this.

Each object is deleted at the generation that was listed. A marker stays.

**Who can move the clock.** A read through the record has verified the
record's MAC before it takes the job's end from it. The finished-answers
branch and the deletion task use no epoch, so they take a time as it is
stored. So whoever can write the bucket can make them serve or keep a
job's answers for longer, by putting another object where the summary or
the marker is, and can end the service early, as they can by writing a
deletion marker. For a finished sealed job the client notices: the
summary that it is handed does not verify. For a given-up job nobody can
notice: the lost marker is not signed, because the epoch that would sign
it is the one that is lost, so a marker that is written again with a new
time starts its job's 7 days again.

**What this gives, and what not.**

- With a store that keeps what was written, our service stops serving a
  job's answers 7 days after its end, by its own check, on every
  instance.
- The objects are removed when the task next reaches the job. With many
  ended jobs a round takes longer; there is no fixed time by which a given
  job's objects are gone. The bucket's own deletion age is the backstop.
  It has to be at least the longest time from a create to a hard end plus
  7 days, which is 36 days and 1 hour; the 45 days of step 2 leave room.
- The 7 days are not a defence against a party that can write the
  bucket. Such a party can keep a copy, which nothing ends, and can move
  the clock where a time is taken as it is stored ("Who can move the
  clock"). Deletion is about our storage behaving as designed, as "What
  a sealed job gives" says.

**What the customer can rely on.**

- **A sealed job:** its answers can be fetched for 7 days from its end.
  They are sealed to the customer, so this needs no key of ours and holds
  when the key is lost.
- **An unsealed job of schema 2:** its answers can be read for 7 days from
  its end as long as the epoch is not lost. The rule at the create
  ("Epochs") makes the epoch outlive `end_bound` by 7 days, and a job
  that is finished late counts as ended at `end_bound`, so the 7 days
  never run past the epoch.
- **A job of schema 1** (created under step 2, before this step's writer)
  has no hard end. It keeps what step 2 promises and no more: its answers
  can be read until its epoch's `open_not_after`, which is at least 7 days
  after its deadline and can be less than 7 days after a late end. Where
  `sealedDeleteMode` is `on`, such a job's answers are removed 7 days
  after its end like any other, or when its epoch expires if that is
  sooner.
- **A job of format 2** (created before `held`) is outside all of this.
  It is read as today, it has no delete route, and the bucket's age
  removes it.

## The hard end

Today work can go on after a job's deadline: a Pool order's grants are
settled and what is left is run at the spot price, and a provider-native
job is reconciled. Step 2 left that as it is. This step gives every schema
2 job a time after which nothing more is done for it, fixed at create and
written in the manifest:

| Job | `end_bound` |
| --- | --- |
| managed | the deadline, 24 hours after the create, plus 1 hour |
| Pool | the create plus the order's lifetime plus 1 hour (step 2's `deadline_bound`), plus 24 hours |

The hour after a managed job's deadline is for finishing: writing what is
there, and for an unsealed job the reconciliation of provider-native work.
The 24 hours after a Pool order's end are for settling its grants and for
running what is left at the spot price, which is a managed run and gets a
managed run's time.

What happens:

- **Before the hard end**, a worker starts no request that could not end
  in time: none later than the hard end minus the longest time one request
  may take (today nine minutes for a Pool item; the managed path's own
  limit for the others).
- **At the hard end**, nothing more is sent to a provider for the job, and
  no worker sends an answer to the store any more.
- **45 seconds after the hard end**, and not before, whatever instance
  holds the job finishes it with what is stored: step 1 of "Finishing a
  sealed job", and its equivalent for an unsealed job (today's `expired`,
  with the failed-item records that today's expiry writes). 45 seconds is
  how long our side waits for one write to the store. The wait is there
  so that an answer that was sent just before the hard end is usually
  stored when the finisher looks. It is not a guarantee: a write that our
  side has stopped waiting for can still land later, as step 2 says of
  every write that got no answer, and nothing in the store tells the
  finisher that it will not.
- **One answer counts for each item.** For a managed job the finisher's
  error answer and a worker's real answer are both create-only writes to
  the item's one name, so the store keeps the first that lands and
  refuses the other. If the real answer was first, the finisher's write
  is refused; the finisher reads what is there and counts the item by it
  (step 1 of "Finishing a sealed job"). If the error answer was first,
  the real answer is refused whenever it lands. For a Pool job every run
  writes under its own name, and the answer that counts is the one that
  the record's kept list names, as today: the finisher names its own
  error answer for an item that has no kept answer, and an answer of
  another run that lands later is not kept. Either way an item can end as
  `batch_item_not_run` although it ran: the second row of the table
  below. No object is replaced, and no kept list is changed once the
  summary is signed, to change which answer counts.
- **A job that nobody held at its hard end** is finished by the first
  worker that reaches it afterwards, in the same way.
- **A job whose epoch is lost** before its hard end is given up as in step
  2. For a sealed job, the answers it had already sealed stay in storage
  and its summary is never written, so the finished-answers branch does
  not serve them. "A lost key and a sealed job" below says how the
  customer still gets them.

**Money at the hard end.** Finishing at the hard end charges, settles and
refunds nothing that the ordinary paths would not. What it can leave, and
names in one error-level line per job (`batch.hard_end`: the batch id, the
kind, and fixed words for what was left):

| What | Word in the line | What happens by itself |
| --- | --- | --- |
| A request that was sent and charged and came back after the hard end | `charged_answer_late` | Nothing. Its answer is not stored |
| A request that came back and was charged in time, and whose answer is not the one that counts: its write failed or got no answer, or it landed after the finisher had given the item an error answer | `charged_answer_not_stored` | Nothing. Today such an item is run again without a second charge; at the hard end there is no again |
| A Pool grant that is still claimed, or whose settlement was not accepted | `pool_grant_unsettled`, with the grant's id | Ends with its lease. Its settlement is sent if the worker still can, as today; if not, the provider's work stays unpaid until a person settles it |
| A Pool order that still rests | `pool_order_cancelled` | Cancelled |
| A provider-native job of an unsealed batch that is not reconciled | `native_not_reconciled` | Cancelled at the provider if the lookup finds it; its authorizations end at the control plane as an authorization that nobody settled does |

The first two rows are the cost of having an end at all. The margin
before the hard end makes the first rare, and the 45 seconds make the
second rare; nothing makes either impossible, and the text does not say
so. The line is written by the finisher for what it knows, and by a
worker that learns that its answer does not count, for that item. The
finished record keeps the job's grants and their state, as today's does,
until the job's objects are deleted.

**What the customer owes.** An item whose answer is `batch_item_not_run`
is not owed, whatever a provider was paid for it. What the control
plane's books hold for such an item (the first two rows: a charge of its
own for a managed job, its share of a grant's settlement for a Pool job)
is given back. Nothing does that by itself in this step: a person does
it, from the line and the books. The customer can see which items it is
about: each has a signed `batch_item_not_run` answer.

**A lost key and a sealed job.** A sealed job whose epoch is lost before
its summary was written has answers in storage that are complete as far as
they go: each is sealed to the customer and signed. The customer can still
have them, for 7 days from the earlier of the lost marker's `at` and its
store time ("The seven days"). Owner checks run first (`404` to
non-owners), a deletion marker takes precedence (`410 batch_deleted`),
and after 7 days with `sealedDeleteMode` `on` both plain and `partial=1`
reads answer `410 batch_expired`. With `sealedDeleteMode` `off`, no read
is refused for age. Within the 7 days (or with `sealedDeleteMode` `off`),
a plain read with the two headers of a job that has a lost marker and no
summary answers `410 sealing_key_lost` as step 2 says, and adds `"partial":true`.
A read with the query `partial=1` (no first read is needed) answers `200`
with the answers that exist, as the finished-answers branch returns them,
and no summary:
`{"id":"batch_..","sealed":true,"partial":true,"results":[..]}`, with no
`final`. The client verifies each as always and knows from the missing
summary that the set is not the whole job. An answer that verifies is
evidence that the batch was accepted; one that does not is reported, not
dropped in silence. For a Pool job the branch returns every run's answer
it finds for an index; the client takes any one that verifies. The job's
input and state objects are removed when it is given up, and the owner
can delete its answers earlier, like a finished job's ("Deleting", "The
seven days").

## Epochs

A create, sealed or not, is accepted under an epoch only if:

- the instance may use the epoch now (step 2);
- the epoch is inside its seal window. For a sealed create the client chose
  the epoch, and the create is opened until two minutes after
  `seal_not_after`, so that a request that was sealed in time and took a
  moment to arrive is not refused. For an unsealed create the instance
  chooses, as in step 2, and takes no epoch whose window has closed;
- the job's `end_bound` is no later than the epoch's `open_not_after`
  minus 7 days. The two minutes do not move this.

Otherwise: an unsealed create takes another epoch or is answered
`503 sealing_key_unavailable`; a sealed create is answered
`409 sealing_key_expired` with the signed refusal of "What the enclave
does with a sealed create", step 5. What a client may conclude from that
is said under "What an answer proves": the refusal is no proof that the
batch does not exist, and sealing the requests again under a newer epoch
is the customer's decision.

With step 1's lifetimes (`open_not_after` is `seal_not_after` plus 35 days)
the third condition means: an epoch can take a job only while its seal
window has at least as long left as the job's `end_bound` is beyond 28
days after the create. For a managed job that is always so. For a Pool
order of the longest lifetime, 28 days, it is 25 hours.

Step 1 makes the next epoch when no held epoch has more than four days of
seal window left, and advertises it half an hour later. That is nearly
three days before the old one stops taking the longest orders. (With 24
hours, which the constant was at first, the longest Pool orders would find
no usable epoch for about an hour and a half every week.) A change of the
constant changes nothing else of step 1: an epoch's own times are in its
record, and instances with different constants work together. None of them
makes an epoch while the list names both images. After that only instances
of the image that it still names make one, by that image's constant.

## What a batch says about itself

From this step, every batch object that the API returns says how the batch
is protected:

| Field | Value | Meaning |
| --- | --- | --- |
| `sealed` | `true` | created sealed; its answers are sealed to the customer |
| `sealed` | `false` | an unsealed batch: protected at rest under the held key, readable inside an enclave that holds the epoch |
| `provider_native` | `true` | an unsealed batch that was uploaded to a model provider as a file to get the provider's batch price. It is never set on a sealed batch |

Public text uses the same three words for the same three things, and makes
the claim of `sealed-batches.md` for sealed batches only.

## What stays visible for a sealed job

To a party that can read storage: the batch id, the epoch, the owner's key
hash, the model or grade, the number of requests, sizes, which items have
an answer and when it was written, the run names of a Pool job, the record
(status, counts, times, totals), and the final summary. Not the requests,
not the answers, not the result key, not `custom_id`s.

To the control plane, for each item: the key's tag, the model, token
counts, timing and the provider chosen, as for any request. For a Pool
job, the order's terms and each request's size bounds.

On the network, and to whoever has the gateway's TLS key: sizes and
timing; and of a create that was refused, the stage at which it was
refused (not in its form; a request that did not open, and its position;
a request that was not valid) and the length of the sealed detail. Not
which request was not valid, and not which rule it broke. At the
provider: the request and the answer.

To the enclave: everything, while it validates the create and while an
item runs. That is the trust the attestation carries.

## Limits, answers and log lines

| Thing | Limit |
| --- | --- |
| Create body | 10 MiB full serialized HTTP body as today, roughly 7.5 MiB of requests before base64 minus envelope and per-item overhead |
| Requests per batch | 50,000 as today |
| Header | 4 KiB |
| `TR-Sealed-Header` and `TR-Sealed-Enc` together | 8 KiB |
| One answer before sealing | 64 MiB as today |
| Final summary | 4 MiB (a managed job's is under 1 KiB; a Pool job's grows with `kept`) |
| Stored receipt | 4 KiB |
| `seal` object in an answer, signed refusal | 4 KiB each |
| An answer that hands a stored receipt on, the body of `409 sealing_key_expired` | 4 KiB each; a client checks the size before it parses either |
| The reply to a create (`202` or `200`) and a read of a running job | 64 KiB; a client checks the size before it parses it. A `200` with no `status` is a stored receipt handed on, whatever other members it has, and holds to its 4 KiB |
| The body of any other `400` | read with the 16,438 bytes of the `400 sealed_request_rejected` body, checked before it is parsed, whatever its code |
| The body of `400 sealed_request_rejected` | 16,438 bytes: the detail's 16 KiB and the 54 bytes around it; a client checks the size before it parses it |
| An answer as the finished-answers branch returns it | 256 MiB, as the stored answer |
| Plaintext of a validation error's detail | 8 KiB; its `message` at most 4096 bytes, cut at a character boundary to fit |
| Deletion marker | 4 KiB |
| A read looks for the deletion marker | a look at most 5 minutes old |
| Answers served | 7 days from the job's end; the objects are removed when the deletion task next reaches the job |
| Deletion task | each run at most 4 minutes, in name order from where the last one stopped |

| Case | Answer |
| --- | --- |
| A `seal` block while `sealedCreateMode` is `off` | `400`, as an unknown field today |
| A sealed body that is not in its form | `400` |
| A result key that the suite cannot seal to | `400 result_key_unusable`, before anything is opened |
| A create whose id has a record or a final summary | from an instance that may use the epoch: `200`, the batch as it is, with the receipt. From one that may not: the stored receipt handed on if there is one, and otherwise an answer that says nothing about the batch (`409 sealing_key_unknown`, `503 sealing_key_unavailable`) |
| The key id is no held epoch's | `409 sealing_key_unknown`. It says nothing about whether the batch exists |
| The epoch's seal window has closed, or it cannot take the job's hard end, and neither a record nor a summary is under the id | `409 sealing_key_expired`, with the signed refusal: that instance's word, and no proof that the batch does not exist |
| The instance holds the epoch and may not use it now | `503 sealing_key_unavailable`, `Retry-After: 5` |
| A request does not open | `400 sealed_request_invalid`, with the index |
| An opened request is not valid | `400 sealed_request_rejected`, the same clear bytes whatever was wrong, and the detail sealed to the result key: which request, which rule, today's text |
| The same sealed body again | as for a create whose id has a record or a final summary; `410` if it was deleted or given up since |
| A read of a sealed job without the two headers | `400 sealed_header_required` |
| The two headers do not hash to the id, or name another owner | `404` |
| A read (including `partial=1`) or a delete of a job that has a deletion marker | precedes expiry, summary, and lost marker. For its owner `410 batch_deleted` (a delete: `200`), also when nothing else of the job is left, and for anyone else `404` |
| A delete of a job that has not ended, or that is being finished | `409 batch_not_finished` |
| A delete while `sealedDeleteMode` is `off` | `404`, as an unknown route today |
| A delete of a job of format 2 | `409 batch_format_old` |
| A read of an ended job (finished sealed, finished unsealed schema 1 or 2, or given up with a lost marker, plain or `partial=1`) after 7 days from the earlier of object time and store time, with `sealedDeleteMode` `on` | for its owner `410 batch_expired`, and for anyone else `404` (owner checked first, no age refusal with `sealedDeleteMode` `off`) |
| A read of a sealed job given up before it ended (within 7 days, or with `sealedDeleteMode` `off`) | for its owner `410 sealing_key_lost` with `"partial":true`, or with `partial=1`, `200` with the answers that exist (`"sealed":true,"partial":true`, `results`, no `final`). For anyone else `404` (owner checked first) |

Log lines, none with a request, an answer, a header, a key or a
`custom_id`: `batch.sealed_created` (batch id, epoch, count, kind),
`batch.sealed_refused` (a fixed word for the stage at which the create
was refused, never the rule of a validation; at most one a second for
each word), `batch.receipt_repaired` (batch id, `missing` or `wrong`),
`batch.final` (batch id, status, counts), `batch.hard_end` (above),
`batch.deleted` (batch id, `owner` or `age`).

## Order of releases

1. **The reader.** An image that reads schema 2, serves the
   finished-answers branch, and honours a deletion marker that it finds,
   with both switches at `off`. It needs `sealedStorageMode` `held` in
   production first (`sealed-batches-rollout.md`). It writes nothing
   new, so the image before it is still a way back.
2. **`sealedDeleteMode` `on`**, in a later release, when no image older
   than the reader runs anywhere. From this image on the delete route is
   open and the 7 days apply to ended jobs. From here on a rollback goes
   no further back than the reader: an older image does not know a
   deletion marker, and would serve again a job whose deletion was
   answered.
3. **`accept`**, in a release after that, under the same condition. The
   same floor then holds for a second reason: an older image passes
   every schema 2 job over.

A job created sealed stays sealed in every image: an image that does not
know schema 2 does nothing with it.

## Tests for step 3

- **Byte formats**: fixed vectors for the header, the batch id, a sealed
  request, the receipt, an answer, its signature, a final summary and a
  deletion marker, for both suites, first written by a second
  implementation made from the design documents alone (Appendix C and the
  parts of Appendices A and B it uses). The same vectors drive the
  SDKs of step 4. The gateway seals and opens with Go's `crypto/hpke`,
  which takes no given randomness, and production code keeps it. The
  tests reproduce the sending side of the vectors with
  `crypto/mlkem/mlkemtest.Encapsulate768` and `crypto/ecdh` and a key
  schedule of the tests' own, pinned to RFC 9180's and draft-ietf-hpke-pq's
  published vectors.
- **Off is step 2.** With the switch off a `seal` block is refused with
  the bytes of today's unknown-field answer, and a job the image creates is
  stored as step 2 stores it.
- **Sealed stays sealed**: for every way a sealed create can fail, and for
  every rule of validation with a request made to break only that rule,
  no byte that came from a request is in the clear part of the answer (the
  test seals requests whose every value is a marker string and searches
  the answer for the markers), nothing is in a log line, and nothing was
  written or registered. The clear part of a validation error is the same
  bytes for every rule and for every position of the request that broke
  it. The sealed detail verifies, opens under the result key and holds
  the position, the rule's word and today's text; moved to another batch
  it does not verify. A source test pins that the code that opens sealed
  requests is reached from the sealed create alone.
- **The header binds**: a body sealed for another owner, endpoint, model,
  count, result key or `pool` block does not open; a request left out,
  repeated or moved does not open; a create by another API key than the
  header's owner is refused.
- **A result key that cannot be sealed to**: an X25519 key of small order,
  an X-Wing key whose ML-KEM-768 part is not reduced and one whose X25519
  half is of small order are each `400 result_key_unusable`, before
  anything is opened, written or registered.
- **One identity**: the same body twice is one job and one registration,
  also when the first attempt stopped at each point of the create, before
  its first record included (a manifest alone, a manifest and an input),
  and with two attempts at once; another header for a stored id is
  refused. After the seal window has closed, an instance that holds the
  epoch answers the same body with the batch and the receipt.
- **The stored receipt**: a create that stopped between its record and
  the stored receipt is accepted, and the next create of the same body, a
  worker's claim and the finisher each write the stored receipt; one that
  was removed is written again; one that somebody put there (another
  batch's, other bytes) is replaced by the first holder that touches the
  job. An instance without the epoch hands a stored receipt on and adds
  nothing of its own; with none stored it gives an answer that says
  nothing about the batch, also when a record and a summary are there; a
  receipt that somebody put there, handed on, is refused by the reference
  client. No receipt is signed for a job that was not checked with the
  epoch.
- **What an answer proves**: a refusal is signed only by an instance that
  found neither a record nor a summary under the id; `sealing_key_unknown`
  is never signed; a signed refusal verifies for its batch id, header and
  reason and for no other. With a stand-in gateway that accepts a body on
  one instance and signs a refusal for the same body on another, the
  reference client ends with one batch, which it finds by its id, and
  seals nothing a second time by itself.
- **The receipt**: verifies for the epoch that opened the create, and for
  no other; is the same bytes when the create is sent again, and in a
  read of the running job.
- **Nothing opens a finished answer**: after an item is stored, the enclave
  holds neither its plaintext nor a key that opens it; the test's keyring
  cannot open a stored answer by any operation it has.
- **Never provider-native**: a sealed job is not submitted to a provider's
  batch API on any path, and no label of a request reaches the control
  plane.
- **Finishing**: every index has an answer; a stop after each of the five
  steps is taken up from the active record and ends with the same stored
  state; two instances at once store one summary; the input is gone after
  the end; a planted object at the summary's name that does not verify,
  or that verifies for another batch, finishes nothing, deletes nothing
  and is replaced; no finisher or worker starts a write for a job later
  than 90 seconds after the look that last showed it clear (a write that
  was already sent may land later, and the deletion task removes it);
  `ended_at` is the time of finishing for a job finished in time and the
  hard end for one finished late; an unsealed job of schema 1 is finished
  as step 2 finishes it.
- **The finished-answers branch**: with a keyring that holds no epoch at
  all, a finished job is served whole and deleted on request; a caller
  with another key, another header or another id gets `404`; a missing
  answer fails the read; an object under the job's prefix that the summary
  does not name is not returned.
- **The client's checks**, run by a reference client made from this
  document: an answer of another batch, of another index, of another run,
  a changed byte, a shortened set, a repeated answer, a forged summary, a
  summary of another epoch and a summary whose `kept` does not name every
  index are each refused; the whole set in another order is accepted, and
  each answer of the API reads the same with its members in another order
  and with white space.
- **Deleting**: before the end, and while the active record is still
  there, `409`; after it the marker comes first, a read is `410` from the
  first look that sees it, a stop after each step is completed by the
  task, a stale active record is removed, and a second delete is `200`; a
  given-up job can be deleted; a job of format 2 is refused. A second
  delete on another instance, with every object of the job gone and with
  a keyring that holds no epoch, is `200` for the owner of an unsealed
  job and of a sealed one, and `404` for another key; so is a read, with
  `410`. For the marker of a sealed job and for that of an unsealed one
  alike: without the two headers the marker's `owner` decides and no
  header is asked for; with one header and not the other, or with two
  that do not hash to the id or name another owner, `404`. A marker
  under another name than its `batch_id`'s names nothing.
  With
  `sealedDeleteMode` `off`: the route is today's `404` byte for byte, no
  read is refused for age, the task marks nothing and removes nothing by
  its own decision, and a deletion marker that is there is honoured and
  its job's objects are removed.
- **The seven days**: a read of an ended job (finished sealed, finished
  unsealed schema 1 or 2, or given up with a lost marker, including
  unsealed, sealed plain, and `partial=1`) answers `410 batch_expired` to
  its owner 7 days after the earlier of the object's time (`ended_at`,
  `finalized_at`, or lost marker `at`) and its store time, with no
  deletion marker and the deletion task stopped. Owner checks run before
  revealing `410 batch_deleted`, `410 batch_expired`,
  `410 sealing_key_lost`, `400 sealed_header_required`, or partial read
  errors (`404` to non-owners). A deletion marker takes precedence over
  expiry, summary, and lost marker (including `partial=1`). With
  `sealedDeleteMode` `off`, no read is refused for age. A job finished
  late counts from its hard end, which the finished-answers branch and
  the task take from the summary's `ended_at`, with a keyring that holds
  no epoch and no manifest at hand; a summary, finished record, or lost
  marker written again with the same bytes, so that the store's time of
  it is new, is still refused by its own time, and one whose own time is
  wrong is refused by the store's; the task removes a given-up job's
  input at once and its answers after 7 days; a format 2 record is
  passed over; planted names delay the task and do not stop it.
- **The hard end**: no request starts inside the margin; no worker sends
  an answer after the end; error answers are written no earlier than 45
  seconds after it. When a real answer and an error answer are written
  for one item of a managed job, in either order, exactly one stands,
  nothing is replaced, and the finisher counts the one that stands: a
  real answer that landed first is counted as itself, and one that lost
  is named in the line. For a Pool job an answer of another run that
  lands after the finisher's is not kept, and is named in the line. Each
  row of the table of what the end can leave produces its word in the
  line; a job nobody held is finished by the next worker.
- **Epochs**: each condition alone; the two minutes of grace open a sealed
  create and do not extend the hard end's rule; with the rotation constant
  at four days a usable epoch exists at every moment for every lifetime.
- **Schema**: an image of step 2 passes a schema 2 job over and leaves it
  byte for byte; every rewrite by one image of this step verifies in
  another.
- Every refusing test is shown to fail when its check is removed.

## Decisions this document takes

Each is the author's recommendation where the earlier documents left room.
The owner may want another answer; none is built yet.

| Decision | Taken here | The other way |
| --- | --- | --- |
| The hard end | 1 hour after a managed deadline; 25 hours after a Pool order's lifetime | Shorter for Pool would end spot runs of large batches early; longer needs longer epochs |
| Rotation of epochs | at four days of seal window left, not one | Keep one day and accept that the longest Pool orders are refused for about an hour and a half a week, and that a release that does not end can stop sealed creates after a day |
| The input | deleted when the job ends | Kept with the answers for the 7 days; nothing needs it |
| Deleting | finished jobs only | A cancel route for running jobs is its own piece of work, with money in it |
| The summary | in the clear, signed | Under the held key it could not be served after the key is lost |
| A validation error of a sealed create | one code in the clear; which request, which rule and the text sealed to the result key | Today's text in the clear, or only the position and a word for the rule, would show something of the requests to whoever holds the gateway's TLS key |
| The receipt | also stored in the clear, so that an instance without the epoch can hand it on; every holder that touches the job writes it again when it is missing or wrong | Only holders of the epoch could show it |
| A signed refusal | one instance's word; no client seals again by itself on it | Let it stand for "this batch does not exist"; that takes a note of every create that the bucket's writer cannot change |
| A real answer that meets the finisher's error answer at the hard end | whichever counts first stays; a real answer that lost is named in the line | Let the real answer take the error's place; then a summary that was already signed is wrong |
| A charge for an item that was not delivered at the hard end | given back by a person, from the line and the books | An automatic refund at the control plane, by batch and item: more code where money moves |
| When deleting starts | a switch of its own, turned on one release after the reader | With the reader; then a deletion that was answered is taken back by a rollback |
| A job finished late | counts as ended at its hard end | Seven days from the late finish could run past the epoch for an unsealed job |
| A job given up before its end | the answers it has can be fetched, marked partial | Refuse them; then work that was paid for is lost with the key |
| Where the read's header goes | two request headers on `GET` | A `POST` route for reads; keeps the header out of intermediaries' header logs, of which there are none inside the enclave's TLS |

---

# Appendix C: byte formats for step 3

`canonical`, `F` and the field types are those of Appendix A of
`sealed-batches.md`; `text` also covers what Appendix B says it covers.

| Structure | Label | Fields in order |
| --- | --- | --- |
| header (used as is: the `info` of the create's HPKE context) | `trustedrouter-sealed-v1/batch-header` | `v` u64 (1), suite text, key id text (32 hex), endpoint text, model text, `count` u64, owner text (64 hex), `seal_id` id16, result suite text, result public key bytes, the `pool` block as bytes (empty for a managed job) |
| `pool` block inside the header | `trustedrouter-sealed-v1/batch-header-pool` | `max_price` text, `finish_within` text, `on_deadline` text, `min_privacy` text, each exactly as the create sends it, with `on_deadline` `spot` and `min_privacy` `confidential` written out when the create leaves them out. `finish_within` `instant` stays `instant`, although the manifest keeps `60s` |
| header hash | | SHA-256 of the header |
| batch id (the first 16 bytes of the SHA-256, in hex, after `batch_` or `batch_pool_`) | `trustedrouter-sealed-v1/batch-id` | header bytes, `enc` bytes |
| additional data of sealed request `i` | `trustedrouter-sealed-v1/batch-item` | `i` u64 |
| receipt (signed as is) | `trustedrouter-sealed-v1/batch-receipt` | batch id text, the header hash as a hash |
| refusal (signed as is) | `trustedrouter-sealed-v1/batch-refusal` | batch id text, the header hash as a hash, reason text |
| `info` of a validation error's sealed detail | `trustedrouter-sealed-v1/batch-create-error` | batch id text, the header hash as a hash |
| signature input of a validation error's sealed detail (signed as is) | `trustedrouter-sealed-v1/batch-create-error-sig` | batch id text, the header hash as a hash, the SHA-256 of `enc` as a hash, the SHA-256 of the ciphertext as a hash |
| `info` of an answer's HPKE context | `trustedrouter-sealed-v1/batch-answer` | batch id text, the header hash as a hash, index u64, `count` u64, run text (empty for a managed job) |
| answer signature input (signed as is) | `trustedrouter-sealed-v1/batch-answer-sig` | batch id text, the header hash as a hash, index u64, `count` u64, run text, the SHA-256 of `enc` as a hash, the SHA-256 of the ciphertext as a hash |
| summary signature input (signed as is) | `trustedrouter-sealed-v1/batch-final` | batch id text, the SHA-256 of the summary's stored bytes without the `sig` field, as a hash |

The create's HPKE context is base mode with the suite the header names,
empty `psk`, the header as `info`. Request `i` is the context's `i`-th
message. An answer is one single-shot HPKE message to the result key with
the suite the header names for it, the `info` above and empty additional
data. A validation error's detail is sealed the same way, with its own
`info`. Everything it says (the position, the rule, the text) is in its
plaintext, so the signature over the ciphertext covers all of it, and
nothing of it has to be trusted from the clear part of the answer.
Signatures are Ed25519 by the epoch's result-signing key. Each
label is used for exactly one kind of message, so a signature made for
one kind never verifies as another. The
summary's bytes "without the `sig` field" are the stored bytes before
`,"sig":` followed by the closing brace, as for step 2's side field.
`info` is always the whole structure above, whatever its length; a client
whose library limits the length of `info` carries RFC 9180's key schedule
itself (step 4, "Suites").

A text in the header is as the create has it, the JSON string as
decoded, and has to be made of printable ASCII characters other than the
quotation mark and the backslash: a create whose endpoint or model holds
another character, or is longer than a manifest allows, is refused,
sealed or not, as step 2 refuses it in `held`. The owner is step 2's: the
SHA-256, in lower-case hex, of the API key as the gateway takes it (the
value after `Bearer ` in `Authorization`, or the trimmed `x-api-key`).

**Runs and `kept`.** A run's name is `<generation>-<n>`
(`batch-api.md`): each part a decimal integer within int64's range (at
most 9223372036854775807), since the gateway writes both as int64,
written in digits only, with no sign and no leading zero, and `n` at
least 1 (`9-1` and `9223372036854775807-1`; not `1-0`, `01-1`, `+1-1`,
`-1-1`, `1--1`, `9223372036854775808-1` or `1-9999999999999999999`).
An answer's `run` is empty exactly when the batch id is `batch_`
and 32 hex digits (a managed job), and a run's name otherwise; it is the
one text of these objects that may be empty. `kept` is present exactly
for a Pool job (a `batch_pool_` id). Its entries are in the record's
order, by the first index each names, ascending, and each run is named
once. `items` is a comma-separated list of `a` or `a-b` (`a` less than
`b`), in decimal without leading zeros, ascending, neither overlapping
nor adjacent (`0-1,3`, not `0,1,3`). A reader refuses any other form, and
a client also requires `kept` to name every index from 0 to `count` minus
1 exactly once ("What the client checks").

JSON objects. Each has one spelling, by the rules of Appendix B, and a
reader checks its size before it looks at a byte.

| Object | Limit | Fields |
| --- | --- | --- |
| `seal` block of a create | 4 KiB, wherever it sits in the create | `v` 1, `suite`, `key_id` hex 32, `enc` base64, `seal_id` hex 32, `result_key` {`suite`, `public_key` base64}, `count` integer of at least 1 |
| sealed request | part of the create | base64 of a ciphertext of at least 17 bytes, a JSON string with no escape |
| `seal` object in the API's answers | 4 KiB | `epoch` hex 32, `header_hash` hex 64, `receipt` base64 of 64 bytes. `receipt` is in every one: the reply to a create, a read of a running job, a stored receipt handed on |
| stored receipt | 4 KiB | `v` 1, `batch_id`, `header_hash` hex 64, `epoch` hex 32, `receipt` base64 of 64 bytes |
| signed refusal | 4 KiB | `batch_id`, `epoch` hex 32, `reason` (`seal_window_closed` or `hard_end_beyond_epoch`), `sig` base64 of 64 bytes |
| sealed detail of a validation error | 16 KiB | `enc` base64, `ciphertext` base64 of at least 17 bytes, `sig` base64 of 64 bytes |
| plaintext of a validation error's detail | 8 KiB | not in one spelling (below): an object with `index`, `rule` and `message` |
| manifest, `v` 2 | 16 KiB | the fields of `v` 1 with `v` 2, and after `epoch`: `end_bound` integer, and when `sealed` is true `seal` {`header_hash` hex 64, `result_suite`, `result_key` base64}. What a reader checks is under "Schema 2" |
| stored answer | 256 MiB for the whole object | `v` 1, `index` integer, `run` (above: empty for a managed job), `enc` base64, `ciphertext` base64 of at least 17 bytes, `sig` base64 of 64 bytes, `state` a format 3 artifact |
| answer as returned | 256 MiB | `index`, `run`, `enc`, `ciphertext`, `sig` as stored |
| final summary | 4 MiB | `v` 1, `batch_id`, `header_hash` hex 64, `epoch` hex 32, `status` (`completed`, `expired`, `cancelled` or `failed`), `count`, `completed`, `failed`, `created_at`, `finalized_at`, `ended_at` integers (`ended_at` not later than `finalized_at`), `usage` {`prompt_tokens`, `completion_tokens`, `cost_microdollars` integers, `is_byok` true or false}, for a Pool job only `kept` [{`run`, `items`}] (above), `sig` base64 of 64 bytes |
| deletion marker | 4 KiB | `v` 1, `batch_id`, `owner` hex 64, `by` `owner` or `age`, `at` integer of at least 1 |

**The answers that carry these objects.** The body of
`409 sealing_key_expired` is
`{"error":{"code":"sealing_key_expired","refusal":{..}}}`, with the
signed refusal in its one spelling; the refusal's `reason` is not
repeated outside it. The body of `400 sealed_request_rejected` is
`{"error":{"code":"sealed_request_rejected","detail":{..}}}`, with the
sealed detail in its one spelling ("What the enclave does with a sealed
create", step 7). An instance that hands a stored receipt on answers
`200` with `{"id":"batch_..","sealed":true,"seal":{..}}`; a client takes a
`200` with no `status` for this answer, whatever other members it has.
The 409 body and the handed-on answer are at most 4 KiB each, and the 400
body at most 16,438 bytes, the detail's 16 KiB and the 54 bytes that the
gateway writes around it; a client checks the size before it parses one.
A read of a finished job is
`{"id":..,"status":..,"sealed":true,"final":{..},"results":[..]}` and
may hold other members of a batch object. A read with `partial=1` of a
job given up before it ended is a `200` with
`{"id":..,"sealed":true,"partial":true,"results":[..]}` and no `final`.

Every answer of the API that a client receives, these among them, is
read as ordinary JSON, as stock JSON parsers read it, by these rules:

- Its bytes are valid UTF-8 with no byte order mark, which a client
  checks before it parses them, as for a detail's plaintext (below). A
  JavaScript client reads the answer's bytes and decodes them with a
  fatal `TextDecoder` with `ignoreBOM: true`, not with `response.json()`.
  A Python client decodes them itself, strictly
  (`raw.decode("utf-8")`), and does not hand them to `json.loads`, which
  decodes bytes as `utf-8-sig` and so strips a byte order mark (and lets
  an encoded surrogate through), nor to `requests`'s `.json()`. Without a
  JSON Content-Type `.json()` strips a byte order mark too and reads an
  invalid byte in a guessed charset; with the gateway's
  `application/json` it refuses a byte order mark and reads an invalid
  byte as U+FFFD. Neither is the rule.
- Its members come in any order, with white space between its tokens as
  today's, and of a member given twice the last counts. A member other
  than those shown is ignored, in the 409, 400 and handed-on bodies as in
  a read (whose other members are those of a batch object), except
  inside an object that is written again (below), which refuses one.
- Member names are compared exactly, after JSON's escapes are read:
  `Refusal` is not `refusal`, and `re\u0061son` is `reason`. A Go client
  does not rely on `encoding/json`'s matching of struct fields, which
  ignores case.
- Only an object that a client hashes or verifies is written again, from
  the parsed members, in its one spelling (one that lacks a field or has
  another cannot be, and is refused), and those are the bytes it checks:
  the `seal` object, the refusal (whose bytes the sealed job file keeps,
  step 4), the sealed detail, the summary from `final` and each answer
  from `results`. An integer of such an object is read by its IEEE 754
  binary64 value and written back as an integer, so `3.0` and `0e0` are
  3 and 0; a value that is not whole, or is outside the field's range, is
  refused.

So neither a member given twice nor a number in another form can change
what verifies. Wherever stored bytes are read in their one spelling, its
rules hold, and a member given twice is refused.

**The plaintext of a validation error's detail** is JSON in UTF-8 as a
JSON parser reads it, not in one spelling. Its bytes must be valid UTF-8,
and every client checks that explicitly before it parses them: in Go
`utf8.Valid` on the bytes, in JavaScript a `TextDecoder` that is fatal and
keeps a byte order mark (`ignoreBOM: true`), in Python a strict decode
(not `json.loads` on the bytes, which strips a byte order mark).
Go's JSON parser, and JavaScript's decoder when it is not fatal, would
otherwise read an invalid byte as U+FFFD. A byte order mark is not white
space, and is refused. Member names
are compared exactly, after JSON's escapes are read (`Index` is not
`index`; `\u0069ndex` is). Of a member given twice, the last counts. Any
other member is ignored. `index` is judged by its IEEE 754 binary64 value,
the value every SDK's JSON parser gives: a number whose binary64 value is
a whole number from 0 to `count` minus 1 is accepted (`1.0`, `1e0`,
`10e-1` and `1.0000000000000001` are 1; `1e-400` is 0); a number whose
binary64 value is not whole (`1.5`, `0.9999999999999999`), is outside that
range, or overflows to infinity (`1e400`) is refused, and `true` and `"1"`
are not numbers. `rule` is 1 to 64 of the characters `a` to `z`, `0` to
`9` and `_`. `message` is a string of at most 4096 bytes in UTF-8; an
escape that names a lone surrogate (`a\ud800b`) is not an invalid byte: it
is read as U+FFFD and counts as its 3 bytes, as Go's JSON parser reads it
(JavaScript's `JSON.parse` keeps the lone surrogate, which writing the
string as UTF-8, or `toWellFormed()`, makes U+FFFD), while two escapes
that make one character (a surrogate pair) are that character. A client
refuses a detail that lacks one of the three or breaks one of these rules,
and one whose plaintext is over 8 KiB. It shows `rule` and `message` and
decides nothing by them. The enclave cuts `message` at a character
boundary to at most 4096 bytes and to a plaintext of at most 8 KiB; where
the cut falls is not fixed.

The suites are the two of Appendix A. An encapsulation is 32 bytes for the
X25519 suite and 1120 for X-Wing; a public key 32 and 1216. A result key
that its suite cannot seal to (a trial encapsulation to it fails) is
refused at the create ("What the enclave does with a sealed create",
step 2).
