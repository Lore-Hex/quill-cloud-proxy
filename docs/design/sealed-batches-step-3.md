# Sealed batches, step 3: sealed requests and answers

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

- **Secrecy from the model provider.** The enclave sends each request to a
  provider. A provider that is not an enclave sees it, and so may the
  operator through its account with that provider. A customer who wants
  more asks for confidential routes only (for a Pool job, `min_privacy`
  `confidential`, the default).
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
   customer wrote. What an answer about a sealed batch says in the clear
   is limited to what "What stays visible for a sealed job" lists.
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
   before the first image that writes it.

## The switch

| `sealedCreateMode` | A create with a `seal` block | New jobs |
| --- | --- | --- |
| `off` | refused exactly as an unknown field is today (`400`) | as step 2 |
| `accept` | accepted | every new job, sealed or not, is written in schema 2 |

`sealedCreateMode` is a compiled constant in `cmd/enclave`. It is `accept`
only in an image whose `sealedStorageMode` is `held`; a test refuses any
other combination of the three switches. An image that carries this code
reads schema 2, serves the finished-answers branch and runs the deletion
task whatever its own switch says: the switch is about what a create may
start, as in step 2.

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
   has it can read the answers, and without it nobody can.
3. **The header.** The canonical bytes of what must never change about the
   batch (Appendix C): the suite and the id of the sealing key, the
   endpoint, the model, the number of requests, the owner (the SHA-256 of
   the API key, in lower-case hex, as the gateway computes it), a random
   16-byte seal id, the result key, and the `pool` block if there is one.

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
key's private half, and the epoch's `result_signing_key`. Together they
are the **sealed job file**. Without the header and `enc` the finished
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

- The order of the top-level fields is fixed as today: `endpoint`, `model`,
  then `seal`, then `pool` if there is one, then `requests`. With a
  `seal` block every element of `requests` is a string; without one,
  every element is an object, as today. A mix is refused.
- `seal` has exactly the fields shown, in that order. Base64 is the
  standard alphabet with padding. `count` equals the length of `requests`.
- The owner is not sent: the gateway computes it from the caller's API key
  and builds the same header. A client that sealed under another key's
  hash gets a ciphertext that does not open.
- Limits: the 32 MiB body and the 50,000 requests of today. Base64 makes
  the ciphertext a third larger, so about 24 MiB of requests fit. A `pool`
  block is allowed under the rules of today's Pool batches, and its fields
  are bound by the header.

## What the enclave does with a sealed create

1. Authenticates the caller as today.
2. Reads the body strictly. A `seal` block while the switch is `off`, a
   field out of place, a wrong length or a mix of kinds is `400`.
3. Builds the header from the request and the caller's key hash, and
   computes the batch id. Neither needs a key.
4. **Looks for what is stored under that id, before it tries to open
   anything.**
   - A deletion marker or a lost marker: `410 batch_deleted` or
     `410 sealing_key_lost`. A batch that was deleted or given up is not
     started again by sending its body again.
   - A stored receipt (below), a record or a final summary: the batch was
     accepted. The answer is the batch as it is now, with the stored
     receipt, without opening, writing or registering anything. This
     needs no epoch, so it is the answer of every instance, also after
     the epoch's seal window has closed and on an instance that never held
     the epoch. If the instance may use the epoch it also checks that the
     stored manifest carries this header's hash; a job with this id and
     another header hash is `409 batch_id_conflict`, which cannot happen
     by accident.
   - A manifest without a record: a create of this batch was begun and did
     not get to its record. It is taken up again in step 9.
   - Nothing: a new create.
5. Opens a recipient context for `key_id` with `enc` and the header (step
   1's `NewRecipient`).
   - No held epoch has that key: `409 sealing_key_unknown`, and the
     instance asks its peers for epochs (step 1's request, at most once in
     30 seconds). This says nothing about the batch: another instance may
     hold the key, and may have accepted this very create.
   - The epoch's seal window closed more than two minutes ago, or the
     epoch cannot take the job's hard end ("Epochs"): the enclave, which
     found nothing under the id in step 4, answers
     `409 sealing_key_expired` with a **signed refusal**: the epoch's
     signature over the batch id and the reason (Appendix C). It is the
     enclave's word that it found no batch with this id and made none.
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

       {"error":{"code":"sealed_request_rejected","index":<i>,
                 "rule":"<a fixed word>",
                 "detail":{"enc":"..","ciphertext":"..","sig":".."}}}

   `index` is the request's position, which the header's count already
   shows. `rule` is one of a fixed list of words that name the rule that
   failed (`duplicate_custom_id`, `streaming_not_allowed`,
   `unsupported_parameter`, `model_mismatch` and so on), none taken from
   the request. `detail` is today's full error text, sealed to the
   result key as an answer is and signed by the epoch (Appendix C), so
   that the customer and nobody on the way can read which value was
   wrong. Nothing of it is logged.
8. Fixes the job's hard end and checks it against the epoch ("The hard
   end", "Epochs").
9. Writes the manifest, the input and the record, and for a Pool job
   registers the order, in the order and under the rules of step 2,
   "Creating a job", with one difference. Step 2's ids are random, so an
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
   - Only the attempt whose write created a Pool job's registering record
     registers the order. Any other answers from the record as it is.
   Two attempts at once settle by these create-only writes, and neither
   removes an object of the other. The input is the opened requests under
   the held key, as an unsealed job's input is. The recipient context and
   the opened requests are dropped from memory when the create returns.
10. Writes the **stored receipt**, create-only, at
    `accepted/<batch id>.json`, beside `active/`, `jobs/` and `lost/`:
    the batch id, the header hash, the epoch and the receipt, in the
    clear. It holds nothing that the record does not show, and it lets
    every instance answer step 4 for good.
11. Answers `202` with the batch and the receipt:

       {"id":"batch_..","status":"validating", ..,"sealed":true,
        "seal":{"epoch":"<32 hex>","header_hash":"<64 hex>",
                "receipt":"<base64 of 64 bytes>"}}

The receipt is the epoch's signature over the batch id and the header hash
(Appendix C). A client that verifies it with the `result_signing_key` of
the document it sealed to knows that an enclave holding that epoch accepted
this header, and so this batch, since nothing else opens under it. A reply
without a valid receipt is not an acceptance, whatever its status code
says.

If the reply is lost, the client sends the same body again (rule 4). It
never seals the same requests a second time to find out what happened.

**What an answer proves.** An answer over TLS proves nothing by itself:
whoever has the gateway's TLS key can make any status code. Only two
answers of a create are evidence, because the epoch signed them: the
receipt (the batch was accepted) and the signed refusal (an enclave
holding the epoch found no such batch and made none). Everything else,
`sealing_key_unknown` and a missing reply among it, leaves the create
**uncertain**: the batch may exist and may be running. A client keeps an
uncertain create as it is, reads its id and sends the same body again;
it does not conclude that the batch was refused. Step 4 says what the
SDKs do.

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

The record inside the envelope keeps today's fields and gains `sealed`
(true or false) and `end_bound`, which have to equal the manifest's, like
the other copies.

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

1. Every index has an answer. For an item that never ran, or whose run did
   not end before the hard end, the worker writes an error answer saying
   so (`batch_item_not_run`), sealed and signed like the others ("The hard
   end" says when it may).
2. The final summary is written create-only at `final/<batch id>.json`,
   beside `active/`, `jobs/` and `lost/`:

       {"v":1,"batch_id":"..","header_hash":"<64 hex>","epoch":"<32 hex>",
        "status":"completed","count":<n>,"completed":<a>,"failed":<b>,
        "created_at":<unix>,"finalized_at":<unix>,
        "usage":{"prompt_tokens":..,"completion_tokens":..,
                 "cost_microdollars":..,"is_byok":false},
        "kept":[{"run":"..","items":"0-41,43"}],
        "sig":"<base64 of 64 bytes>"}

   `kept` is present for a Pool job and says, in the form the record keeps
   it, which run's answer counts for each item. The epoch signs the
   summary's bytes (Appendix C). The summary is not encrypted: it holds
   what the job record shows in the clear today, and nothing of a request
   or an answer. A managed job's summary is under 1 KiB. A Pool job's
   grows with `kept` as its record does: for 50,000 requests, each kept
   from another run, about 2.4 MB. The limit is 4 MiB.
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
create-only write, and only one summary that verifies is ever stored.

Every write and every deletion of these steps asks first what step 2 asks
of a worker: the permission, and that the job is clear. From this step on
a job is **clear** only when it has neither a lost marker nor a deletion
marker; the look that gives a worker its 90 seconds looks for both.

Once the summary exists, **nothing about the job's answers needs the
epoch any more**. If the epoch is lost after the summary was written and
before steps 3 to 5 were done, the deletion task (below) removes the
input and the state objects by their names an hour after the summary's
time; the finished record is then never written, and nothing needs it.

An unsealed job is finished as in step 2, and then its input and state
objects are deleted and its active record last, in the same order.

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
| 2 | With the two headers: the batch id that they hash to is the id asked for, and the header's owner is the hash of the caller's API key | `404`, as for an unknown batch |
| 3 | The job's deletion marker, with a look at most five minutes old | `410 batch_deleted` if there is one |
| 4 | With the two headers: the final summary | if it exists and the job's 7 days are not over, the **finished-answers branch** below; if they are over, `410 batch_expired` |
| 5 | The job's lost marker, as in step 2 | `410 sealing_key_lost` to the owner, `404` to others; with the two headers see "A lost key and a sealed job" |
| 6 | The record, by the table of step 2, "Which path a job takes", with the six checks | as in step 2 |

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

- The names it reads follow from the batch id, the index and, for a Pool
  job, the run that the summary's `kept` names for that index, which has
  to be a well-formed run name. It reads nothing else.
- It verifies nothing about the summary or the answers itself. It cannot:
  that would need the epoch. The client does (below). What the instance
  did check is in steps 2 and 3: the caller is the owner that the batch id
  is bound to.
- If an answer is missing, or an object is not in its one spelling, the
  read fails as a storage failure does today. It never returns a partial
  set as if it were whole.

**A job that is still running** is read through step 6 and answered with
its status and counts and no results, as today, with
`"sealed":true,"seal":{"epoch":"..","header_hash":".."}` added.

**What the client checks** on a finished job, with nothing but its sealed
job file:

1. The summary's signature, with the epoch's `result_signing_key`; its
   `batch_id` and `header_hash` are the client's own; its `count` is the
   header's.
2. There is exactly one answer for every index from 0 to `count` minus 1.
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

1. The caller is authenticated, and is the owner: for a sealed job by step
   2 of "Reading", which needs no epoch; for an unsealed job by the five
   checks of step 2, which need it. So an unsealed job whose epoch is lost
   cannot be deleted by its owner; the seven days remove it.
2. The job has ended, and nobody is finishing it: its final summary or
   its finished record exists **and its active record is gone**; or it
   has a lost marker. Otherwise `409 batch_not_finished`, with a
   `Retry-After` when the job is being finished. Stopping a running job
   is a cancel, and this step adds none.
3. The **deletion marker** is written create-only at
   `deleted/<batch id>.json`:

       {"v":1,"batch_id":"..","by":"owner","at":<unix>}

4. Once a write or a read has shown the marker, the answer is `200` with
   `{"id":"..","deleted":true}`. From the first look that sees the marker,
   every read of the job is `410 batch_deleted`, whatever else is there:
   a deletion marker comes before a lost marker.
5. The instance removes the job's objects: everything under the job's
   artifact prefix, its final summary, its stored receipt, its finished
   record, and an active record if one is there. What it does not get
   done, the deletion task does.

The marker stays until the bucket's deletion age, so that a later read is
answered with `410` and not with `404`. It holds no content. Deleting is
idempotent: a second `DELETE` finds the marker and answers `200`.

No worker writes anything for a job that has a deletion marker ("clear",
above). A write that was already on its way when the marker was written
can still land; the deletion task removes what it left, as it removes an
active record that appears under a deleted job.

Whoever can write the bucket can write a deletion marker, as they can
delete the objects. The marker authorizes nothing but the removal of the
objects of the job it names, by name.

## The seven days

The answers of a job that has ended are served for 7 days, and then
removed.

**When a job ended.** Three cases, and in each the time is one that the
job's own signed or authenticated object states, bounded by the store's:

| Job | Ended at |
| --- | --- |
| finished by its hard end | its `finalized_at`: in the final summary (a sealed job) or in the finished record (an unsealed one) |
| finished later than its hard end, because no instance reached it in time | its `end_bound`. A job that is finished late does not get more days for it |
| given up (a lost marker) | the marker's `at` |

Beside that, the store's own time of the object (the summary, the
finished record, the marker) is an upper bound: if the store says the
object is 7 days old, the job's answers are over, whatever the object
says. An object's own time cannot be later than the store's time of it in
an honest run, and this way a wrong one cannot keep answers longer.

**Reads stop by themselves.** A read of an ended job compares the job's
end with step 1's clock and answers `410 batch_expired` once 7 days have
passed. It does not wait for a marker or for the deletion task to get
there. The finished-answers branch reads the end from the summary it is
about to hand on.

**The deletion task** removes what the reads no longer serve. It is a
fourth task beside step 2's three, of the same kind: a run of at most
four minutes, in name order from where the last one stopped, over
`final/`, the two prefixes of finished records, `lost/` and `deleted/`.

- For an ended job whose 7 days are over: it writes the deletion marker
  (`"by":"age"`) and removes the job's objects, as "Deleting" does.
- For a deletion marker: it removes what is left of that job.
- For a lost marker, at once: the job's input and state objects, by name.
  The answers that the job had sealed stay for its 7 days ("A lost key
  and a sealed job").
- For a final summary that is an hour old while the job's input or state
  objects are still there: those objects, by name.
- It needs no epoch for any of this.

Each object is deleted at the generation that was listed. A marker stays.

**What this gives, and what not.**

- Our service stops serving a job's answers 7 days after its end, by its
  own check, on every instance.
- The objects are removed when the task next reaches the job. With many
  ended jobs a round takes longer; there is no fixed time by which a given
  job's objects are gone. The bucket's own deletion age is the backstop.
  It has to be at least the longest time from a create to a hard end plus
  7 days, which is 36 days and 1 hour; the 45 days of step 2 leave room.
- Whoever can write the bucket can keep a copy, or write an object again
  so that the store's time of it is new. The check on the object's own
  time still ends the service of it; nothing ends their copy. Deletion is
  about our storage behaving as designed, as "What a sealed job gives"
  says.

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
  after its deadline and can be less than 7 days after a late end. From
  the reader's release on, such a job's answers are removed 7 days after
  its end like any other, or when its epoch expires if that is sooner.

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
  no answer is stored that was not on its way to the store by then.
- **One store timeout after the hard end**, and not before, whatever
  instance holds the job finishes it with what is stored: step 1 of
  "Finishing a sealed job", and its equivalent for an unsealed job
  (today's `expired`, with the failed-item records that today's expiry
  writes). The wait is the longest time one write to the store may take
  (45 seconds today). An answer that a worker sent to the store before
  the hard end has landed by then or never will, so the error answer that
  the finisher writes create-only for a missing item cannot take the
  place of a real one that is still coming.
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
| A request that came back and was charged in time, and whose answer could not be stored (the write failed, or had no answer) | `charged_answer_not_stored` | Nothing. Today such an item is run again without a second charge; at the hard end there is no again |
| A Pool grant that is still claimed, or whose settlement was not accepted | `pool_grant_unsettled`, with the grant's id | Ends with its lease. Its settlement is sent if the worker still can, as today; if not, the provider's work stays unpaid until a person settles it |
| A Pool order that still rests | `pool_order_cancelled` | Cancelled |
| A provider-native job of an unsealed batch that is not reconciled | `native_not_reconciled` | Cancelled at the provider if the lookup finds it; its authorizations end at the control plane as an authorization that nobody settled does |

The first two rows are the cost of having an end at all. The margin
before the hard end makes the first rare; nothing makes the second
impossible, and the text does not say so. The line is what a person
settles from, together with the control plane's own books. The finished
record keeps the job's grants and their state, as today's does, until the
job's objects are deleted.

**A lost key and a sealed job.** A sealed job whose epoch is lost before
its summary was written has answers in storage that are complete as far as
they go: each is sealed to the customer and signed. The customer can still
have them, for 7 days from the time the job was given up. A read with the
two headers of a job that has a lost marker and no summary answers
`410 sealing_key_lost` as step 2 says, and adds `"partial":true`. A second
read with the query `partial=1` returns the answers that exist, as the
finished-answers branch does, without a summary. The client verifies each
as always and knows from the missing summary that the set is not the
whole job. For a Pool job the branch returns every run's answer it finds
for an index; the client takes any one that verifies. The job's input and
state objects are removed when it is given up, and the owner can delete
its answers earlier, like a finished job's ("Deleting", "The seven days").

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
`409 sealing_key_expired`, and the client takes the newer epoch from the
key document and seals again.

With step 1's lifetimes (`open_not_after` is `seal_not_after` plus 35 days)
the third condition means: an epoch can take a job only while its seal
window has at least as long left as the job's `end_bound` is beyond 28
days after the create. For a managed job that is always so. For a Pool
order of the longest lifetime, 28 days, it is 25 hours.

Step 1 makes the next epoch when no held epoch has more than 24 hours of
seal window left, and advertises it half an hour later. With that, the
longest Pool orders would find no usable epoch for about an hour and a
half every week. **This step changes that constant of step 1 from 24
hours to 72.** Then a new epoch is advertised nearly two days before the
old one stops taking the longest orders. Nothing else of step 1 changes:
an epoch's own times are in its record, instances with either constant
work together, and the one that reaches its threshold first makes the next
epoch for all.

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

On the network: sizes and timing. At the provider: the request and the
answer.

To the enclave: everything, while it validates the create and while an
item runs. That is the trust the attestation carries.

## Limits, answers and log lines

| Thing | Limit |
| --- | --- |
| Create body | 32 MiB as today; about 24 MiB of requests before base64 |
| Requests per batch | 50,000 as today |
| Header | 4 KiB |
| `TR-Sealed-Header` and `TR-Sealed-Enc` together | 8 KiB |
| One answer before sealing | 64 MiB as today |
| Final summary | 4 MiB (a managed job's is under 1 KiB; a Pool job's grows with `kept`) |
| Stored receipt | 4 KiB |
| Deletion marker | 4 KiB |
| A read looks for the deletion marker | a look at most 5 minutes old |
| Answers served | 7 days from the job's end; the objects are removed when the deletion task next reaches the job |
| Deletion task | each run at most 4 minutes, in name order from where the last one stopped |

| Case | Answer |
| --- | --- |
| A `seal` block while `sealedCreateMode` is `off` | `400`, as an unknown field today |
| A sealed body that is not in its form | `400` |
| A create whose id has a stored receipt, a record or a final summary | the batch as it is, with the stored receipt; no epoch needed |
| The key id is no held epoch's | `409 sealing_key_unknown`. It says nothing about whether the batch exists |
| The epoch's seal window has closed, or it cannot take the job's hard end, and nothing is stored under the id | `409 sealing_key_expired`, with the signed refusal |
| The instance holds the epoch and may not use it now | `503 sealing_key_unavailable`, `Retry-After: 5` |
| A request does not open | `400 sealed_request_invalid`, with the index |
| An opened request is not valid | `400 sealed_request_rejected`: the index, a fixed word for the rule, and the detail sealed to the result key. Nothing of the request in the clear |
| The same sealed body again | the batch as it is, receipt included; `410` if it was deleted or given up since |
| A read of a sealed job without the two headers | `400 sealed_header_required` |
| The two headers do not hash to the id, or name another owner | `404` |
| A read or a delete of a job that has a deletion marker | `410 batch_deleted` (a delete: `200`) |
| A delete of a job that has not ended, or that is being finished | `409 batch_not_finished` |
| A read of an ended job after its 7 days | `410 batch_expired` |
| A read of a sealed job given up before it ended | `410 sealing_key_lost` with `"partial":true`; with `partial=1`, the answers that exist |

Log lines, none with a request, an answer, a header, a key or a
`custom_id`: `batch.sealed_created` (batch id, epoch, count, kind),
`batch.sealed_refused` (the reason's fixed word; at most one a second for
each reason), `batch.final` (batch id, status, counts), `batch.hard_end`
(above), `batch.deleted` (batch id, `owner` or `age`).

## Order of releases

1. **The reader.** An image that reads schema 2, serves the
   finished-answers branch, the delete route and the deletion task, and
   keeps `sealedCreateMode` at `off`. It needs `sealedStorageMode` `held`
   in production first (`sealed-batches-rollout.md`). From this image on
   the 7 days apply to ended jobs.
2. **`accept`**, in a later release, when no image older than the reader
   runs anywhere. From here on a rollback goes no further back than the
   reader.

A job created sealed stays sealed in every image: an image that does not
know schema 2 does nothing with it.

## Tests for step 3

- **Byte formats**: fixed vectors for the header, the batch id, a sealed
  request, the receipt, an answer, its signature, a final summary and a
  deletion marker, for both suites, first written by a second
  implementation made from Appendix C alone. The same vectors drive the
  SDKs of step 4.
- **Off is step 2.** With the switch off a `seal` block is refused with
  the bytes of today's unknown-field answer, and a job the image creates is
  stored as step 2 stores it.
- **Sealed stays sealed**: for every way a sealed create can fail, and for
  every rule of validation with a request made to break only that rule,
  no byte that came from a request is in the clear part of the answer (the
  test seals requests whose every value is a marker string and searches
  the answer for the markers), nothing is in a log line, and nothing was
  written or registered. The sealed detail opens under the result key and
  holds today's text. A source test pins
  that the code that opens sealed requests is reached from the sealed
  create alone.
- **The header binds**: a body sealed for another owner, endpoint, model,
  count, result key or `pool` block does not open; a request left out,
  repeated or moved does not open; a create by another API key than the
  header's owner is refused.
- **One identity**: the same body twice is one job and one registration,
  also when the first attempt stopped at each point of the create, before
  its first record included (a manifest alone, a manifest and an input),
  and with two attempts at once; another header for a stored id is
  refused. After the seal window has closed, and on an instance that
  holds no epoch, the same body is answered with the stored receipt.
- **What an answer proves**: a refusal is signed only when nothing is
  stored under the id; `sealing_key_unknown` is never signed; a signed
  refusal verifies for its batch id and reason and for no other.
- **The receipt**: verifies for the epoch that opened the create, and for
  no other; is the same when the create is sent again.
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
  and is replaced; no write of a finisher lands for a job with a deletion
  marker beyond the 90 seconds of clearance.
- **The finished-answers branch**: with a keyring that holds no epoch at
  all, a finished job is served whole and deleted on request; a caller
  with another key, another header or another id gets `404`; a missing
  answer fails the read; an object under the job's prefix that the summary
  does not name is not returned.
- **The client's checks**, run by a reference client made from this
  document: an answer of another batch, of another index, of another run,
  a changed byte, a shortened set and a forged summary are each refused.
- **Deleting**: before the end, and while the active record is still
  there, `409`; after it the marker comes first, a read is `410` from the
  first look that sees it, a stop after each step is completed by the
  task, a stale active record is removed, and a second delete is `200`; a
  given-up job can be deleted.
- **The seven days**: a read of an ended job is refused 7 days after its
  end by the read's own check, with no marker and with the deletion task
  stopped; a job finished late counts from its hard end; a given-up job
  from its marker; an object written again, so that the store's time of
  it is new, is still refused by its own time, and one whose own time is
  wrong is refused by the store's; the task removes a given-up job's
  input at once and its answers after 7 days; planted names delay the
  task and do not stop it.
- **The hard end**: no request starts inside the margin; error answers
  are written no earlier than one store timeout after the end, and a real
  answer that was sent before the end is never displaced by one; each row
  of the table of what the end can leave produces its word in the line; a
  job nobody held is finished by the next worker.
- **Epochs**: each condition alone; the two minutes of grace open a sealed
  create and do not extend the hard end's rule; with the rotation constant
  at 72 hours a usable epoch exists at every moment for every lifetime.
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
| Rotation of epochs | at 72 hours of seal window left, not 24 | Keep 24 and accept that the longest Pool orders are refused for about an hour and a half a week |
| The input | deleted when the job ends | Kept with the answers for the 7 days; nothing needs it |
| Deleting | finished jobs only | A cancel route for running jobs is its own piece of work, with money in it |
| The summary | in the clear, signed | Under the held key it could not be served after the key is lost |
| A validation error of a sealed create | the index and a fixed word in the clear; the text sealed to the result key | Today's text in the clear would show request content to whoever holds the gateway's TLS key |
| The receipt | also stored in the clear, so every instance can say "accepted" | Only holders of the epoch could; a create sent again after the seal window would look refused |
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
| `pool` block inside the header | `trustedrouter-sealed-v1/batch-header-pool` | `max_price` text, `finish_within` text, `on_deadline` text, `min_privacy` text, each exactly as the create sends it, the defaults written out |
| header hash | | SHA-256 of the header |
| batch id (the first 16 bytes of the SHA-256, in hex, after `batch_` or `batch_pool_`) | `trustedrouter-sealed-v1/batch-id` | header bytes, `enc` bytes |
| additional data of sealed request `i` | `trustedrouter-sealed-v1/batch-item` | `i` u64 |
| receipt (signed as is) | `trustedrouter-sealed-v1/batch-receipt` | batch id text, header hash |
| refusal (signed as is) | `trustedrouter-sealed-v1/batch-refusal` | batch id text, header hash, reason text |
| `info` of a validation error's sealed detail | `trustedrouter-sealed-v1/batch-create-error` | batch id text, header hash, index u64 |
| signature input of a validation error's sealed detail (signed as is) | `trustedrouter-sealed-v1/batch-create-error-sig` | batch id text, header hash, index u64, the SHA-256 of `enc` as a hash, the SHA-256 of the ciphertext as a hash |
| `info` of an answer's HPKE context | `trustedrouter-sealed-v1/batch-answer` | batch id text, header hash, index u64, `count` u64, run text (empty for a managed job) |
| answer signature input (signed as is) | `trustedrouter-sealed-v1/batch-answer-sig` | batch id text, header hash, index u64, `count` u64, run text, the SHA-256 of `enc` as a hash, the SHA-256 of the ciphertext as a hash |
| summary signature input (signed as is) | `trustedrouter-sealed-v1/batch-final` | batch id text, the SHA-256 of the summary's stored bytes without the `sig` field, as a hash |

The create's HPKE context is base mode with the suite the header names,
empty `psk`, the header as `info`. Request `i` is the context's `i`-th
message. An answer is one single-shot HPKE message to the result key with
the suite the header names for it, the `info` above and empty additional
data. A validation error's detail is sealed the same way, with its own
`info`. Signatures are Ed25519 by the epoch's result-signing key. Each
label is used for exactly one kind of message, so a signature made for
one kind never verifies as another. The
summary's bytes "without the `sig` field" are the stored bytes before
`,"sig":` followed by the closing brace, as for step 2's side field.

A text in the header is as the create has it, and has to be made of
printable ASCII characters other than the quotation mark and the
backslash: a create whose endpoint or model holds another character, or
is longer than a manifest allows, is refused, sealed or not, as step 2
refuses it in `held`.

JSON objects. Each has one spelling, by the rules of Appendix B.

| Object | Limit | Fields |
| --- | --- | --- |
| `seal` block of a create | 4 KiB | `v` 1, `suite`, `key_id` hex 32, `enc` base64, `seal_id` hex 32, `result_key` {`suite`, `public_key` base64}, `count` integer of at least 1 |
| sealed request | part of the create | base64 of a ciphertext of at least 17 bytes |
| `seal` object in the API's answers | | `epoch` hex 32, `header_hash` hex 64, and in the create's reply `receipt` base64 of 64 bytes |
| stored receipt | 4 KiB | `v` 1, `batch_id`, `header_hash` hex 64, `epoch` hex 32, `receipt` base64 of 64 bytes |
| signed refusal | | `batch_id`, `epoch` hex 32, `reason` (`seal_window_closed` or `hard_end_beyond_epoch`), `sig` base64 of 64 bytes |
| sealed detail of a validation error | | `enc` base64, `ciphertext` base64, `sig` base64 of 64 bytes |
| manifest, `v` 2 | 16 KiB | the fields of `v` 1 with `v` 2, and after `epoch`: `end_bound` integer, and when `sealed` is true `seal` {`header_hash` hex 64, `result_suite`, `result_key` base64} |
| stored answer | 256 MiB for the whole object | `v` 1, `index` integer, `run` (empty for a managed job), `enc` base64, `ciphertext` base64 of at least 17 bytes, `sig` base64 of 64 bytes, `state` a format 3 artifact |
| answer as returned | | `index`, `run`, `enc`, `ciphertext`, `sig` as stored |
| final summary | 4 MiB | `v` 1, `batch_id`, `header_hash` hex 64, `epoch` hex 32, `status` (`completed`, `expired`, `cancelled` or `failed`), `count`, `completed`, `failed`, `created_at`, `finalized_at` integers, `usage` {`prompt_tokens`, `completion_tokens`, `cost_microdollars` integers, `is_byok` true or false}, for a Pool job `kept` [{`run`, `items`}], `sig` base64 of 64 bytes |
| deletion marker | 4 KiB | `v` 1, `batch_id`, `by` `owner` or `age`, `at` integer of at least 1 |

The suites are the two of Appendix A. An encapsulation is 32 bytes for the
X25519 suite and 1120 for X-Wing; a public key 32 and 1216.
