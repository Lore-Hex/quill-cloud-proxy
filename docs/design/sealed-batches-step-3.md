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
   of an error text, and never sent to the control plane.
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

| `sealedCreateMode` | A create with a `sealed` block | New jobs |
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
     "sealed":{"v":1,"suite":"xwing-hkdf-sha256-aes-256-gcm",
               "key_id":"<32 hex>","enc":"<base64>","seal_id":"<32 hex>",
               "result_key":{"suite":"..","public_key":"<base64>"},
               "count":2},
     "pool":{..},
     "requests":["<base64 ciphertext 0>","<base64 ciphertext 1>"]}

- The order of the top-level fields is fixed as today: `endpoint`, `model`,
  then `sealed`, then `pool` if there is one, then `requests`. With a
  `sealed` block every element of `requests` is a string; without one,
  every element is an object, as today. A mix is refused.
- `sealed` has exactly the fields shown, in that order. Base64 is the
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
2. Reads the body strictly. A `sealed` block while the switch is `off`, a
   field out of place, a wrong length or a mix of kinds is `400`.
3. Builds the header from the request and the caller's key hash, and opens
   a recipient context for `key_id` with `enc` and the header (step 1's
   `NewRecipient`).
   - No held epoch has that key: `409 sealing_key_unknown`, and the
     instance asks its peers for epochs (step 1's request, at most once in
     30 seconds). A client retries; another instance may hold it.
   - The epoch's seal window closed more than two minutes ago:
     `409 sealing_key_expired`. The client fetches the key again and seals
     again.
   - The instance holds the epoch and has no permission for it (step 2):
     `503 sealing_key_unavailable`, `Retry-After: 5`.
4. Opens the requests in order. One that does not open ends the create with
   `400 sealed_request_invalid` and the index. That is also the answer to
   a body that was sealed for another owner, endpoint, model, count or
   result key: the header differs, so nothing opens.
5. Validates the opened requests exactly as today's create validates its
   items, with the rules of Pool batches where there is a `pool` block. An
   error names the item as today's errors do. It goes to the caller, who
   owns the content, and is not logged.
6. Computes the batch id, and looks for what is stored under it.
   - A deletion marker or a lost marker: `410 batch_deleted` or
     `410 sealing_key_lost`. A batch that was deleted or given up is not
     started again by sending its body again.
   - A job with that id (its active record, its finished record or its
     final summary): the create is the same batch sent again. The enclave
     checks that the stored manifest carries the same header hash and
     answers as the first time, receipt included, without writing or
     registering anything. A job with that id and another header hash is
     `409 batch_id_conflict`; it cannot happen by accident.
7. Fixes the job's hard end and checks it against the epoch ("The hard
   end", "Epochs").
8. Writes the manifest, the input and the record, and for a Pool job
   registers the order, in the order and under the rules of step 2,
   "Creating a job". The input is the opened requests under the held key,
   as an unsealed job's input is. The recipient context and the opened
   requests are dropped from memory when the create returns.
9. Answers `202` with the batch and the receipt:

       {"id":"batch_..","status":"validating", ..,
        "sealed":{"epoch":"<32 hex>","header_hash":"<64 hex>",
                  "receipt":"<base64 of 64 bytes>"}}

The receipt is the epoch's signature over the batch id and the header hash
(Appendix C). A client that verifies it with the `result_signing_key` of
the document it sealed to knows that an enclave holding that epoch accepted
this header, and so this batch, since nothing else opens under it. A reply
without a valid receipt is not an acceptance, whatever its status code
says.

If the reply is lost, the client sends the same body again (rule 4). It
never seals the same requests a second time to find out what happened.

## Schema 2

Every job that an image with `sealedCreateMode` `accept` creates has a
manifest with `v` 2 and a record envelope with `schema` 2. The manifest
gains, after `epoch`:

    "end_bound":<unix>,
    "sealed":{"header_hash":"<64 hex>","result_suite":"..",
              "result_key":"<base64>"}

- `end_bound` is the job's hard end. It is in every schema 2 manifest.
- The `sealed` object is present exactly when the manifest's `sealed` is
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

A sealed job is finished when its **final summary** exists. The steps, in
this order, each of which any instance that may use the epoch can take or
repeat:

1. Every index has an answer. For an item that never ran, or whose run did
   not end before the hard end, the worker writes an error answer saying
   so (`batch_item_not_run`), sealed and signed like the others.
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
   or an answer.
3. The finished record is written and the active record is deleted, as
   step 2's "Finishing a job writes a new record" says.
4. The job's input is deleted, and its separate state objects.

A stop between two of these steps is recovered by whoever next finds the
active record: if the summary exists, the job is finished and steps 3 and
4 are completed from it; if not, step 1 is taken up again. Two instances
that finish the same job write the same answers or lose the create-only
write, and only one summary is ever stored. A summary that is already
there stands.

Once the summary exists, **nothing about the job's answers needs the
epoch any more**.

An unsealed job is finished as in step 2. Its input and state objects are
deleted in the same way when its finished record has been written.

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
| 4 | With the two headers: the final summary | if it exists, the **finished-answers branch** below |
| 5 | The job's lost marker, as in step 2 | `410 sealing_key_lost` to the owner, `404` to others |
| 6 | The record, by the table of step 2, "Which path a job takes", with the six checks | as in step 2 |

Without the two headers, steps 2 and 4 are left out and the read is the
read of step 2. For a sealed job that read ends at check six with
`400 sealed_header_required`: the manifest says the job is sealed, and the
caller did not show the header.

**The finished-answers branch.** It needs no epoch and no manifest. The
instance returns the summary as stored and then the answers in index order,
each as stored but without its `state`:

    {"id":"batch_..","status":"completed", ..,
     "sealed":{"final":{<the summary, with its signature>}},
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
`"sealed":{"epoch":"..","header_hash":".."}` added.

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
2. The job has ended: its final summary or its finished record exists. A
   job that is still running is `409 batch_not_finished`. Stopping a
   running job is a cancel, and this step adds none.
3. The **deletion marker** is written create-only at
   `deleted/<batch id>.json`:

       {"v":1,"batch_id":"..","by":"owner","at":<unix>}

4. Once a write or a read has shown the marker, the answer is `200` with
   `{"id":"..","deleted":true}`. From the first look that sees the marker,
   every read of the job is `410 batch_deleted`.
5. The instance removes the job's objects: everything under the job's
   artifact prefix, its final summary and its finished record. What it does
   not get done, the deletion task does.

The marker stays until the bucket's deletion age, so that a later read is
answered with `410` and not with `404`. It holds no content. Deleting is
idempotent: a second `DELETE` finds the marker and answers `200`.

Whoever can write the bucket can write a deletion marker, as they can
delete the objects. The marker authorizes nothing but the removal of the
objects of the job it names, by name.

## The seven days

Finished answers are kept for 7 days after the job ended, and no longer.

- **The clock is the store's.** A job ended when its final summary (a
  sealed job) or its finished record (an unsealed one) was written. Both
  are written once. The time that counts is the one the store recorded for
  that object, as in step 2's loss rule: no instance's clock decides, and
  nothing a stored object says about itself.
- **The deletion task.** A fourth task beside step 2's three, of the same
  kind: a run of at most four minutes, in name order from where the last
  one stopped, over `final/`, over the two prefixes of finished records,
  and over `deleted/`. For an ended job whose object is 7 days old by the
  store's time it writes the deletion marker (`"by":"age"`) and removes the
  job's objects. For a deletion marker it removes what is left of that
  job. It needs no epoch.
- **What "removes" means.** Each object is deleted at the generation that
  was listed. The marker stays. A job is not half deleted for long: the
  marker comes first, and every instance refuses reads from the first look
  that sees it.
- **The bucket's own deletion age stays** as the backstop for what no task
  reached. It has to be at least the longest time from a create to a hard
  end plus 7 days, which is 36 days and 1 hour. The 45 days that step 2
  sets leave room. The rule is a limit on what the bucket keeps, not a
  reason to keep any answer longer than its own 7 days.
- Jobs of schema 1 (created under step 2) are treated the same way once
  they have ended.

What the customer can rely on from this step: the answers of an ended job
can be fetched for 7 days, also when the key was lost in the meantime (a
sealed job) or as long as an instance may use the epoch (an unsealed one,
which the rule of "The hard end" guarantees for those 7 days unless the
key is lost); after that they are gone from our storage.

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
- **At the hard end**, whatever instance holds the job finishes it with
  what is stored: step 1 of "Finishing a sealed job", and its equivalent
  for an unsealed job (today's `expired`, with the failed-item records that
  today's expiry writes). Nothing is sent to a provider for the job after
  that. A request that is still on its way at the hard end is not stored
  when it comes back.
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

| What | What happens by itself |
| --- | --- |
| A request that was sent and charged and came back after the hard end | Nothing. Its answer is not stored. Named in the line |
| A Pool grant that is still claimed | Ends with its lease; its settlement is sent if the worker still can, as today |
| A Pool order that still rests | Cancelled |
| A provider-native job of an unsealed batch that is not reconciled | Cancelled at the provider if the lookup finds it; its authorizations end at the control plane as an authorization that nobody settled does |

The first row is the cost of having an end at all. The margin before the
hard end exists to make it rare.

**A lost key and a sealed job.** A sealed job whose epoch is lost before
its summary was written has answers in storage that are complete as far as
they go: each is sealed to the customer and signed. The customer can still
have them. A read with the two headers of a job that has a lost marker and
no summary answers `410 sealing_key_lost` as step 2 says, and adds
`"partial":true`. A second read with the query `partial=1` returns the
answers that exist, as the finished-answers branch does, without a
summary. The client verifies each as always and knows from the missing
summary that the set is not the whole job. For a Pool job the branch
returns every run's answer it finds for an index; the client takes any one
that verifies.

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
| Final summary | 64 KiB |
| Deletion marker | 4 KiB |
| A read looks for the deletion marker | a look at most 5 minutes old |
| Answers kept | 7 days from the store's time of the job's end |
| Deletion task | each run at most 4 minutes, in name order from where the last one stopped |

| Case | Answer |
| --- | --- |
| A `sealed` block while `sealedCreateMode` is `off` | `400`, as an unknown field today |
| A sealed body that is not in its form | `400` |
| The key id is no held epoch's | `409 sealing_key_unknown` |
| The epoch's seal window has closed, or it cannot take the job's hard end | `409 sealing_key_expired` |
| The instance holds the epoch and may not use it now | `503 sealing_key_unavailable`, `Retry-After: 5` |
| A request does not open | `400 sealed_request_invalid`, with the index |
| An opened request is not valid | today's `400` for that item |
| The same sealed body again | the first answer, receipt included; `410` if the batch was deleted or given up since |
| A read of a sealed job without the two headers | `400 sealed_header_required` |
| The two headers do not hash to the id, or name another owner | `404` |
| A read or a delete of a job that has a deletion marker | `410 batch_deleted` (a delete: `200`) |
| A delete of a job that has not ended | `409 batch_not_finished` |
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
- **Off is step 2.** With the switch off a `sealed` block is refused with
  the bytes of today's unknown-field answer, and a job the image creates is
  stored as step 2 stores it.
- **Sealed stays sealed**: for every way a sealed create can fail, nothing
  of a request is in the answer beyond today's validation text, nothing is
  in a log line, and nothing was written or registered. A source test pins
  that the code that opens sealed requests is reached from the sealed
  create alone.
- **The header binds**: a body sealed for another owner, endpoint, model,
  count, result key or `pool` block does not open; a request left out,
  repeated or moved does not open; a create by another API key than the
  header's owner is refused.
- **One identity**: the same body twice is one job and one registration,
  also when the first reply was lost at each point of the create; another
  header for a stored id is refused.
- **The receipt**: verifies for the epoch that opened the create, and for
  no other; is the same when the create is sent again.
- **Nothing opens a finished answer**: after an item is stored, the enclave
  holds neither its plaintext nor a key that opens it; the test's keyring
  cannot open a stored answer by any operation it has.
- **Never provider-native**: a sealed job is not submitted to a provider's
  batch API on any path, and no label of a request reaches the control
  plane.
- **Finishing**: every index has an answer; a stop after each step ends
  with the same stored state; two instances at once store one summary; the
  input is gone after the end.
- **The finished-answers branch**: with a keyring that holds no epoch at
  all, a finished job is served whole and deleted on request; a caller
  with another key, another header or another id gets `404`; a missing
  answer fails the read; an object under the job's prefix that the summary
  does not name is not returned.
- **The client's checks**, run by a reference client made from this
  document: an answer of another batch, of another index, of another run,
  a changed byte, a shortened set and a forged summary are each refused.
- **Deleting**: before the end `409`; after it the marker comes first, a
  read is `410` from the first look that sees it, a stop after each step is
  completed by the task, and a second delete is `200`.
- **The seven days**: decided by the store's time, with the instance's
  clocks far off; a job that ended 7 days ago is deleted and one a second
  younger is not; planted names delay the task and do not stop it.
- **The hard end**: no request starts inside the margin; at the end the
  job is finished with what is stored; a request that comes back late is
  not stored and is named in the line; a job nobody held is finished by
  the next worker.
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
| `info` of an answer's HPKE context | `trustedrouter-sealed-v1/batch-answer` | batch id text, header hash, index u64, `count` u64, run text (empty for a managed job) |
| answer signature input (signed as is) | `trustedrouter-sealed-v1/batch-answer-sig` | batch id text, header hash, index u64, `count` u64, run text, the SHA-256 of `enc` as a hash, the SHA-256 of the ciphertext as a hash |
| summary signature input (signed as is) | `trustedrouter-sealed-v1/batch-final` | batch id text, the SHA-256 of the summary's stored bytes without the `sig` field, as a hash |

The create's HPKE context is base mode with the suite the header names,
empty `psk`, the header as `info`. Request `i` is the context's `i`-th
message. An answer is one single-shot HPKE message to the result key with
the suite the header names for it, the `info` above and empty additional
data. Signatures are Ed25519 by the epoch's result-signing key. The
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
| `sealed` block of a create | 4 KiB | `v` 1, `suite`, `key_id` hex 32, `enc` base64, `seal_id` hex 32, `result_key` {`suite`, `public_key` base64}, `count` integer of at least 1 |
| sealed request | part of the create | base64 of a ciphertext of at least 17 bytes |
| receipt in the create's reply | | `epoch` hex 32, `header_hash` hex 64, `receipt` base64 of 64 bytes |
| manifest, `v` 2 | 16 KiB | the fields of `v` 1 with `v` 2, and after `epoch`: `end_bound` integer, and when `sealed` is true `sealed` {`header_hash` hex 64, `result_suite`, `result_key` base64} |
| stored answer | 256 MiB for the whole object | `v` 1, `index` integer, `run` (empty for a managed job), `enc` base64, `ciphertext` base64 of at least 17 bytes, `sig` base64 of 64 bytes, `state` a format 3 artifact |
| answer as returned | | `index`, `run`, `enc`, `ciphertext`, `sig` as stored |
| final summary | 64 KiB | `v` 1, `batch_id`, `header_hash` hex 64, `epoch` hex 32, `status` (`completed`, `expired`, `cancelled` or `failed`), `count`, `completed`, `failed`, `created_at`, `finalized_at` integers, `usage` {`prompt_tokens`, `completion_tokens`, `cost_microdollars` integers, `is_byok` true or false}, for a Pool job `kept` [{`run`, `items`}], `sig` base64 of 64 bytes |
| deletion marker | 4 KiB | `v` 1, `batch_id`, `by` `owner` or `age`, `at` integer of at least 1 |

The suites are the two of Appendix A. An encapsulation is 32 bytes for the
X25519 suite and 1120 for X-Wing; a public key 32 and 1216.
