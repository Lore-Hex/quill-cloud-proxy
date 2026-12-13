# Sealed batches, step 5: image and video batches

Status: design, not built, and the furthest out of the five steps. The
formats and rules below are meant to be complete enough to build from.
"Open points" at the end lists what has to be settled against the image
and video code of the day before building starts. It stands on step 3
(`sealed-batches-step-3.md`) and step 4 (`sealed-batches-step-4.md`).

## What this step adds

Batches for the gateway's image and video routes (`/v1/images` and
`/v1/videos` today), sealed like text batches. Nothing about text batches
changes, and nothing is refused that was accepted before: unsealed text
batches stay accepted.

Why this is a step of its own. A text batch is a list of small JSON
requests and small JSON answers, sent and returned in one HTTP body each.
A media batch is not:

| | Text batch | Media batch |
| --- | --- | --- |
| A request | a few KiB of JSON | JSON plus, for some models, reference images, frames or an input video: up to hundreds of MiB |
| An answer | up to 64 MiB of JSON, usually a few KiB | one or more files: an image up to 32 MiB, a video up to about 100 MiB with today's providers |
| The whole batch | fits the 10 MiB full HTTP create body (roughly 7.5 MiB before base64 minus overhead), answers fit one reply | fits neither |
| At the provider | one call per item | for video: a job that is started, polled and downloaded, over minutes |

So this step adds three things: **inputs sent in sealed parts**, **outputs
stored and returned in sealed parts**, and **batch kinds** for the two
routes with their own limits and their own per-item state.

## Rules for this code

Rules 1 to 6 of step 3 hold unchanged. In addition:

1. **A media batch is sealed.** There is no unsealed media batch. The kinds
   are new, so nobody depends on an unsealed form, and an unsealed one
   would put customers' images and videos under a key that an enclave
   holding the epoch can use.
2. **Nothing large is ever whole in memory** on either side. Inputs are
   sealed, sent, opened and stored part by part; outputs are fetched from
   the provider, sealed and stored part by part; the client opens and
   writes them part by part.
3. **Any instance that may use the epoch can take any part.** No step of
   an upload depends on the instance that took the step before.
4. **A part is bound to its place, and a place has one part.** A part
   opens only as the part it was sealed as: of this batch, this item, this
   file, this position, and as the last part or not. A file cannot be cut
   short, extended, reordered or stitched from two files without a part
   failing to open. And nothing is ever sealed a second time for a place
   that already had a part: a part's key and nonce follow from its place,
   so two different plaintexts for one place would be sealed under the
   same key and nonce, which gives away both. A wrong part is not
   corrected. The batch is made again.
5. **An output file is one answer.** It is sealed to the customer's key,
   signed by the epoch, and covered by the 7 days like any answer. The
   enclave keeps nothing that opens it.

## Batch kinds

| `endpoint` of the create | Items | Outputs |
| --- | --- | --- |
| `/v1/images` | the request body of the image route | the route's JSON answer, and each image as a file |
| `/v1/videos` | the request body of the video route's create | the job's final status as JSON, and the video as a file |

- Both are managed jobs in step 2's sense: the gateway runs each item
  through the route's ordinary path, with its authorization, pricing and
  provider choice. There is no Pool for media in this step and no
  provider-native path.
- A media batch has a 24-hour deadline and a hard end one hour after it,
  as a managed job of step 3 has. With files, the 24 hours begin at the
  commit ("The upload window and the job's times").
- The job record's `kind` stays `managed`. The manifest (`v` 3, record
  `schema` 3) says which route the batch is for and that it has parts.

## Sending the inputs

A media create is step 3's sealed create with two differences: an item may
name **files**, and the files are sent afterwards.

**The item.** The plaintext of sealed request `i` is

    {"custom_id":"..","body":{..},
     "files":[{"bytes":<n>,"sha256":"<64 hex>","media_type":"image/png"}, ..]}

Where the route's body would carry a file (a reference image, a frame, an
input video; as a data URL or a base64 field today), the batch's body
carries `{"$file":<k>}` instead, the index into the item's `files`. A body
that carries media inline is refused, as step 3 refuses a request that is
not valid: inside a batch, media goes in parts.
An item without files has no `files` field and is complete as it is.

**The create.** The body is step 3's, with `"parts":true` in the `seal`
block when any item has files. The enclave opens and validates the items
as in step 3, and checks the declared sizes against the kind's limits. A
refusal that comes from what an item says (media inline, a file over a
limit, too many files in an item) is step 3's `sealed_request_rejected`:
the clear part says only that a request was not valid, and the item and
the rule are in the sealed detail (step 3's rule 1). Then:

- With no files in the batch, the create is step 3's create: the job
  exists and runs.
- With files, the job is created in the state `uploading`. Its manifest
  and input are written as always, and its record says `uploading`. It is
  not run. The reply is `202` with the receipt, as in step 3.

**The parts secret.** At the create, the enclave takes 32 bytes from the
create's HPKE context by the context's export function (RFC 9180, section
5.3), with the label of Appendix D. The client does the same on its side.
Nobody else can: it takes the epoch's private key or the sender's
ephemeral one. The enclave stores the secret in the manifest, under the
held key. From then on a part needs no HPKE and no seal window to be
opened, only an instance that may use the epoch.

**A part.** A file is cut into parts of 4 MiB (the last one shorter). Part
`p` of file `k` of item `i` is encrypted with AES-256-GCM under a key
derived from the parts secret for exactly that file, with the part's
position as the nonce and its place as additional data (Appendix D):

    PUT /api/beta/batches/{id}/items/{i}/files/{k}/parts/{p}
    TR-Sealed-Header: ..      TR-Sealed-Enc: ..
    <the sealed part: at most 4 MiB and 16 bytes>

The instance checks the caller as step 3's reads do (the two headers hash
to the id, the header's owner is the caller) and opens the part with the
file's key, to see that it is the part of this place. Then it stores
**the sealed part as it arrived**, the bytes of the request's body, as a
format 3 artifact under the held key, create-only, at the part's name
(Appendix D). Nothing else is stored for a part. Parts can be sent in any
order and several at once.

**A part is sent once, and sent again only as the same bytes.** When a
part's place already has one, the instance opens the stored artifact,
which shows that an enclave holding the epoch stored it under this name,
and compares the bytes it holds with the bytes that arrived. The same:
`200`, as stored. Others: `409 batch_part_conflict`, and nothing changes.
The stored part is never replaced. An object at a part's name that does
not open is step 2's failed check (`500 batch_state_invalid`) and is not
replaced either: such a job cannot be committed, and is made again.

**The commit.**

    POST /api/beta/batches/{id}/commit

The instance checks that every declared part of every file is stored, and
that each file's parts together have the declared length and SHA-256; for
that it opens each stored artifact and then the part in it, one at a
time. Then
it rewrites the record from `uploading` to `validating`, and the job runs.
A commit of a job that is already committed is answered as the first one
was. A file that does not match its declared length or hash is
`400 batch_commit_rejected`, and **the job cannot be repaired**: the
right bytes would have to be sealed for places that already had parts
(rule 4). The job ends as `failed` without having been committed ("A job
that ends without a commit", below), and the client makes the batch
again: a new create, so a new encapsulation, a new parts secret and a
new batch id. The SDKs make this case all but impossible on their side
("SDKs and the tool").

Which item and which file did not match comes from what the sealed items
say, so it is not in the clear part of that answer. It is in a sealed
detail, made as step 3 makes the detail of a validation error, with
labels of its own (Appendix D):

    {"error":{"code":"batch_commit_rejected",
              "detail":{"enc":"..","ciphertext":"..","sig":".."}}}

The detail is given with that one answer. A commit that is sent again
finds a job that is not `uploading` and is answered
`409 batch_not_uploading`.

**The upload window and the job's times.** A job that is `uploading` has
24 hours from its create to be committed.

**A job that ends without a commit.** There are two ways: the window runs
out, and the first worker that meets the job after that ends it as
`expired`; or a commit finds a file that does not match, and the job ends
as `failed`. Nothing was run and nothing is charged. The job is then
finished as every sealed job is (step 3, "Finishing a sealed job"): every
item gets the error answer `batch_item_not_run`, the summary says
`expired` or `failed`, and the parts are deleted with the input. So its
owner can check how it ended, like any other job's.

The manifest is written at the create and never changes, so it holds
bounds, and the record holds what actually happened. For a job **with
files**:

| The record | `committed_at` | The record's deadline | The hard end that is acted on |
| --- | --- | --- | --- |
| `uploading` | absent | the create plus 24 hours: the end of the upload window | none: nothing runs |
| ended without a commit (`expired` or `failed`) | absent | as while `uploading` | the record's deadline plus 1 hour |
| committed (`validating` and every status after it) | present: not before the create, and not later than the create plus 24 hours | `committed_at` plus 24 hours | the record's deadline plus 1 hour |

In the manifest (`v` 3) of such a job, `deadline_bound` is the create
plus 48 hours (24 to upload, 24 to run) and `end_bound` is
`deadline_bound` plus 1 hour. A job **without files** has no upload and
no commit: its record never has `committed_at`, and its deadline is
`deadline_bound`, the create plus 24 hours, as in step 2.

Check four of step 2 compares the record with the manifest. It keeps
every other comparison of step 2 (the id, the owner, the endpoint, the
model, the count, the create time). Its comparison of the deadline is,
for a `v` 3 manifest, exactly:

- a manifest without files: `committed_at` is absent, and the record's
  deadline equals `deadline_bound`;
- a manifest with files and a record without `committed_at`: the status
  is `uploading`, `expired` or `failed`, and the record's deadline equals
  `created_at` plus 86400;
- a manifest with files and a record with `committed_at`: the status is
  not `uploading`, `committed_at` is from `created_at` to `created_at`
  plus 86400, and the record's deadline equals `committed_at` plus 86400.

In each case the record's deadline is not later than `deadline_bound`, so
the hard end that is acted on is not later than `end_bound`. The epoch's
rule of step 3 is checked once, at the create, against `end_bound`.

The `ended_at` of step 3's summary is the time of finishing, or the hard
end that is acted on if that is earlier. For a job with files that hard
end is before `end_bound`, so a job that was committed early does not
keep its answers longer for the upload time it did not use.

**How a job leaves `uploading`.** There are three ways out. Each is one
rewrite of the record at the generation that was read, so exactly one of
them happens:

- **The commit** rewrites `uploading` to `validating`, with
  `committed_at`. Before it reads the files it checks by its own clock
  that the window is still open, and `committed_at` is that reading of
  the clock. If the window has closed, the commit is answered
  `409 batch_not_uploading` and rewrites nothing.
- **A commit that finds a file that does not match** rewrites `uploading`
  to `failed`, without `committed_at`.
- **The end of the window.** A worker that meets an `uploading` record
  whose deadline has passed rewrites it to `expired`, without
  `committed_at`.

Whoever loses reads the record again and goes by what it says. A commit
that lost to `expired` or `failed` answers `409 batch_not_uploading`. A
commit that lost to another commit answers as that one did. A worker
that lost to a commit does nothing more for the upload: the job is an
ordinary job now, and the worker writes no error answer and no summary
for it and deletes nothing of it.

**A job with files that has no `committed_at` is never claimed the way
a running job is.** Step 2's claim writes `in_progress` with the worker's
lease, and for a job with files that status belongs to committed jobs
(check four). A worker that works on a job whose manifest has files and
whose record has no `committed_at`, to end its window or to finish it
afterwards, writes its lease into the record and leaves the status as it
is: `uploading` until one of the rewrites above, then `expired` or
`failed` through all of finishing, in the active record and in the
finished one. So a stop at any point leaves a record that passes check
four, and the next worker goes on from it. The error answers, the summary
and the deletions of a job that ended without a commit are written only
after the rewrite to `expired` or `failed` has succeeded. Nothing is sent
to a provider for such a job.

All of this is about jobs whose manifest has files. A job without files
has no upload and no commit: it never has `committed_at`, and it is
claimed, run and finished as steps 2 and 3 say, with `in_progress` and
with calls to a provider. What tells the two apart is the manifest's
count of files, never the absence of `committed_at` alone.

What an observer of storage or of the network sees more than for a text
batch: how many files each item has, each file's size, which parts have
arrived, and of a commit that was refused, that it was. Not which item or
which file a refusal is about.

## Running a media item

The worker runs item `i` through the route's ordinary path, as a text
item is run through `serveOne` today. Where the body says `{"$file":k}`,
the path is given a reader over the stored parts of that file, opened one
part at a time: the stored artifact under the held key, and then the
sealed part in it under the file's key, which the worker derives from the
manifest's parts secret.

**Images** are one call to the provider. Its answer, JSON and image
bytes, is sealed as below when the call returns.

**Videos** are jobs at the provider. The item goes through three states,
each written under the held key before the next step is taken, as the
provider-native state of a text batch is today:

| State | Written when | After a stop, the next worker |
| --- | --- | --- |
| `submitted`, with the provider's job id | the provider accepted the job | polls that job; it does not submit again |
| `ready`, with where to fetch the file | the provider says it is done | fetches |
| done | the output is stored | nothing |

The request that submits a job carries the item's idempotency key, as
text items do, so a submit whose answer was lost is not charged twice;
where a provider cannot guarantee that, "Open points" applies.

The permission, the clearance and the hard end of steps 2 and 3 are asked
before each of these steps, the polls and the fetch included.

## The outputs

An item's answer is step 3's answer, with files.

**The JSON.** Sealed and signed exactly as in step 3. Where the route's
answer would carry media (base64 image data, a URL at the provider), the
stored answer carries `{"$file":<k>}` and a `files` list:

    "files":[{"bytes":<n>,"media_type":"video/mp4","parts":<count>,
              "enc":"<base64>","digest":"<64 hex>"}]

A provider's URL is never passed on: the enclave fetches the file and the
customer gets it from us, sealed.

An answer without files has an empty `files` list: an error (the
`batch_item_not_run` of a job that ended without a commit among them),
or an answer that is JSON only. It names an attempt all the same, under
which nothing is stored.

**A file.** For each file, one HPKE sender context to the customer's
result key, with an `info` that names the batch, the item, the file and
the attempt. Its encapsulation is the file's `enc`. Nothing is sealed
with the context itself: the enclave takes a 32-byte **file key** from
it by the context's export function, as the parts secret is taken from
the create's, and seals the file's parts with that key exactly as input
parts are sealed (AES-256-GCM, the part's position as the nonce, its
position and whether it is the last as additional data; Appendix D). So
every part can be opened alone, in any order, by whoever has the result
key's private half, and a download can go on from any part.

`digest` is a hash over the hashes of the sealed parts in order (Appendix
D). The `files` list is in the answer in the clear, beside the sealed
JSON, and the answer's signature covers it, so it covers every part of
every file.

**An attempt.** Each time an instance starts to produce an item's files it
takes 16 random bytes, the **attempt**, and writes the parts under names
that hold it: the id, the index, the attempt, the file, the part. Parts
are create-only. The answer object, with its signature and the item's
state, is written last and create-only at the item's one name, and it
names the attempt. So:

- An item whose answer does not exist has not finished, whatever parts
  are there.
- Two instances that work on the same item (one stalled, one that took
  the job over) write under two attempts and never touch each other's
  parts. Whichever answer write lands first wins, and its parts are
  whole, because nobody else wrote under its attempt.
- Parts under an attempt that the item's answer does not name are
  removed: by the worker that sees the answer, and by the deletion task
  for what a stopped worker left.

The enclave seals a part and drops it. It never holds a whole file, and it
keeps nothing that opens one: the file key is gone when the last part is
written.

## Fetching

The job, its status and the JSON answers are read as in step 3, with the
finished-answers branch and everything it does not need. A media batch's
reply does not carry the files. Each is fetched on its own:

    GET /api/beta/batches/{id}/items/{i}/files/{k}

with the two headers. The instance checks the caller via the two headers
first (`404` on mismatch) and applies step 3's deletion-marker and 7-day
expiry checks ("Reading" and "The seven days"). Then it reads the item's
answer to learn the attempt and the number of parts, and streams the
stored parts of that attempt in order. The body is exactly the parts one
after another, each as a 4-byte big-endian length followed by that many
bytes of the sealed part (the ciphertext with its tag), and nothing else;
the client knows from the answer's `files` how many parts to expect. It
needs no epoch for a finished job or a given-up job's already-sealed
answers. `?from=<p>` starts the stream at part `p`.

**Partial media retrieval during the seven days.** When a media batch is
given up (lost marker, no summary), its input, input parts, and state
objects are removed as in step 3. Already-sealed item answers and their
sealed output parts remain retrievable for 7 days from the earlier of the
lost marker's `at` and its store time (step 3, "The seven days"). Plain
`GET /api/beta/batches/{id}` with the two headers answers
`410 sealing_key_lost` with `"partial":true` to the owner, or
`410 batch_expired` after 7 days with `sealedDeleteMode` `on`.
`GET /api/beta/batches/{id}?partial=1` returns `200` with
`{"id":"batch_..","sealed":true,"partial":true,"results":[..]}` and no
`final`, needing no epoch. The client verifies each answer's signature
(covering `attempt` and `files`) under the saved `result_signing_key` and
reports rejected entries under step 4's "Partial results" rules. For each
verified partial answer, `GET /api/beta/batches/{id}/items/{i}/files/{k}`
(with optional `?from=<p>`) applies the same owner-first, deletion-marker,
and 7-day checks without an epoch, answers `409 batch_item_not_finished`
if item `i` has no stored answer, and streams the sealed parts of that
answer's `attempt`. The client opens each part and verifies `digest`
against the signed `files[k]` entry before renaming it into place.

The client opens each part as it arrives with the file key, the part's
position and whether it is the last. It keeps the SHA-256 of every sealed
part (those of an earlier, broken download included; the SDK stores them
beside the temporary file) and checks the digest over all of them at the
end. Until the digest has matched it treats what it wrote as not yet
verified: the SDK writes to a temporary name and renames at the end.

## Deleting and the seven days

As in step 3. Deleting a job removes its files' parts with everything
else, and the 7 days apply to them (including already-sealed answers and
output parts of a given-up job). The parts of inputs are deleted when the
job ends (or at once when given up), with the input. For media this is
where most of the storage is, so the deletion task takes these jobs
first: an ended media job's parts are removed as soon as its 7 days are
over, before the task goes on with its walk.

## Limits

Starting values, to be set from what the routes allow on the day:

| Thing | Limit |
| --- | --- |
| Items in a media batch | 1,000 |
| Files in one item | 8 |
| One input file | 256 MiB |
| All input files of a batch | 16 GiB |
| One output file | 512 MiB |
| A part | 4 MiB |
| Parts of one file | 64 (inputs), 128 (outputs) |
| Upload window | 24 hours from the create |
| Parts stored for an account at one time | a quota that the control plane sets; a create that would pass it is refused before anything is stored |

The last row is new and matters: a media batch lets a caller store
gigabytes with us for a day without having run anything. The create
therefore asks the control plane to hold the batch's worst-case storage
against the account before the first part is taken, as a Pool batch holds
its price today.

## Answers and log lines

| Case | Answer |
| --- | --- |
| A media create without a `seal` block | `400 sealed_batch_required` |
| Media inline in an item's body, a declared file over a limit, too many files in an item | step 3's `400 sealed_request_rejected`: the item and the rule are in the sealed detail |
| Too many items | `400`, in the clear: the number of items is in the clear |
| The account's storage hold is refused | `402` or `429`, as the control plane says |
| A part for a job that is not `uploading` | `409 batch_not_uploading` |
| A part that does not open | `400 sealed_part_invalid` |
| A part for a place that already has another part | `409 batch_part_conflict` |
| A part for a place whose stored object does not open | `500 batch_state_invalid`; the stored object stays |
| A part beyond the declared count or length | `400` |
| A commit with parts missing | `409 batch_parts_missing`, with how many |
| A commit whose file does not match its declared length or hash | `400 batch_commit_rejected`, with the item and the file in a sealed detail; the job is `failed` and has to be made again |
| An upload window that ran out | the job is `expired`; a part or a commit is `409 batch_not_uploading` |
| A file of an item that has not finished | `409 batch_item_not_finished` (after owner, deletion-marker, and 7-day expiry checks) |
| A file or `partial=1` read of a given-up media job after 7 days (earlier of lost marker `at` and store time), with `sealedDeleteMode` `on` | `410 batch_expired` to the owner, `404` to others (deletion marker takes precedence with `410 batch_deleted`, no age refusal with `sealedDeleteMode` `off`) |

Log lines, none with a prompt, a file name the customer chose, or a byte
of media: `batch.media_created` (batch id, kind, items, files, bytes),
`batch.media_committed`, `batch.media_item` (batch id, index, the state it
moved to), `batch.media_upload_expired`.

## SDKs and the tool

Step 4's clients gain, in each language:

- `create` takes items whose files are paths or readers. Before it sends
  anything it reads each file **once**: that one reading gives the file's
  hash and is cut into parts, and the sealed parts go into a spool beside
  the job file. For that it needs the parts secret before the create is
  sent, which it has, because the client makes the create's HPKE context
  itself. Then it sends the create, sends the parts from the spool,
  several at once, and commits. The v1 sealed job file
  (`sealed-batches-step-4.md`) keeps its exact v1 members. Spool location
  and acknowledged part progress live in a separate versioned companion
  file named alongside the job file (replacing `.json` with `.spool.json`,
  or appending `.spool.json` when the name does not end in `.json`). The
  companion file is compact JSON with `"v":1`, bound to `batch_id`,
  written with owner-only permissions via temporary file and rename, and
  holds no `private_seed` and no `parts_secret`.
- Because the hash and the sealed parts come from the same reading, a
  file that changes on disk meanwhile cannot make them disagree, and no
  place is ever sealed twice with different bytes (rule 4). A stopped
  upload goes on from the companion file and spool in any later process;
  the parts secret is never stored and is not needed again. Both the
  spool and its companion file are removed when the commit is
  acknowledged. The spool takes as much disk as the files themselves,
  and the SDK says so before it starts.
- `results` (and `partial_results` for a given-up media job within its
  7 days) yields each verified answer with its files as handles;
  `file.save(path)` fetches, opens, checks and renames.
- The tool: `trustedrouter batch create items.jsonl --files-from dir/`,
  `trustedrouter batch files job.sealed.json --out dir/ [--partial]`.
- The vectors gain the parts secret, sealed input parts, a file key,
  sealed output parts, a file digest, a whole file response and one that
  breaks off and is taken up with `?from`, with one case for each way a
  part can be out of place.

## Order of releases

1. The reader: an image that knows manifest `v` 3 and record `schema` 3,
   the part routes, and the file route, with the media kinds switched off
   (`sealedMediaMode` `off`: a media create is refused as an unknown
   endpoint is today).
2. `sealedMediaMode` `images`, when no image older than the reader runs.
3. `sealedMediaMode` `images+videos`, after images have run in production.

Each is a compiled constant, a reviewed change and a release, like every
switch of this design.

## Tests for step 5

- **Byte formats**: vectors for the parts secret, a part's key, nonce and
  additional data, a stored input part (the artifact, its name and the
  key that opens it), an output file's `info`, its parts, their names and
  its digest, and a record of a job with files for each case of check
  four, the two ways of ending without a commit among them.
- **A part is bound to its place**: a part sent as another part, another
  file, another item or another batch does not open; a file cut short,
  extended by a part, or with its last part not marked last is refused at
  the commit (inputs) or by the client (outputs).
- **Any instance takes any part**: parts of one file sent to several
  instances in one process, in any order, some twice, commit on another.
- **Nothing large in memory**: with files near the limits, the enclave's
  and the client's memory stay bounded by a few parts.
- **One part for a place**: the same part sent again is accepted, another
  part for the same place is refused and the stored one stays; a file
  that does not match at the commit fails the job for good, and no way
  leads from there to a second part under the same key and nonce; the
  SDK's spool and versioned companion file (leaving the v1 job file
  without new v1 members) give the same parts in a later process, also when the
  file on disk has changed since. What is stored for a part is the sealed
  part as it arrived and nothing beside it; a part sent again is compared
  with what the stored artifact holds after that has been opened, on
  another instance than the one that stored it; an object at a part's
  name that does not open is not replaced, and the part is refused.
- **Attempts**: two instances produce the same item's files at once, one
  of them stalled before its answer write; whichever answer lands, every
  part it names opens and the digest matches; the other attempt's parts
  are removed.
- **The job's times**: a commit at once, after 20 hours and at the last
  moment, each with the record's deadline and hard end by the table and
  inside the manifest's bounds. Check four, for each of its three cases:
  a record of that case passes, also on another instance than the one
  that wrote it (a part sent to a second instance while the job is
  `uploading` is taken), and a record that breaks one condition of its
  case fails: `committed_at` on a job without files, `uploading` with
  `committed_at`, a running status without it, a commit time outside the
  window, a deadline that is not the case's. A job that ends without a
  commit, in each of the two ways, gets an error answer for every item
  and a summary, and its `ended_at` is by the table.
- **Uploading**: a job that is `uploading` is never run; a commit with a
  part missing or a wrong file runs nothing; the window ends the job with
  nothing charged and its parts deleted; the storage hold is taken before
  the first part and released at the end.
- **Leaving `uploading`**: a commit and the end of the window, started at
  the same moment in both orders: exactly one rewrite succeeds; after a
  commit has won, nothing of an upload's ending is written (no error
  answer, no summary, no deletion); after the window's end has won, the
  commit is `409` and nothing runs. A stop after the worker's lease write
  on an `uploading` job, after the rewrite to `expired` or `failed`, and
  after each step of the finishing is taken up by the next worker, and
  the record passes check four at each of those points on another
  instance. No record of a job with files that has no `committed_at`
  ever has another status than `uploading`, `expired` or `failed`, and
  nothing is sent to a provider for it. A media job without files, which
  has no `committed_at` either, is claimed with `in_progress`, calls its
  provider and finishes as a text job does. A commit that began inside
  the window and whose rewrite lands after it has a `committed_at`
  inside the window, or has lost to the window's end.
- **Sealed stays sealed, for media**: for each refusal of a create that
  comes from an item (media inline, a file over a limit, too many files)
  and for a commit whose file does not match, the clear part of the
  answer is the same bytes whichever item and file it was, and the sealed
  detail verifies, opens under the result key and names them.
- **Video items**: a stop after each state is taken up from that state; a
  submit is never repeated for a job whose `submitted` state is stored;
  the hard end ends polling.
- **Outputs**: a provider's URL never reaches the customer; an answer
  whose parts are incomplete does not exist; a rerun writes under a new
  attempt and never over another attempt's parts, and only the parts of
  attempts that the item's answer does not name are removed.
- **Fetching and partial media retrieval**: with a keyring that holds no
  epoch, a finished job's files are served; a broken download goes on
  from a part; a changed, missing or reordered part is refused by the
  client and nothing is renamed into place. For a given-up media job
  (lost marker, no summary, no epoch) within its 7 days, `partial=1`
  returns existing sealed media answers and `GET .../files/{k}` (including
  `?from`) streams their sealed output parts, with `409 batch_item_not_finished`
  for unfinished items. After 7 days from the earlier of lost marker `at`
  and store time with `sealedDeleteMode` `on`, both return `410 batch_expired`
  to the owner and `404` to others (deletion marker takes precedence, no
  age refusal with `sealedDeleteMode` `off`).
- **Off**: with `sealedMediaMode` off a media create is today's answer for
  an unknown endpoint, byte for byte.
- Every refusing test is shown to fail when its check is removed.

## Decisions this document takes

| Decision | Taken here | The other way |
| --- | --- | --- |
| Unsealed media batches | none | Accept them as text batches are accepted; then media sits under a key an enclave can use, for no existing customer's sake |
| How large inputs travel | sealed parts after the create, any order, any instance | One streamed upload; cannot be resumed and ties the upload to one instance |
| A wrong part | never corrected; the batch is made again | Replace it; sealing other bytes for the same place repeats a nonce under a key |
| What is stored for an input part | the sealed part as it arrived, under the held key | The opened part; then a part sent again cannot be compared without a second stored value, which would need a format and a binding of its own |
| The SDK's spool | every file is read once, sealed into a spool tracked by a versioned companion file named alongside the v1 job file, then sent | Seal while sending; then a file that changes between hashing and sending makes a job that has to be made again, and a resumed upload would need the secret on disk (or add new members to v1 job files) |
| An output's parts | under a file key exported from the file's HPKE context, as inputs are | Messages of the HPKE context; then parts open only in order and a broken download starts over |
| The key of the parts | exported from the create's HPKE context, kept in the manifest | A second HPKE message per part; then every part needs the epoch's private key and its seal window |
| Outputs in the reply | never; each file is fetched on its own | Inline as base64; does not fit |
| Pool for media | not in this step | Media grants need the auction to price images and seconds |
| The deadline | 24 hours from the commit | From the create; then a slow upload eats the run's time |

## Open points

To settle against the code of the day before stage 5a (the media reader)
begins (`sealed-batches-rollout.md`). All six open media decisions (1 to
6) and the undecided Appendix D rules (7 to 9) must be settled before 5a.
None of 1 to 6 changes the formats above.

1. **Idempotent submits.** Which video providers accept an idempotency
   key on the submit. For one that does not, a stop between the submit and
   the stored `submitted` state can start a second job; the item then
   needs the provider's list of recent jobs, or the provider is left out
   of batches.
2. **What the routes charge and when.** The image and video routes
   authorize and settle in their own ways (per image, per second of
   video). The batch worker has to reuse those paths as the text worker
   reuses `serveOne`, and "Money" of step 2 needs a row for a video job
   that was submitted and never fetched.
3. **Confidential routes.** Which image and video providers run in
   enclaves, if any. Public text for media batches has to say that the
   provider sees the prompt and the media, as it says for text.
4. **Audio.** Speech and transcription have the same shape (a file in, or
   a file out) and fit these formats. They are not in this step's scope
   because the decisions name text, image and video.
5. **The storage hold.** The control plane has no hold for storage today.
   Its unit (bytes for a time), its price if any, and its quota are the
   owner's to decide.
6. **Limits.** The table above, against what the providers of the day
   take and return.
7. **A commit error's `file`.** The plaintext of a commit error's detail
   has `file`, "an integer from 0". Whether it is read as step 3 reads
   `index` (by its IEEE 754 binary64 value, a whole number below the
   number of the item's files) is not decided.
8. **The limit of a media answer as returned.** Appendix D gives "answer
   of a media item as returned" no limit. Step 3's answer as returned has
   the stored answer's 256 MiB; whether a media answer's is the same is
   not decided.
9. **The limit of the body of `400 batch_commit_rejected`.** The body has
   the shape of step 3's `400 sealed_request_rejected`,
   `{"error":{"code":"batch_commit_rejected","detail":{..}}}`, and no
   limit. By step 3's arithmetic it would be 16,436 bytes: the detail's
   16 KiB and the 52 bytes around it. Not decided.

---

# Appendix D: byte formats for step 5

`canonical` and the field types are those of Appendix A of
`sealed-batches.md`. The header, the batch id and the answer formats are
step 3's.

| Structure | Label or rule | Fields in order |
| --- | --- | --- |
| parts secret (32 bytes) | the create's HPKE context's export, with the exporter context `trustedrouter-sealed-v1/batch-parts` | |
| key of the parts of input file `k` of item `i` (32 bytes) | HKDF-Expand(SHA-256, the parts secret, `canonical(label, i, k)`) | label `trustedrouter-sealed-v1/batch-part-key`, `i` u64, `k` u64 |
| nonce of input part `p` | 12 bytes: 4 zero bytes, then `p` as u64 | |
| additional data of input part `p` | `trustedrouter-sealed-v1/batch-part` | batch id text, `i` u64, `k` u64, `p` u64, `last` u64 (1 for the file's last part, else 0) |
| `info` of an output file's HPKE context | `trustedrouter-sealed-v1/batch-file` | batch id text, the header hash as a hash, index u64, `k` u64, run text (empty), attempt id16 |
| key of the parts of an output file (32 bytes) | that context's export, with the exporter context `trustedrouter-sealed-v1/batch-file-key` | |
| nonce of output part `p` | 12 bytes: 4 zero bytes, then `p` as u64 | |
| additional data of output part `p` | `trustedrouter-sealed-v1/batch-file-part` | batch id text, index u64, `k` u64, `p` u64, `last` u64 |
| digest of an output file | `trustedrouter-sealed-v1/batch-file-digest` (SHA-256 of the canonical bytes) | part count u64, then the SHA-256 of each sealed part in order, each as a hash |
| `info` of a commit error's sealed detail | `trustedrouter-sealed-v1/batch-commit-error` | batch id text, the header hash as a hash |
| signature input of a commit error's sealed detail (signed as is) | `trustedrouter-sealed-v1/batch-commit-error-sig` | batch id text, the header hash as a hash, the SHA-256 of `enc` as a hash, the SHA-256 of the ciphertext as a hash |

An input part and an output part are AES-256-GCM with the key, nonce and
additional data above. A key is used for one file. Under one key each
position is sealed once: for an input by rule 4 (a place has one part,
and a part sent again is the same bytes); for an output because a file
key belongs to one attempt, which seals each position once and is then
gone. A file has at most 64 parts (an input) or 128 (an output).

A file as fetched: for each part in order, `u32be(length of the sealed
part)` and then the sealed part, which is the ciphertext followed by its
16-byte tag. No other bytes. With `?from=<p>` the stream begins at part
`p`.

The `seal` block of a media create has `"parts":true` after `count` when
any item has files. The header gains nothing: what the files are is in the
sealed items, which the header's context covers.

| Object | Limit | Fields |
| --- | --- | --- |
| item plaintext of a media create | part of the create | `custom_id`, `body`, and when it has files `files` [{`bytes` integer of at least 1, `sha256` hex 64, `media_type`}] |
| manifest, `v` 3 | 16 KiB | the fields of `v` 2, and after `seal`: `media` {`route`, `parts_secret` base64 of 32 bytes, `files` integer, `bytes` integer}. `deadline_bound` is `created_at` plus 172800 when `files` is at least 1 and plus 86400 otherwise; `end_bound` is `deadline_bound` plus 3600 |
| record of a media job, inside the envelope (`schema` 3) | as step 2 | today's fields and step 3's, and `committed_at`, an integer of at least 1, present exactly when the job was committed. What it and the record's deadline have to be beside the manifest is check four, under "The upload window and the job's times" |
| stored answer of a media item | as step 3 | step 3's fields, and after `ciphertext`: `attempt` hex 32 and `files`, a list that may be empty, of {`bytes`, `media_type`, `parts` integer of at least 1, `enc` base64, `digest` hex 64}. The signature input of step 3 gains, after the ciphertext's hash, the attempt as an id16 and the SHA-256 of the `files` array's stored bytes, as a hash |
| answer of a media item as returned | | `index`, `run`, `enc`, `ciphertext`, `attempt`, `files`, `sig` as stored; `files` in the exact bytes that are stored, since their hash is under the signature |
| sealed detail of a commit error, and its plaintext | as step 3's for a validation error | the detail as step 3's: `enc`, `ciphertext`, `sig`, sealed to the result key as an answer is, with the `info` and the signature input above. The plaintext as step 3's, with one more member: `file`, an integer from 0, the position of the file in the item's `files` |
| stored input part | a plaintext of at most 4 MiB and 16 bytes, and the format's overhead | a format 3 artifact (Appendix B) under the held key, and nothing beside it. Its plaintext is the sealed part exactly as it arrived: the part's ciphertext followed by its 16-byte tag. Its name is `artifacts/<batch id>/parts/<i as 8 digits>/<k as 2 digits>/<p as 4 digits>.enc`, which the artifact's additional data binds, as for every format 3 artifact |
| stored output part | 4 MiB and 16 bytes | the sealed bytes as they are returned, and nothing else, at `artifacts/<batch id>/files/<i as 8 digits>/<attempt as 32 hex>/<k as 2 digits>/<p as 4 digits>.bin` |
