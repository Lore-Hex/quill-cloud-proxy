# Sealed batches: the first launch

Status: decided on 2026-12-17 under the owner's delegation, after three
rounds of independent review of the plan. This document amends
`sealed-batches.md` (D), `sealed-batches-step-3.md` (S),
`sealed-batches-rollout.md` (R) and `sealed-batches-load-test.md` (L).
**Where one of them disagrees with this document, this document is
right** until that text is corrected. "What this replaces" at the end
names every section concerned. Terms are used as those documents define
them.

## The decision

Sealed batches reach customers without first moving every unsealed batch
to the held key.

1. **Sealed creates no longer wait for `held`.** The storage switch stays
   `off` and keeps its meaning for ordinary creates only: an unsealed
   batch is created, stored, run, read and removed exactly as today.
   Stages 2b (`shadow`), 2c (`held`) and 2d (the end of the cloud key)
   become a later program of their own ("What is deferred").
2. **The first launch is sealed managed jobs.** A sealed create with a
   `pool` block is refused. Sealed Pool jobs are a later program.
3. **A sealed job that is given up with its key has no partial read** in
   the first launch. What it was charged is given back on request.
4. **The release interlock is one rule in the gateway, checks the release
   already makes, and one check more.** No instance makes an epoch while a
   release replaces instances. The independent boot authority, its permits
   and its audit signer are not built.
5. **Qualification is a production run of sealed jobs**, judged by a real
   sealed client and by targeted checks, not by `shadow` facts.
6. **Finished jobs have a 28-day read window.** The bucket keeps its
   30-day lifecycle. Owner deletion is deferred.

## Why

`held` was to move every customer's ordinary batches to a new storage
format in one release. That is the risky change, and it is what the whole
of stage 2b exists to qualify: in `shadow` a customer's results still
come from today's path, so the only witness of the new format is inside
the instance, and the plan needed complete signed facts from every boot
and a proof that none was missed.

Nothing in what a sealed job gives depends on that move. A sealed job is
a format 3 job under the epoch its client sealed to. The code that
handles such a job is configured whenever custody runs, whatever the
storage switch says, and step 2's rule is that the switch starts and the
job decides (D, "Rules for this code"). A sealed job's client checks
every answer's signature, so the job has an outside witness that `shadow`
never had. And a format 3 defect can then reach only sealed jobs, which
do not exist before the launch.

## What is kept

- **The claim**, for sealed jobs only and in step 1's wording: nobody, the
  operator included, can read a sealed job without first publishing a
  gateway release that does it. Every qualification of D, "What can be
  claimed, and what cannot", stands.
- **What the client can check**: the signed receipt, deterministic retry
  of the same body, the signed detail of a validation error, signed error
  answers, the signed final summary, and finished answers that need no
  key of ours (S).
- **The loss rule** and its public limits (D, "When an epoch counts as
  lost", "Giving a job up").
- **The hard end** for sealed jobs.
- **Unsealed batches and all other requests**: unchanged, with today's
  protections and today's 30 days in the bucket.

## The scope of the first launch

| Kind of job | First launch |
| --- | --- |
| Unsealed, managed or Pool, provider-native or not | Format 2 under the cloud key service, as today. No hard end, no delete route (`404`), removed by the bucket's age |
| Sealed managed | Format 3, schema 2, under the epoch the client sealed to. S applies with the changes below to partial reads, retention, deletion and receipts |
| Sealed Pool | Refused: a create with both a `seal` block and a `pool` block is answered `400 sealed_pool_unavailable`, a rule about the clear part, before anything is opened |
| Format 3, schema 1 | None exists: the storage switch has never left `off`. The code keeps reading it as step 2 says. S's rules for such jobs wait for the later program |
| Format 3, schema 2, unsealed | Reserved for the later program. No image writes one. A reader passes it over as it passes an unknown schema over (`503 batch_format_newer`), and never handles it as format 2 |

Consequences, each of which S or R said otherwise:

- **Schema 2 is written only for a sealed create.** S's "every new job,
  sealed or not, is written in schema 2" does not hold.
- **`sealed:false` does not say "under the held key".** An unsealed batch
  is stored as today. Public text makes the claim for sealed batches
  only, as before.
- **Finished reads end after 28 days.** With valid headers, the owner
  can read the whole job from its stored final summary and answers
  while the clock is strictly before `ended_at` plus 28 days. At or
  after that instant, with the summary present, the gateway reads only
  the summary and returns `410 batch_expired`. It uses the custody clock
  when configured and the service clock otherwise. A different
  caller gets `404`. Once the summary is gone, there is no guarantee of
  results or status.
- **Finishing removes the input, then the active record last.** Cleanup can
  stop partway through. A concurrent create of the
  same body can also write the input again after cleanup and lose its
  record write. A finished read never opens that input. Leftover objects
  stay subject to the bucket's lifecycle.
- **The bucket keeps its 30-day rule.** Each object becomes eligible for
  deletion 30 days after its own write. The time of removal can vary.
  A managed job lasts at most 25 hours, so even the oldest answer is
  at most 29 days and one hour old when the read window closes. R's
  45 days remain a condition of the later programs.
- **Owner deletion is deferred.** The first launch has no delete route,
  deletion marker, `410 batch_deleted` or fourth task to remove jobs
  after seven days. The delete switch stays `off`.
  Unlike S's `off` row, this still enforces the 28-day read limit.
- **The rotation constant is four days.** The launch itself kept the 24
  hours of step 1. With four days there are two epochs or three to seal to
  in steady state, and what keeps the next one from being made has to last
  four days, not one, before sealed creates are refused ("What it costs").
- **A lost marker without a final summary** gives the owner
  `410 sealing_key_lost`. The gateway serves no partial answers and
  omits `"partial":true`. It treats a read with `partial=1` just like
  one without it. The objects stay subject to bucket lifecycle cleanup.
  Public text explains before launch that a job lost with its key
  must be resubmitted and how to get its charges back ("Compensation").
- **A job whose final summary exists is finished, whatever else is
  stored.** A holder that comes back can finish a job while another
  instance gives it up. D lets it work for up to 90 seconds after the
  marker ("Giving a job up"), and S's "its summary is never written" does
  not hold for it. Such a job has a lost marker and a summary. The
  summary takes precedence over the lost marker in a read with valid
  headers and for a repeated create. Every answer the summary counts
  was stored before it was signed. The same read window applies.
  A repeated create returns `410 sealing_key_lost` for a lost marker
  only if no final summary exists. Otherwise it follows S for a job
  that exists, subject to the receipt rules below.
- **Every charge a sealed item can make names its item.** The item's
  idempotency key is `tr-batch:<batch id>:<index>`. A path is open to a
  sealed item only if every authorization it makes carries that key, and
  no path open to one derives another key from it. A settlement or a
  refund carries the id that the control plane gave the authorization it
  closes, and no key; the control plane indexes each authorization by
  the key it was made under, so a charge is found from the item's key
  through its authorization. That holds for the first attempt, for every
  retry and for the workers of an image that a release is taken back to.
- **A sealed item never enters a route that fans out, serial selection or
  web search.** The routes that fan out make charges under request ids of
  their own, which name no item. Serial selection's request fingerprint is
  a keyed digest whose key is in the source. Web search shows the item's
  query to a search provider as well as to the model provider. The worker
  marks a sealed item's request, and a marked request that asks for any of
  them is refused before any provider or the control plane is called.
  The route is read from the members that name it alone, so a body that
  does not otherwise parse is refused all the same, and a marked request
  whose body does not parse even for a lenient key is refused before
  anything asks whether its key is lenient.
  For a marked request the client also refuses, in any case, every
  idempotency key but the item's and every route type but those of the
  four batch endpoints. The item ends as a failed item that was not charged. A create whose model is known to fan out or to be serial
  selection is refused by a rule about the clear part (`400
  sealed_model_unavailable`). That refusal is a courtesy, not the
  guarantee: an item's body can ask for any of the three in ways the
  clear part does not show. A test lists the paths a marked request can
  take and fails for one that can charge without the item's key.
- **What the control plane is sent for a sealed item.** What prices and
  routes it, as for any request: the model and the fallback models, the
  estimates and token counts, the service tier, the names of the
  parameters it uses and its input modalities, its routing wishes, the
  route type, timing and the provider chosen. S listed fewer of these
  ("What stays visible for a sealed job"); the rest decide its price or
  its route. Not a label (the user, session, trace, metadata, tags,
  referrer, categories, the client's context), not a digest of its
  content (the request fingerprint, the cache affinity key), nothing
  that key validation learned of the body, and not an image's address.
  Each body the gateway sends for a sealed item is serialized from a
  list of members, each with its type, nested members included; of its
  routing wishes it keeps those the control plane defines. Every other
  member is dropped, including one that a later change adds, and a
  listed member of another type refuses the item. The enclave holds the
  item to its routing wishes as it holds any request, and nothing of a
  sealed item is copied to a broadcast destination.
- **An item goes only where it can be asked for.** The worker's check is
  asked right before every request that carries anything of an item. Three
  providers are reached through a separate process, which cannot ask it.
  For Maple the gateway asks: the process of an item's request gets its
  connections through a tunnel of the gateway, and the check is asked
  there, before each connection and each piece that the process sends,
  until Maple's answer begins. Privatemode's process serves many requests
  over connections of its own, so nobody can ask there for one item, and
  for NEAR AI's GLM-5.3-Flash the gateway does not ask. The clients of
  these two refuse an item, and such a refusal stops the job's work until
  a later pass, not the item alone. The control plane does not know this,
  so the gateway takes those routes out of what it is offered for an item
  and goes on with the rest, in the order in which it was given. For a
  request that asks for confidential or trusted providers alone it also
  takes out a route that its own list does not admit, so that a route
  which the catalog has gained since the release does not keep an item
  from the admitted ones. If admitted routes were offered and none of them
  is left, the item is answered with `400 sealed_route_unavailable` and is
  not charged; if none was admitted, it gets the refusal that an ordinary
  request gets. A request that allows no fallbacks is given one route by
  the control plane; with several, an item is refused. An ordinary request
  keeps the routes that only an item cannot take. When it asks for
  confidential or trusted providers alone, a route that the gateway's list
  does not admit is taken out for it in the same way, unless it allows no
  fallbacks: then its list is judged as it came.
- **An item goes to a confidential provider unless its request asks for
  another level.** A request of a managed job that names no
  `provider.min_privacy` is handled as if it named `confidential`. The
  handlers of the four batch endpoints do that to the parsed request,
  before anything reads its level, so the body is not read a second time in
  another way. A level that the request names stands, a lower one too; every
  other preference is kept, and none of them counts as a level
  (`zdr` does not). For a marked request without a grant the client refuses
  to ask the control plane when no level is named, so a handler that left
  this out could not reach a provider. An item of a Pool job has its level
  from its grant, and an ordinary batch is as it was.
  - A create does not judge whether a model has a confidential provider: the
    control plane knows which models a name stands for. An item for which
    there is none ends as a failed item that is not charged, with the refusal
    that any request for confidential providers gets
    (`400 model_not_supported`, or `503 confidential_route_unavailable` when
    the gateway's own list admits none of the routes offered). Its message
    adds that the request can name another level. So does the refusal of a
    chat or responses request that asks for `deidentify`, which is not
    offered together with that level.
  - A sealed create for embeddings takes a `provider` that has `min_privacy`
    and nothing else, so that a level can be named there too. It refuses the
    member under another spelling (`Provider`), because the reader of the
    running request would take it. An ordinary create for embeddings still
    takes no `provider`.
  - The rule holds for the jobs that were created from 2026-12-27T00:00:00Z
    on, by the create time in the job's manifest. A gateway without the rule
    can have authorized an item of an earlier job, for any provider. The
    control plane refuses another request under the same item's key. So a
    gateway with the rule could not go on with that authorization: the item
    would end as failed and uncharged, although it may have been charged. An
    item of an earlier job therefore asks for what its request says, whenever
    it runs. That ends with the job's hard end, 25 hours after its create.
  - So every gateway has to have the rule before that time, and from then on
    no gateway without it may serve sealed batches.
- **A sealed create never selects another path.** It has an entry point
  of its own. A missing keyring, a failed storage setup, a missing
  permission or a malformed sealed request ends in a refusal, never in
  format 2 and never under the cloud key service.
- **No receipt is stored.** The first launch writes no stored receipt and
  hands none on (S, the create's steps 4 and 10). A client learns that a
  job was accepted from a receipt that an instance holding the epoch signs
  after it has written or checked the job. From an instance that may not
  use the epoch it gets `409 sealing_key_unknown` or
  `503 sealing_key_unavailable`, which say nothing about the batch, and it
  sends the same body again. Those two answers come only after the
  summary and lost-marker check given above. Every instance, whether it
  may use the epoch or not, answers a lost marker with
  `410 sealing_key_lost` when no final summary is stored. A job whose
  summary is stored is a job that exists, and an instance that may not
  use the epoch says nothing of it and gives one of the two answers.

## Sealed managed execution

S's "The hard end" asks that a worker start no request that could not end
in time, and leaves the time one managed request may take to the managed
path. For the items of a sealed managed job the first launch fixes it, on
the hard end's own timeline: the hard end is an hour after the job's
managed deadline.

- **No item starts after the managed deadline.** A sealed item is started
  only while at least an hour is left before the job's hard end. The time
  left is compared as an instant, not in whole seconds, on the custody
  clock, at the last moment before the item goes to the executor: after
  every wait of the executor's wrapper (its look at the keyring, the
  permission and the clearance). Exactly an hour left starts the item. An
  item refused there is not sent, and nothing is stored for it, no answer
  and no state: the run stops with `reason=hard_end`, and the item is
  answered `batch_item_not_run` when the job is finished at its hard end.
- **An item runs at most 50 minutes.** Each sealed item's whole execution
  runs under one deadline, 50 minutes from its start: every attempt and
  every fallback candidate, and the wait for each one's first byte,
  whatever a provider client allows one attempt. No client's limit bounds
  an item: one allows an hour while a stream makes progress, and a
  request's candidates run one after another. An item the deadline cuts
  while a provider works on it ends as a request a provider failed ends:
  the gateway answers `502 provider_error`, gives its hold back and
  settles nothing, and that answer is sealed and stored as the item's. An
  item that is cut while it asks for its authorization ends as a request
  that got none. One that is cut while it waits for the answer to its
  settlement may have been charged. Its hold is not given back, and it
  ends as a request whose settlement was not answered. A refund may take
  up to ten seconds more than the 50 minutes. An item started at the
  managed deadline ends ten minutes before the hard end, and its answer
  is sealed and stored in those ten minutes.
- **An item waits for a key that is busy.** The control plane lets an
  API key have only so many authorizations under way at once, and an
  address send only so many requests in a time. It refuses the next one
  before it reserves anything for it: `429` of the type `rate_limited`.
  That says nothing of the item, and nobody waits who could ask again,
  so the item does: it sends the same authorization, with the same
  idempotency key and nonce. Its pauses are drawn from a range that
  grows. They are at most 20 seconds, and as far as that allows none is
  shorter than the seconds that the refusal's `Retry-After` gives. No
  attempt begins half an hour after the first one that the item made in
  this run, or later; one that has begun by then is not cut for that.
  None begins either once the item's 50 minutes, which this time is part
  of, are over or its run was stopped. An item that is still refused
  then ends as a failed item, and what was refused charged nothing. No
  other refusal is waited out. It is the item's answer after the retries
  that every authorization has, and so is a limit that the key's owner
  set.
- **All attempts of an item are one invocation, and one charge at
  most.** A run can end with an item in hand: its instance stopped, or
  lost the job, or another item ended the run. The item has no stored
  answer then and is run again, as long as the job can go on and an item
  may still start. One that is not is answered `batch_item_not_run` when
  the job is finished. The control plane answers a second authorization
  under the item's key with the first one, and says with which invocation
  nonce that was made. A gateway uses such an answer only when the nonce
  is its own, so every attempt of an item gives the same one: the first 16
  bytes of the SHA-256 of a label, the digest of the job's manifest and
  the item's index. The key alone would not do. A caller names the
  batch, and can give a new job the id of one that was removed, or use
  an item's key for a request that is no item's; neither has the nonce,
  so neither is served on what the item was authorized for. The control
  plane closes an authorization one time, with the first settlement or
  refund that arrives, and answers every later one with how it was
  closed. So the item is charged once at most, whichever attempt that
  was for: the first one, when its settlement arrived before its answer
  was lost, and nobody, when it had given its hold back.
- **A later attempt learns its price.** An attempt that got back the
  item's authorization works out no price of its own, because the charge
  may be that of another attempt with other usage. It takes the cost from
  the control plane's answer to its settlement or refund, and sends that
  again, with pauses as above, until it has one. An answer says how this
  authorization was closed, and at what cost. A reply that calls the
  outcome pending, or names no amount, is none. The wait also ends when
  the control plane refuses the settlement or refund itself, when the
  item's time is over, when its run is stopped and when its job may send
  nothing more. Without an answer the item ends as a failed item whose
  cost the gateway never learned, or, if its run was stopped, is run
  again. A provider may be paid for every attempt.
- **A stopped item leaves its hold to the next attempt.** From the
  moment a run is stopped it sends no refund for the items it has in
  hand. Given back, a hold would leave the next attempt an authorization
  that can no longer be charged. What the run had sent for an item before
  that counts all the same. An item that fails, or that its 50 minutes
  cut while a provider works on it, gives its hold back as every request
  does. From the job's hard end on, an item in hand sends nothing any
  more, and no refund either. A settlement that was left to be sent later
  is for work that was done, and still goes out then, as S says. A hold
  that no attempt closes ends with the control plane's expiry sweep. That
  is also so when no later attempt gets as far as the item's
  authorization.
- **What the next attempt needs.** An item that had an authorization has
  to come back with the same request. The control plane compares the two,
  and refuses a key that comes back with another one. For an item's key
  it lets the region differ, because the next attempt may run in another
  one; before it has that rule, an item that comes back from another
  region is refused. An attempt that differs in more, because a release
  between the two changed what a gateway sends for the same item, is
  refused. So is one of a build that does not give the nonce above,
  after one that does, and the other way round ("How far back"). The
  item ends as a failed item then. If the first attempt had been
  charged, the charge is given back on request ("Compensation").
- **An answer keeps the item's charge.** What an item's settlement
  charged is kept in the state that is stored with its answer, for a
  failed item as for one that succeeded: a request can be settled and
  still end in an error, as an embedding that cannot be encoded does.
  The charge is the one the gateway reports after it has priced the
  settlement, the price it promised included when the settlement of an
  item's first attempt is left to be retried. A cost that is not known
  never replaces a known one. The customer sees a cost that is known in
  the response of an item that succeeded, and the sum of all of them,
  those of failed items too, in the final summary. The answer of a
  failed item has its error and no cost. The sum can differ from what
  was charged: a cost that the gateway never learned is not in it, and a
  promised price can be booked as another one. What is owed is what the
  control plane's ledger says.
- **An item's state stands in its answer, and nowhere else.** S keeps the
  separate state object of today beside each answer, as an index that is
  rebuilt when it is missing. A worker reads and checks every stored answer
  of a sealed job in any case, so the first launch writes no such object
  for one. The one create-only write of an answer stores the item's state
  with it, and whoever reads the answer counts the same. There is no copy
  that could say something else than the answer does, after a fault of the
  store either.
- **A run reads every listed answer before it adds to them.** A run starts
  by listing the job's answers, and it checks every listed answer before it
  writes an answer or publishes the progress it found. One answer that does
  not check ends the run. Only the lease on the job is written while the
  listing is read, as the next point says.
- **Damage stops the run's writes.** When a run sees a stored answer that
  does not check, or a state that does not open, in its listing or under
  the name an item's answer was being written to, it writes nothing
  after that: neither another item's answer nor a renewal of its lease.
  That covers the damaged answer and every later write, not what was
  written before the damage was seen: answers stored earlier, and the
  lease's renewals, which go on while the run reads its listing and while
  its items run. A run cannot do better without another protocol for the
  store. It learns of a damaged answer only when it reads it, from a
  listing or when a create-only write finds the name taken, and the store
  cannot make a write wait on a read that comes after it. The renewals
  are not held back until the listing has been read: they carry the
  run's claim and nothing of an answer or a state, and a run that stopped
  renewing while it read a long listing would let its claim lapse and the
  job pass to another worker in the middle of the reading.

## The switches

`sealedCreateMode` gains a position.

| `sealedCreateMode` | A create with a `seal` block |
| --- | --- |
| `off` | refused exactly as an unknown field is today (`400`) |
| `test` | taken from the test workspace only; from anyone else refused exactly as under `off` |
| `accept` | taken from every caller |

A create without a `seal` block is today's create in every position.

**Where the test binding lives.** Under `test` the create takes a sealed
create only from the test workspace, one ordinary workspace of ours. The
image names it by a compiled constant, the hash of its random id, and
compares that with the workspace the control plane's key validation
returns. That one validation decides the create. Anyone else's create
goes on from it as today's, and is refused as under `off` before anything
of the sealed create runs. After the create nothing depends on the
binding, and no create, item-state or finishing format has a member for
it: a test job runs, is charged, finishes and is read as a sealed job will
be under `accept`, on the same providers and at the same prices. The test
workspace's credit and its key's limit bound what a test can spend.
Disabling the key stops new authorizations: the control plane authorizes
every sealed item itself, never a gateway on its own, and refuses a
disabled key. An item that was authorized before may still be sent, to a
further provider too, until it ends; it is charged at most once.

Allowed together for the first launch, and pinned by the test that
refuses every other combination:

| Custody | Storage | Create | Delete | Media |
| --- | --- | --- | --- | --- |
| `off` | `off` | `off` | `off` | `off` |
| `dark` | `off` | `off` | `off` | `off` |
| `dark` | `off` | `test` or `accept` | `off` | `off` |

The delete switch stays `off`. The second row stops new sealed creates
while custody stays on. The rows of R with storage at `shadow` or
`held` belong to the later program and keep create at `off` until
that program's plan says otherwise.

## How far back

An image that cannot handle what is already stored must not run, as a
rollback target either. The table lists required capabilities.

| Once this has been on in production | Every image that runs, or can be rolled back to, must |
| --- | --- |
| `test` (the first sealed job) | run custody and be on the custody list in force; read schema 2; serve finished answers without a key and enforce the 28-day read boundary; give up a job whose epoch is lost. All but the one image named below must also run and finish sealed jobs, refuse the provider-native path and forward no label for them |
| `accept` | have every capability of the row above, without exception, and give every attempt of an item the same invocation nonce ("Sealed managed execution") |

Turning create back to `off` stops new sealed creates. It does not stop
the workers, and it removes none of these capabilities. The jobs that
exist are run, read and finished by that image.

The first images that carried `test` gave each attempt of an item a nonce
of its own. They run and finish sealed jobs. But when such an image and one
with the common nonce take a job over from each other, in either direction,
the items in hand that have an authorization are refused and end as failed
items. Under `test` that can happen only to our own jobs, and no job that
was running then is evidence for "Qualification". Under `accept` it must
not happen, so both the image that runs and the one that a rollback returns
to have the common nonce by then.

The first image with every capability may itself carry `test`. The one
exception in the first row is the image that ran before it, so that a
release that carries `test` can be taken back. Under `test` a sealed job
can come only from the test workspace, which is ours, and it sends none
before the first image that carries `test` runs everywhere with custody
on. So what the image before it finds, if the gateway is rolled back to
it, is at most our own test jobs. It runs no sealed job and finishes
none. What becomes of one depends on how far it was:

- **Its final summary is stored.** Its owner reads the whole job with the
  two headers, as before, until the read window closes. What finishing had
  not yet removed stays.
- **It has no summary, and it is marked lost or its epoch is lost.** It is
  given up as in every image: it is marked lost, if it is not yet, and a
  read answers `410 sealing_key_lost`. The marker comes before the epoch: a
  job that is marked stays given up on an instance that holds its epoch.
- **It has no summary and no marker, and its epoch is available.** It is
  passed over: the older image opens the record and the manifest, sees what
  they are, writes nothing, runs nothing and answers a read with
  `503 batch_format_newer`. The job waits for the next image with the
  capabilities, or for the bucket's 30-day rule.

With `accept` the exception ends, as R requires for readers before
writers: `accept` ships only after an image with every capability has run
everywhere with custody on, and from then on every image that runs, or
can be rolled back to, is one.

## The storage reader

The fourth line of the order of work is an image that knows schema 2 in
storage. What S and D leave open for it is settled here.

- **Two schemas are known**: 1, as step 2 wrote it, and 2. One function
  says so, and every place that asks uses it: the read, the open, a
  rewrite, the search for jobs and the marker's step. Any other number is
  passed over as before.
- **A record's schema and its manifest's `v` are the same number.** An
  envelope of schema 2 beside a manifest with `v` 1, or the reverse, fails
  check 2. A manifest kept in memory is kept with its `v`.
- **The verified context holds the schema**, and for schema 2 the
  manifest's `sealed`, `end_bound` and `seal`. A rewrite of the record
  writes the context's schema. No code writes a schema of its own choice.
- **The record of schema 2** is today's record with `sealed` and
  `end_bound`, and on a finished record `ended_at`. In the record,
  `sealed` left out reads as false. Check 4 adds one comparison: the
  record's `sealed` and `end_bound` equal the manifest's (for schema 1,
  false and none). It is made for a managed record and for a Pool record
  alike. It does not judge the value of `end_bound` (S, "Schema 2"). It
  is made on the record as it is written: `sealed` is `true` or `false`
  when it is there, a record of schema 2 has `end_bound` whatever its
  value, zero included, and a record of schema 1 does not have it. A
  `null` is neither a value nor a member left out.
- **Without the epoch every schema 2 job is alike.** Nothing is opened, so
  whether a job is sealed is not known: a read answers
  `503 sealing_key_unavailable`, as for schema 1.
- **With the epoch**, after the checks and, on a read, after the owner
  check, a schema 2 job that is unsealed or a Pool job is passed over:
  `503 batch_format_newer`, no work, no rewrite, no finishing. An image
  that does not have every operation of a sealed managed job (lines 6 and
  7 of the order of work) passes that job over in the same way, and "How
  far back" keeps such an image from running once a sealed job can exist,
  but for the one image that it names, and that one only under `test`.
- **A finished record of another schema is not replaced.** The finished
  name is the one name a job writes without having read what is there.
  When that name holds a record of a schema other than the job's own, the
  write ends as a pass-over: the record is not replaced, not repaired and
  not opened, and the job's active record stays. No image puts two
  schemas under one batch id. The rule is for a store that a fault left
  so.
- **An active job of schema 2 whose epoch is lost is given up as step 2
  says**, whatever its record says of `sealed`: giving up opens nothing
  and cannot tell.
- **A finished record of schema 2 is never given up.** Step 2 writes a
  closed marker when the owner reads a finished job whose epoch is lost,
  because nothing of that job can be opened again. What a finished sealed
  job left is read without the epoch (S, "Reading"), so a marker would
  take a whole job from its owner. A read that reaches such a record
  without the epoch answers `503 sealing_key_unavailable`; the read path
  of line 7 serves a finished sealed job before any record is opened.
- **Giving up removes no objects.** The gateway leaves them for the
  bucket's 30-day rule.
- **The side field of shadow is as it was.** It knows schema 1, and the
  first launch never turns shadow on.

## The release interlock

This replaces stage 1c's third piece and the "future boot rules" of D,
"Operations". It protects one thing: a planned operation does not remove
the last holders of an epoch that a client could have sealed to. It does
not cover a second, independent fault during the operation (a holder
that stops by itself, a repair by the platform, a zone that goes away);
that stays the public limit D states.

**The rule in the gateway.** An instance makes an epoch only while its
accepted custody list names exactly one image, its own. Every release
puts the incoming image on the list beside the running ones before it
replaces an instance, and takes the others off after its last check: the
transitional and the final list that step 1 already has. So an instance
that has accepted a release's list makes no epoch, by rotation or by the
cold-start rule, until a release has ended. It imports, opens, proves,
answers hand-off requests and advertises as before.

Nothing new carries this rule. The list is signed, an instance that has
accepted none makes no epoch anyway, no instance goes back to an older
list, and after an import an instance's list is never older than the one
its sender exported under (D, "Hand-off"). The list is narrowed only
after the last step of a release, and releases do not overlap. A
release whose runner stops leaves the list as it is, so the rule holds
until a later release ends.

A list that names one image stops nothing. So the rule protects a
release only if the release's list names two, and only on machines that
have accepted it. The checks at entry are about exactly that.

**At entry**, `continuity-before` requires what it requires today: a
strict, settled inventory of every region, a fresh signed answer from
every instance, two holders of every epoch, and on both trust hosts one
list that names the incoming image and every running one. It requires
four things more.

1. **The list is this release's own, and it names at least two images.**
   It was issued from the release's transitional policy. No time is
   compared for that: the policy's own time of issue is earlier than its
   arrival on `main` and does not serve. The list's signing certificate
   names the commit of `main` at which its issue started, and an issue
   reads the policy from `main` no earlier than that commit. Entry
   requires that the policy file at that commit is, byte for byte, the
   release's own transitional policy. Lists are issued one
   at a time, each from the accepted-image policy that `main` holds at
   that moment, and an issue takes an image off the list only when that
   policy is a final one. From the moment a release's transitional
   policy is on `main` until its own last step, the policy is
   transitional, so no issue that reads it narrows the list. An issue
   that read the policy of before can narrow the list to that policy's
   one image, and it comes before every issue that reads the new one. So
   a list that was issued from the release's policy and names two images
   is followed, until the release's last step, only by lists that name
   them too. A list issued earlier gives no such assurance:
   the narrowing that the release before asked for may still be on its
   way to the trust hosts. And a release of the image that is already
   the only one listed leaves the list naming one image, under which
   every instance may still make an epoch. It is refused at entry.
   Machines of that image are replaced by the guarded removal by name
   (below), or with the next image.
2. **Every instance's attested document names that list**, by its time of
   issue and its hash.
3. **No machine that could hold a key is outside the inventory.** A
   gateway that runs outside the inventoried groups (a standby group, a
   machine made by hand) with an image the list names refuses the entry,
   until it is removed, for which there is a procedure for the US Central
   standby only (below), or taken into the inventory. That its traffic is
   kept apart does not keep it
   apart from custody. A reference that cannot be resolved to a digest
   counts as one the list names.
   Entry finds such a machine by what every confidential machine is
   told when it starts, the image to run: it lists the machines of the
   project that are told one, and compares the image of each machine
   that the inventory does not hold with the list. The listing asks for
   that one key by a pattern anchored at both ends, because gcloud's
   plain comparison also takes the key in another case, and a row of
   any other key makes the listing fail. A reference that ends in a
   digest is judged by that digest alone: the image a launcher starts
   from such a reference is the one with that digest, and a name
   before it that is not well formed can only make the launcher start
   nothing. So a malformed name with a digest the list does not name
   makes no holder, and one with a listed digest refuses as any other.
   Of the grammar only one `@` and the reference alphabet are asked,
   with the part before the `@` no longer than a repository name and a
   tag can be together (255 and 128 characters, 384 with the `:`). A
   digest after a name of another form, such as a registry written as a
   bracketed address, is not taken, and the reference cannot be told. A
   release's own tag is resolved by the registry, as the release
   resolves the tags of the running templates when it makes its list:
   the release workflow writes such a tag once and never moves it. No
   other reference is resolved, so a machine that is told one counts as
   listed. The listing is whole or it is not used: one that could not
   reach a zone fails, and one that does not show every machine of the
   inventory is not trusted to show the others. The judgement ends
   thirty seconds after it starts, or when the time of the check that
   calls it ends, whichever comes first: it is handed that end as an
   instant, never as the time that was left when its caller looked.
   Each read must be over by then, the time gcloud takes to start
   included, and takes no longer than one read may; an answer that is
   read and parsed only later is not taken. gcloud leads a process
   group of its own, and that whole group is ended once gcloud has
   exited, whatever its status, or once the read's time is over, before
   the read returns. A group that cannot be signalled is not taken for
   one that is gone: gcloud itself is then signalled, and is waited for
   two seconds at most. Beyond that are a start of gcloud that itself
   takes longer than the read's whole time, which nothing cuts short
   (the read ends as soon as it returns); any process that leaves the
   read's group, in the same session or in one of its own (gcloud's
   usage report, the one such process it is known to start, is turned
   off); and the reads of a check that is itself ended by force. The
   runner's cleanup at the end of the job takes what is left of them.
   The rule takes three things as given. What a machine is told is what
   it runs: a machine whose instruction was changed or taken away after
   it started is not found this way. The listing is of one moment: a
   machine made after it was read is not in it. And a release's tag
   still names what it named when the machine started: the registry
   itself does not keep a tag from being moved, only the release
   workflow does. Each of the three is undone only by an act of an
   operator inside the project and not by a release, and the interlock
   answers for what a release does.
   In the first release that carries this rule it reports and refuses
   nothing, and entry does not judge it: entry's step is the one it was
   without the rule. A step of its own, right after entry has passed,
   reads the inventory and the list on both trust hosts as entry's
   round does, judges the rule once, and prints in its own log what it
   would have refused, as a warning. That step has its own time limit
   and is allowed to fail, and nothing reads what it prints, so it can
   change neither entry's result nor entry's time, and the rule's first
   judgement of the real project can cost no release. The change after
   that one makes the rule refuse: it moves the judgement into entry,
   inside the round, after everything but the last question about the
   list's freshness, and takes the step away.
4. **Every epoch has two holders in the region that rolls last.**

Call the epochs that exist then E0. If no instance holds any epoch, E0
is empty ("What it costs"). An epoch of E0 counts for as long as it has
not reached its `open_not_after`. From then on its holders destroy it,
as D requires, and no check asks for it.

**Why no epoch joins E0 during the release.** An instance that holds an
epoch of E0 after entry has the release's list or a newer one: it was in
the inventory at entry (2), or it imported the epoch, and after an
import its list is never older than its sender's. Until the release's
last step every such list names two images (1). So it makes none.

That leaves an instance that started after entry and has imported
nothing. It has no rotation to make. The cold-start rule lets it make an
epoch when, five minutes after its first request and after three
requests, it still holds no epoch inside its seal window, whatever was
answered in between. Under the rule above it then also needs a list that
names only its own image, which is a list older than the release's. An
instance fetches the list from both trust hosts every two minutes, the
shorter of the hosts' cache lifetimes is one minute, and any import
leaves it with a list at least as new as its sender's. So the instance
has the release's list long before the five minutes are over, unless its
fetches and every import fail for that long: a fault of its own, which
the interlock does not claim to cover. An epoch made that way is not
advertised for thirty minutes, and not before a holder of it is known in
every region the instance has heard from.

**Before the last wave**, in the rollout job itself and before anything
of that wave is replaced, a read-only check: every instance of the last
region gives a complete signed answer, and every epoch of E0 that has
not expired, and every epoch any of them holds, is proven by two
instances outside that region.
The wave does not start otherwise, and the release fails as any release
does. This is today's reporting gate made blocking for the one wave that
needs it, without its drain: during a release the rule above already
keeps every instance from making an epoch.

An instance outside the region counts as a holder only while nothing is
replacing it: it runs its group's template, no action is pending on it,
and neither the inventory nor its own answer says it is draining. The
regions outside need not be settled beyond that, but the inventory has
to be read whole: a gateway machine that belongs to no group, or a group
with two versions, makes the check ask again. An instance of the last
region that carries a drain value already is asked all the same.

The check is the last thing done by the step that rolls the regions
before the last one: they are promoted, and nothing of the last region
is touched yet. It is not in the last region's own step. That step
changes the backup domain's DNS with credentials for the other cloud
that live for an hour and are renewed just before it, and a check at its
head would bring the step's last change that much nearer to their end.
The rollout job has no minutes for a step of its own either. So the
check takes its time from what the step before is counted at and did
not use: its forward deadline and the minutes after it. It takes none
of the job's hold budget, and reads no hold records. It ends there, and
after ten minutes at most. A wave that used all of it leaves the check
none, and the check has then not passed. Of this time it waits at most
five minutes for holders, and each time it asks every instance again.

In the first release that carries it the check reports and does not
block, so that its first judgement of a rollout in flight costs no
release. The change after that one makes it block.

**Why one check is enough.** Take any epoch of E0, for as long as it has
not expired. Two instances of the last region hold it at entry (4). The
waves before the last replace nothing in that region, and neither does a
recovery of one of them. The last wave starts only after two instances
outside it have proven the epoch, and its recovery replaces nothing
outside it. A check before every wave would let entry ask for less (two
holders anywhere, as today). It is not built, for a reason of the
workflow: the rollout job runs within minutes of the six hours a hosted
job may take, and a check before every wave would need minutes that it
does not have. The reporting gate goes on observing every wave, as
today.

**Recoveries and rollbacks need no check of their own.** A recovery or
rollback inside a release removes instances only of the wave in flight.
So at every moment of a release, whatever fails and whatever the
platform goes on doing after a runner has stopped, instances that
nothing is replacing hold every unexpired epoch of E0 twice: before the
last wave those of the last region, and from its check on those outside
it.

**At exit**, `continuity-after` as today: every instance is settled on
the incoming image and proves every epoch, those of E0 that have not
expired among them. Only then is the list narrowed, and with that
instances may make epochs again.

**Removals outside a release** are by name, and one thing makes them:
the tool that moves a group out of a zone without capacity, or takes one
named instance out of an enlarged group. Its workflow waits in the
release workflow's queue, so no release of this repository runs beside
it. Before the tool deletes an instance, it asks every instance of the
inventory that it can reach for its signed answer. Every epoch that one
of them has proven in this run, and whose open window has not ended, has
to be held by two instances that stay. As before the last wave, an
instance counts only while nothing is replacing or draining it. What
happens after that look is not seen. So the deletion is asked for within
five minutes of it or not at all, and two holders are wanted because one
can be lost in between. An epoch that an instance makes after its answer
is advertised thirty minutes later at the earliest, so the instances that
go are not put into the drain state first.

An instance that is to go and gives no answer is not removed: which
epochs it holds cannot be told. No release gets past entry while it is
there. So a person can decide to let it go all the same, when it cannot
be repaired. It then goes after five looks in which it gave no answer
and two instances that stay did. An epoch that only it still holds is
lost with it (D, "When an epoch counts as lost"). An instance first
advertises an epoch when it knows of a holder in every region it hears
from. But such a holder can have lost its copy since it signed, even
before that first time, or it goes in the same removal, or the instance
was cut off from the other regions. That none of this has happened is
not proven.

The US Central standby, a group outside the inventory (3, at entry),
goes by the same workflow and the same deletion, with a proof that asks
its instances too and counts none of them as one that stays. They serve
no traffic but can work on batches. So here they are put into the drain
state first, and the proof that counts is asked for fifteen minutes
after each that answers has said that it is draining. One that then says
that it is not stops the removal. An instance's batch workers count the
time in that state from its beginning. So before it begins, each
instance that answers has to say that it is not draining, which one that
has not noticed the end of an earlier drain does not say. The proof
about the epochs is asked for once before all this, so that nothing is
changed when an epoch has too few holders, and an epoch that was proven
then still counts at the end. An instance gives a signed answer to all
of these questions, and from the same boot, or to none of them: another
one stops the removal, and one that answers none is a person's decision
as above. Any other machine outside the inventory is not covered: its
removal waits for a procedure of its own.

A removal that lets the platform choose is not used. The runbooks have
no command that removes or replaces a gateway, other than the start of
this workflow, and a source test fails when a script, a workflow or a
runbook holds a call it knows for that outside the guarded places.

**What has to be true first.** Every image that runs or can be rolled
back to applies the rule. So the rule ships, then one more release, and
only then does the interlock count.

**What it costs.** While a list names more than one image, no epoch is
made. A release that fails leaves it so until a later release ends. An
epoch's seal window is seven days, and its successor is due when four of
them are left. If the list names more than one image through all of those
four days, no client can seal to an epoch after the window's end, until an
instance has accepted a list of one image and made the next epoch, and
a holder has advertised it. A create that was sealed in time is still
accepted for two minutes (S, "Epochs"); after that sealed creates are
refused, and nothing is lost.

A release does not end with a list of one image. It ends by writing a
final policy. The list of one image is issued from that policy by the
list's own workflow and published to the trust hosts, and an instance
accepts it on a fetch after that: minutes in all, and no fixed number
of them. The next release writes a policy of its own only after it has
built and qualified its image, which normally leaves that time, and an
issue of one image that had begun can still appear after that policy is
written. When none does, the list goes on naming more than one image
through that release too. An epoch that is made is not sealed to at
once either: an instance advertises it after it has held it for thirty
minutes (or the epoch is twelve hours old) and the epoch has spread (D,
"The keyring"), and when its document names it. An alert fires when the
epoch that an instance prefers has less than three days of seal window left.
Epochs that are made in time always leave more, also at an instance that has
just started and still prefers the one before the newest. After a release is
taken back to an image that makes the next epoch on day six, the alert fires
from day four on.

If that state lasted until every epoch had expired, five weeks after
the last seal window closed, no instance would hold anything and no
instance could make anything. A release has to be able to enter all the
same, or the list would never be narrowed. In that case, and in no
other, entry and exit pass without an epoch:

- Every instance gives a complete signed possession answer that proves
  no epoch. An instance without an epoch has no document. Its identity
  and its image are taken from the attested card of that answer, which
  the answer's check verifies already.
- The list (1) and the inventory (3) are required as always.
  Requirement 2 needs a document and requirement 4 an epoch, and there
  is neither.
- At exit every instance is on the incoming image, gives a complete
  signed answer, and proves every epoch that any of them proves by then.

Nothing that is stored when such a release starts depends on an epoch.
No key was inside its seal window for five weeks. A job that was not
finished while its epoch lasted is given up, as D says, and what a
finished job left is read without an epoch (S, "Reading"). What such a
release lacks is requirement 2, so the stop is not shown for it: an
instance that has not accepted the release's list could make an epoch
while the release runs. The checks cover such an epoch only where they
see it: the check before the last wave if an instance of the last
region holds it then, and the exit check if any instance proves it
then. One that is made and lost between them is not covered. No client
seals to it before an instance has held it for thirty minutes (or it is
twelve hours old) and knows a holder of it in every region it has heard
from in the last thirty minutes, which need not include the last region.

**What this gives up.** D's authority design signed each boot's
clearance with a key in separately administered hands and kept an
independent audit. That separation of duties is not built. It was never
part of confidentiality: it changed when an instance may make or first
advertise an epoch, never who may hold one. Whoever can run a release
can remove every gateway under any design; the interlock is there for
mistakes and faults.

## Qualification

One production run of sealed managed jobs from the test workspace, with
create at `test`, on the build that is to carry `accept` (below), against
real providers and the real store. It passes on four kinds of evidence
together:

1. **The sealed client.** For every job: the attested key and a custody
   list the client verified itself, the receipt, an answer for every
   index, every signature, every decryption, the final summary, and the
   content each request asked for. Every refusal and every uncertain create
   is recorded. The same body sent again, a read through another
   instance, a missing answer and a signature that does not verify are
   each exercised.
2. **The forced cases** of L, for managed jobs and with the evidence that
   "What this replaces" names, each shown by the store and not only by
   the client: an orderly stop of an instance in the middle of a stored job,
   with the job's durable progress, the stop, the takeover by another
   verified boot and the completion; a rewrite that lost a conditional
   write and then went on. For normal finishing, the run must show the
   final objects in place, the input removed, and the active record
   removed last.
3. **The control plane and the store.** The test workspace's attempts,
   charges, reservations and late work reconciled: every authorization
   settled or released, no reservation left, and the charges equal to the
   costs that the answers and the summaries show; holder marks and no
   unexpected loss decision; a finished read from an instance that holds
   no epoch.
4. **Targeted failures**, in tests and reviews: an expired permission, a
   missing or invalid manifest, an unsupported schema, a failed write, a
   marker race and an expired epoch each end as S and this document say;
   no path reaches the cloud key service, the provider-native
   submission, an orchestration route or a log line with content.
   Tests must also exercise finished owner reads immediately before,
   at and after `ended_at` plus 28 days, both with custody and without
   it. Verify the whole result before expiry and `410 batch_expired`
   with only the summary read at and after expiry. Check that the
   summary takes precedence over a lost marker on reads and on repeated
   creates.

L's target rate, plateau, bounded queues, spend ceiling and stops for
customer impact stay. A stop for customer impact is the driver's own: it
sends nothing more, and the test key is disabled, which refuses further
authorizations for the jobs already accepted ("The switches" says what
may still be sent). No fleet-wide facts collector, lifecycle ledger or
signed archive is a condition of this launch, and no release runs in
`shadow` for it.

**The build that ships `accept`** has the qualifying run's source and
build inputs with only the reviewed change of the create switch. Every
switch change is a new digest, so the digests differ. The comparison
covers everything the image is built from: the gateway's wiring, every
imported package, the sidecar, the build tags, the module files and the
toolchain. A change of behaviour in any of it needs the run again.

## Conditions

**Before the first `test` release.**

- The image that carries `test` has every capability of "How far back".
- The interlock counts ("What has to be true first"), its checks block,
  and each has refused in a test with a fleet of its own: a list from
  before the release, a list that names one image, an instance that does
  not name the release's list, a listed image outside the inventory, a
  last region that does not hold every epoch twice, a last wave whose
  epochs are not proven outside it, a named removal without two outside
  holders. The custody-list admission of R, 1b, stays a report: entry
  requires the same list on both hosts, and more, and it blocks.
- The store's acceptance test has passed against the production store.
- Test admission is authenticated: under `test` a sealed create is taken
  only from the test workspace, as the control plane validates its key,
  and from anyone else refused exactly as under `off`.
- It is confirmed that the control plane ends an authorization that
  nobody settled (R, 2c). R's second confirmation is about Pool orders
  and waits for them.

**Before the first test create.** That image runs everywhere, with custody
on.

**Before `accept`.**

- An image with every capability of "How far back" runs everywhere, and
  is the one that a rollback returns to.
- One real rotation under the interlock's rule, with every instance
  holding every epoch of before and the new one.
- The gateway's and the reference clients' vectors and negative tests
  pass for what the launch supports.
- The qualification run has passed, including evidence of finishing
  cleanup in the run and the targeted read-window tests.
- A readback of the production bucket policy confirms the 30-day
  lifecycle rule covers every object a sealed job writes, with no
  earlier removal rule, versioning or soft delete.
- A release and a rollback rehearsal passed with sealed jobs outstanding.
  The rehearsal may be the release of a revert at `test`. It counts when
  the builds on both sides have what "How far back" asks for `accept`, the
  release passed its blocking custody checks, and the incoming workers
  finished the outgoing ones' jobs with verified answers and summaries and
  with charges that agree with the ledger. Tests show separately that
  turning create back alone refuses new sealed creates from other callers,
  while the jobs that exist finish and stay readable.
- The public text is written and reviewed. It explains the read window,
  lifecycle eligibility and how to ask for a charge back. It promises
  neither a precise removal time nor access after the summary is gone.
  Clients and public text offer no owner deletion or partial results.
  The procedure of "Compensation" has been walked through once for each
  of its cases with a real ledger entry.

**After `accept`, before anything is announced.** `accept` is a switch,
not the launch. Under `test` only the test workspace is taken, so no
other workspace's sealed job can come before `accept`. These are the
first things done under it, before the public text changes and before a
preview label comes off:

- A paid probe with the reference client from another workspace, approved
  by the owner for that probe.
- One batch from each SDK, sealed by one and read by another from its job
  file (R, stage 4).

If one of them fails, create goes back to `test`. It goes to `off`, as
R says (3c, "It has to stop"), if sealed content appeared where it must
not or a receipt or an answer did not verify.

## Compensation

A customer does not pay for sealed work that was taken away. In the
first launch a person gives the charge back, on the customer's request,
as S already says of the hard end. Nothing automatic is a condition of
`accept`.

| Case | What the customer shows | What is given back |
| --- | --- | --- |
| A job given up with its key | the batch id, as its owner | every charge made for that job |
| An item whose stored answer is an error although it was charged: `batch_item_not_run` at the hard end, or an error answer after a charge that a retry could not repeat | the batch id and the index, as the owner | that item's charge |

The person finds the charges in the control plane's ledger by the item's
idempotency key, which names the batch and the index and is bound to the
owner. Every authorization for the item was made under that key, and no
other key names it ("The scope of the first launch"). The control plane
indexes an authorization by the key it was made under, and each
settlement or refund carries the id of the authorization it closes, so
the item's charges are the settlements of the authorizations found under
its key. The person gives back what is still outstanding, once, and
records it. An amount is never taken from an object in the bucket. The
control plane may delete its record of a charge from 30 days after it
settled (its runbook, "Sealed batch compensation"). Where the ledger no
longer shows a charge, the person and the customer agree on an amount
instead, and the record says so. An authenticated owner's claim for an
index is accepted: the item's state is sealed, so nobody else can say
which item lost. This is a promise on request. It does not show that
every such charge was found, and the public text does not say so.

## What is deferred

| Program | What it needs first |
| --- | --- |
| Unsealed batches under the held key (2b, 2c, 2d) | Everything R and L say of those stages, unchanged, with a retention rule that does not lengthen ordinary data's 30 days without saying so |
| Sealed Pool jobs | `sealed-pool-orders.md`, for orders of at most three days with `on_deadline` `"cancel"`: such a job is accepted by its record, and registering its order is work that can be repeated, so that a signed receipt is never for a job that registration recovery can sweep away. Longer orders need their own times for reading, storage and the rotation of the keys |
| Partial read after a lost key | A bound on how late a loss can be established, or a rule that keeps the sealed answers when it is |
| Owner deletion and the seven-day task (3b) | Before any image starts a deletion, every running and rollback image must honour deletion markers and finish removals. Verify owner deletion and removal by age in production as part of that program |
| Sealed items on orchestration routes | Every charge of such a route carrying the item's identity |
| Compensation without a request | An authenticated report from the gateway of what was given up and which items did not run, kept apart from the job's objects |
| The cost of a failed item in its own answer | A new member of the opened answer, which every client has to know before a gateway writes it |
| First advertisement only with a recent holder in another region | Evidence per epoch and region with its time. It is about a loss outside any release, which the interlock does not claim |
| Independent authority for the interlock | A second administrator |
| Media (step 5) | `accept`, and its own plan for storage |
| The stored receipt (`accepted/`), its repair, and a receipt handed on by an instance that may not use the epoch (S, the create's steps 4 and 10) | A reason to want it. No guarantee depends on it: a job is accepted from the moment its record is written, and a receipt is signed only by an instance that has just written or just checked the job |

## The order of work

Each line is one or more reviewed changes. The storage switch is not
touched by any of them. After the first, the second, third and fourth
can proceed side by side; so can the work at the control plane.

1. This amendment.
2. The gateway's rule for making an epoch.
3. The release's checks: the four at entry, the blocking check before
   the last wave, an expired epoch passed over, the empty case, the
   guarded removal by name, the source test, the runbooks, the alert.
4. The storage reader: schema dispatch, schema kept on every rewrite,
   loss handling for schema 2.
5. The sealed key interface and the managed sealed create, admission off.
6. Sealed managed execution: answers, item state, the hard end, the
   refusal of orchestration routes.
7. Finishing with the input's cleanup and the active record removed
   last, the finished-answers branch, and the read path with the 28-day
   read boundary and `410 batch_expired`.
8. Deferred with owner deletion and the seven-day task.
9. Test admission, and the settlement checks.
10. `test`, and the qualification run.
11. `accept` for sealed managed jobs, and then what "Conditions" asks
    before anything is announced. The SDKs' previews and their labels
    are as R, stage 4, says.

## What this replaces

| Text | Now |
| --- | --- |
| D, "What can be claimed, and what cannot": "From step 2 the batch is stored under the held key" and the sentences that follow from it; "Decisions", the row "Unsealed batches" | Unsealed batches stay as today until the later program |
| D, "Steps and switches": with the storage switch at `off`, jobs use the cloud key service; "The switch": `off` gives a new job format 2 | True of a create without a `seal` block. A sealed create is format 3 in every position of the storage switch, and is never handled through the cloud key service |
| D, "Operations": the "future boot rules", authority mode and the protected dispatcher; the gate before each action of a rollout, a recovery included; the drain, and that a gate's result permits a deletion only while the cohort stays drained | "The release interlock": one blocking check, before the last wave; no drain inside a release; a recovery needs no check |
| D, "Start, creation, rotation": what making an epoch needs | Add the rule of "The release interlock" |
| S, "The switches": the create table and "every new job, sealed or not, is written in schema 2"; the sentence that ties `accept` to `held` | "The switches" |
| S, "Schema 2", "Finishing a sealed job", "The seven days", "The hard end": what they say of an unsealed job of schema 2, and of a job of schema 1 | "The scope of the first launch" |
| D, "Decisions", "What step 3 will need" and "Later steps" (retention and deletion of finished answers) | "The scope of the first launch". Ordinary batches keep their existing retention |
| S, "The switches", "Reading", "Finishing a sealed job" and "The seven days" (deletion markers, delete route, fourth task and read window) | "The scope of the first launch" and "The switches". Delete stays `off`. Finished reads end at 28 days |
| S, "Running a sealed job", "The item's state": the separate state object that stays as an index; "Finishing a sealed job", step 4, and every other place that names a sealed managed job's state objects | "Sealed managed execution": the state stands in the answer alone |
| S, "Epochs": the change of the rotation constant from 24 hours | Made after the launch, for every sealed job ("The scope of the first launch") |
| S, "The hard end", "A lost key and a sealed job" and every offer of `partial=1` or `"partial":true` | No partial read. Giving up leaves objects for bucket lifecycle cleanup |
| S, "The hard end": of a job whose epoch is lost, "its summary is never written" | A holder that comes back can write it. The summary then decides ("The scope of the first launch") |
| S, "What the enclave does with a sealed create", step 4: a lost marker answers `410 sealing_key_lost` whatever else is stored | The final summary is looked for before the lost marker, as in a read with valid headers. Deletion markers are deferred from the first launch |
| S, "What the enclave does with a sealed create", steps 4 and 10; "Running a sealed job" and "Finishing a sealed job", where a worker and the finisher make sure of the stored receipt; "Limits, answers and log lines" and Appendix C: the stored receipt at `accepted/<batch id>.json`, the line `batch.receipt_repaired`, and the `200` that hands a stored receipt on | Not written and not handed on in the first launch. An instance that may not use the epoch answers `409 sealing_key_unknown` or `503 sealing_key_unavailable`, which say nothing about the batch, and the client sends the same body again. Those answers follow the summary and lost-marker check of "The scope of the first launch". A lost marker when no final summary is stored is answered first by every instance, and deletion markers are deferred. The formats keep the object |
| R, 3b, "It has to stop" (early removal) | Only finishing cleanup and the 30-day rule apply. No answer may be removed during the read window |
| D, "Operations", and R, 1c, "Entry and exit continuity checks": a nonempty epoch set at entry, and at exit every epoch of before | The empty case of "What it costs", and an epoch of E0 is passed over once it has expired |
| S, every rule for a sealed Pool job: the `pool` block of a sealed create, a Pool answer's run, `kept`, and the Pool rows of "The hard end" | Not reachable in the first launch: the create is refused. The formats keep those members |
| S, "The hard end", "Money at the hard end" and "What the customer owes"; R, 3c, and the rows of the owner's part about charged work that was not delivered: that it is detected, shown to be rare and settled from the instance's lines | "Compensation": on request. The line `batch.hard_end` stays; nothing is concluded from the absence of one |
| S, "What a batch says about itself": the meaning of `sealed:false` | An unsealed batch, stored as today |
| S, "Order of releases"; R, "The switches", "How far back", the stage table from 1c's third piece to 3c, the 45 days; D, "Conditions for held", and R, "2c. `held`", the paragraph "Before", as a gate for sealed creates; the owner's part, the rows "Before `held`" | "The switches", "How far back", "Conditions", "The order of work". Of that paragraph, the custody-list admission of 1b stays a report ("Conditions") |
| R, "Readers before writers", for the first `test` release | "How far back": the first image with the capabilities may carry `test`. `accept` still waits for one release |
| R, 1c, "The way back": before `held` the gate can be put back to reporting; "When something goes wrong", the column "In `dark`": nothing depends on an epoch, and a release is taken back to the image before it | From the first `test` release on, sealed jobs depend on the epochs. The interlock's checks stay blocking, the column "In `held` and after" is the one that applies to sealed jobs, and a release is taken back no further than "How far back" allows. One row of that column changes: if format 3 storage misbehaves, the way back is the current image with create at `off`, and the storage switch stays where it is |
| R, 3b (live deletion checks and public text for jobs created under `held`) | Deferred. "Conditions" requires policy readback, finishing evidence and read-window tests before `accept` |
| R, 3c: the Pool batch among the first sealed batches, and the longer rotation margin as a condition | Managed only. The margin was changed after the launch |
| L as a whole, as the gate of stage 2b | "Qualification". L's driver limits are used as written, from the test workspace of "The switches". Its stand-in provider and that provider's commitment, prices, key and receipts are not built for the first launch: test jobs run on real providers at real prices. Its `shadow` facts are not a condition |
| L, the forced cases: "for both managed and Pool"; the signed `closed=yes` facts and the verified archived closure of the stopped boot; the `ok[..]` witness cells | Managed jobs only. The stopped boot is shown by the cloud's own record of the orderly stop and by a lease that is not renewed after it. The takeover by a different verified boot, the store's generations and the reconciliation are as written |
| R, stage 4, and `sealed-batches-step-4.md`, "What ships, and in what order" | Unchanged: previews before `accept`; the labels come off after the runs that "Conditions" asks under `accept` |
| `sealed-batches-step-4.md`, partial reads, owner deletion and expiry messages | Clients offer neither operation, report `sealing_key_lost` for loss and describe `batch_expired` as the end of the 28-day read window |
