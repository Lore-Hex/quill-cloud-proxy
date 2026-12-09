# Sealed batches: rollout plan

How the five steps of sealed batches reach production: in which order, on
what condition each stage begins, who has to do what, what is watched, what
stops a stage, and how to go back. The designs are `sealed-batches.md`
(the goal, steps 1 and 2 in full, the byte formats of both),
`sealed-batches-step-3.md`, `sealed-batches-step-4.md` and
`sealed-batches-step-5.md`. Where this plan and a design disagree about a
condition, the design is right and this plan has to be corrected.

## The shape of it

- **Every stage is a release.** A switch is a compiled constant in
  `cmd/enclave`. Turning one is a reviewed change, a new image digest, and
  a rollout through the release pipeline, region by region, like any
  other (`gateway-release-trains.md`). Nothing is turned on by an
  environment variable, a flag or a console.
- **Every stage starts off and is told apart from the last.** A stage
  ships code that does nothing new until the next stage's switch. Each
  switch has tests that pin what the earlier position does, and those
  tests stay when the switch moves, so that the way back is always a
  tested state.
- **Readers before writers.** Whatever writes a new format, or a marker
  that has to be kept, ships one release after everything that has to
  read it.
- **Soaks are counted in events, not only in days.** A stage has to see
  the things that can break it: releases, a rotation of the epoch, real
  traffic. Days alone do not end a stage.
- **Going back is a release too**, to a tested earlier position, and it
  has a floor that rises every time a writer is turned on ("How far back").
  The way back that this plan means, wherever it says one, is **the
  current image with the writer's switch turned back**, not an older
  image.

## The switches

| Constant | Positions | Step |
| --- | --- | --- |
| `sealedCustodyMode` | `off`, `dark` | 1 |
| `sealedStorageMode` | `off`, `shadow`, `held`; from stage 2d on `held`, `closed` | 2 |
| `sealedCreateMode` | `off`, `accept` | 3 |
| `sealedDeleteMode` | `off`, `on` | 3 |
| `sealedMediaMode` | `off`, `images`, `images+videos` | 5 |

Allowed together, and pinned by a test that refuses every other
combination:

| Custody | Storage | Create | Delete | Media |
| --- | --- | --- | --- | --- |
| `off` | `off` | `off` | `off` | `off` |
| `dark` | `off`, `shadow` or `held` | `off` | `off` | `off` |
| `dark` | `shadow` or `held` | `off` | `on` | `off` |
| `dark` | `held` | `accept` | `on` or `off` | any |

Two of these exist only as ways back, and no stage goes forward into
them: `shadow` with deleting `on` (storage taken back while deleting
stays), and `accept` with deleting `off` (deleting taken back while
sealed creates stay).

**The storage switch after the cloud key.** `off` and `shadow` store a
new job under the cloud key service. The release of stage 2d removes the
code that can do that, and with it those two positions. It adds one,
`closed`: every `POST /api/beta/batches` is answered
`503 batch_creates_closed` with `Retry-After: 3600`, before anything is
opened, written or registered, and everything else is as under `held`.
The jobs that exist are run, read, finished and deleted, and the parts
and the commit of a media job that was created before are still taken.
From 2d on, `closed` may stand wherever the table above says `held`. The
change that makes that release also corrects the switch's table in
`sealed-batches.md`.

## How far back

An image that cannot read what is already stored, or that does not keep
a decision that was already answered, must not run, as a rollback target
either. Every stage that starts writing something new raises that floor.
The rows below are capabilities, not dates: a target has to meet every
row whose stage has been on in production, in whatever order the stages
were reached (2d may come before or after 3a to 3c).

| Once this has been on in production | No image may run that |
| --- | --- |
| `held` (2c) | is older than image 1, the first that handles format 3; or does not run custody; or is not on the custody list in force (it could not receive the epochs, and if it replaced every holder they would be lost) |
| the end of the cloud key (2d) | can call the cloud key service. So none with storage at `off` or `shadow` |
| deleting (3b) | does not honour a deletion marker and remove what it names: none older than step 3's reader. An older image would serve again a job whose deletion was answered, and would stop the removal |
| `accept` (3c) | is older than step 3's reader: it would pass every schema 2 job over, sealed jobs would stop, and nothing would serve their finished answers |
| `images` (5b) | is older than step 5's reader, for the same reason with schema 3 |

Taking a stage back therefore means building the current image again with
one switch moved, through the allowed positions:

| To stop | Build the current image with | Allowed |
| --- | --- | --- |
| new format 3 jobs | storage `shadow` | before 2d only, and only while create is `off` (turn that back first) |
| every new batch | storage `closed` | from 2d on, when the position exists. Before 2d, `shadow` stops new format 3 jobs, and the plan needs no more |
| new sealed creates | create `off`, which needs media `off` | always |
| deleting | delete `off` | always. Markers that exist are still honoured, and what they name is still removed |
| new media batches | media `off` | always |

The jobs that exist keep being read and run by that image. Nothing in
this plan takes custody back to `off` once `held` has been on.

## Stages

| # | Stage | Begins when | Ends when |
| --- | --- | --- | --- |
| 1a | Custody runs, dark | the custody list is issued and can be verified from both trust hosts; the gateway's verifier accepts the list's signer | two releases and one rotation of the epoch have passed with every epoch held by every instance afterwards |
| 1b | The deploy reports custody | 1a has started | it has reported through one release |
| 1c | Proof of possession, the drain state, the deploy gate | 1b | the gate has passed and has refused, each in a real release or a rehearsal of one |
| 2a | Format 3 code, storage switch off | any time; independent of 1a to 1c | every piece is merged and an image with all of it runs everywhere |
| 2b | `shadow` | 1a has ended; 2a has ended; the store's acceptance test has passed | 14 days, two releases and one rotation with the counts the design names at zero |
| 2c | `held` | 2b has ended; 1c has ended; the bucket keeps objects 45 days; the two confirmations at the control plane | does not end: this is the new normal |
| 2d | The end of the cloud key | no job of the old format is left | the code that calls the cloud key service is gone and its grant is withdrawn |
| 3a | Step 3's reader | 2c runs everywhere | an image with it runs everywhere |
| 3b | Deleting: the delete route and the 7 days | 3a has ended | deletions by owners and by age have run in production, and one release has passed with them |
| 3c | `accept`: sealed creates | 3b has ended; the reference client's vectors pass | does not end |
| 4 | SDK batch clients and the tool | the vectors exist (with 3a) | the three SDKs are released without the preview label |
| 5a | Media reader | 3c, 4 | an image with it runs everywhere |
| 5b | `images`, then `images+videos` | 5a has ended; the open points of step 5 are settled | does not end |

Stages 2a and 4 are building, and run beside the soaks. The soaks are what
the calendar is made of ("Calendar").

### 1a. Custody runs, dark

**What ships.** `sealedCustodyMode` `dark`. Every GCP gateway instance
runs the custody manager: it fetches the custody list, exchanges hand-off
messages through the drop in the batch bucket, makes the first epoch when
nobody holds one, and serves `GET /sealing-key`. Nothing uses the key.

**Before.**

- The custody list's own workflow issues the list at each release and once
  a day, and its confirm step passes on both trust hosts.
- The image's sidecar accepts the list's signer.
- The guards of the `off` state run against a build of the same tree with
  the switch at `off`, so that the way back stays tested.

**The owner.** The two access grants that every new image needs before it
is admitted, as for any release. Nothing else.

**What to watch**, in the instances' logs:

| Line | Expected |
| --- | --- |
| `custody.started` | once for each instance |
| `custody.list_accepted` | at each new list |
| `custody.epoch_created` | once in the first release, by one instance (two if two started cold at the same moment; both epochs then spread and one is preferred everywhere); then once at each rotation |
| `custody.merged` | on each instance that takes an epoch from another |
| `custody.handoff_refused`, `custody.list_refused` (counts, once a minute) | none in steady state. A few while a release is in progress and the new image is not on every holder's list yet |
| `custody.error` (counts by operation, once a minute) | none |
| `custody.epoch_conflict`, `custody.capacity` | never |

And from outside: `GET /sealing-key` on every instance, checked by the
reference check (`tools/sealing_key_check.py monitor`): each answer
verifies, and all instances name the same epochs.

**What this stage is for.** "Ways the key is lost" in `sealed-batches.md`
lists six. Dark mode exists to meet them before a job depends on the key.
The stage has done its work when the key has been carried across two
releases and one rotation without help.

**It has to stop** (back to `off`) if serving is affected in any way:
slower attestation answers than the one extra mint the design allows, any
effect on request latency or errors, growth of memory or of storage
operations beyond the budgets. Custody that merely does not work (refused
hand-offs, epochs that do not spread) is not a reason to go back: it is
what the stage is there to find, and it is fixed forward.

**The way back.** The literal at `off`, one release.

**What it costs.** Each instance lists one storage prefix every five
seconds and writes a few small objects an hour. One more attestation
token every 30 minutes on each instance.

**Public text.** Nothing changes. No claim is made about a key that no job
uses.

### 1b. The deploy reports custody

A job of its own in the release workflow, beside the rollout and not part
of it (the rollout's own time is fully spoken for), that runs the
reference check's monitor against every instance before the first region
rolls and after each region, and prints each instance's image digest, its
epochs and its list's issue time. It reports and cannot fail the release.

It is the record that stage 1a's end condition is read from: after each
region, every instance that is not being replaced holds every epoch.

### 1c. Proof of possession, the drain state, the deploy gate

`sealed-batches.md`, "Operations". Three pieces, each off until the next:

1. `GET /sealing-key/proof` and the drain attribute, in the image. The
   proof answers; draining stops an instance from making epochs.
2. The gate in the release workflow, reporting only: before each action
   that replaces instances it drains the cohort, collects the proofs, and
   prints whether two instances outside the cohort hold every epoch the
   cohort holds.
3. The gate blocking: a release does not delete a cohort whose epochs are
   not held twice elsewhere.

The third has to be in force before `held`: from there on, a rollout that
loses the epochs loses jobs. It is rehearsed first: a release in which the
gate is made to refuse (a cohort drained while the others are held back
from the hand-off in a test project, or a dry run against recorded
answers) shows that it stops the deletion.

**The way back.** Before `held`, each piece is a workflow change or a
switch, and the gate can be put back to reporting by a reviewed change.
**Once `held` has been on, the gate stays blocking**, through rollbacks
and recoveries alike: jobs depend on the epochs, and a replacement that
the gate would have refused can lose them. A gate that refuses is fixed
forward (the cause is a holder that is missing, or a proof that cannot be
made), not turned down.

### 2a. Format 3 code, storage switch off

Merged piece by piece, each reviewed against step 2's design and each
doing nothing in production: the byte formats, the held key's interface
and the format 3 protector, the store's times with the permission and the
holder marks, the loss rule with the marker and the two tasks, the looks
for a marker (reads and work), then the adapter to the keyring, the
service's paths for managed and Pool jobs, the side fields of `shadow`,
and the switch.

It ends with **image 1**: the first image that carries all of it. From
image 1 on, every image handles a format 3 job that it finds, whatever its
own switch says. No job gets the format yet.

Before the next stage, once: **the store's acceptance test** against the
real bucket (the time of a write, the times in a listing, a listing that
follows a write, the conditions of a mark's rewrite, a listing that begins
behind a name). It runs with the deploy's identity in a prefix of its own
and leaves nothing behind.

### 2b. `shadow`

**What ships.** `sealedStorageMode` `shadow`. A job is stored as today,
and beside it what format 3 would have had: the manifest, the epoch's wrap
of each data key, the record's MAC. Instances that hold the epoch check
what they find beside each job. Nothing fails that would not fail today.
The holder marks, the permission and the three tasks run as they will in
`held`, and nothing is stopped and nothing is given up.

**What to watch.** One line a minute, `batch.custody`:

| Count | Has to be |
| --- | --- |
| `side_failed`, `side_missing`, `self_stopped`, `would_give_up` | zero over the whole stage |
| `side_ok` | counted for each operation (create, read, claim, rewrite, finishing, recovery after a stop), for managed and for Pool jobs, on every image that ran |
| `no_epoch_at_create` and `no_manifest_at_create` together | under one in a thousand creates |
| `side_none` with `not_usable` | only in the first minutes of an instance |

**It ends** when all of this is true at once: 14 days since the last image
without this code stopped running anywhere; two releases and one rotation
inside those days; the counts as above; the tests of step 2 pass; the
acceptance test has passed.

A count that is not zero restarts the 14 days once its cause is fixed. The
days are there to see the fix hold.

**The way back.** `off`. A job created in `shadow` is a job of today's
format; an image without this code reads it and drops the fields beside
it.

**Public text.** Nothing changes.

### 2c. `held`

**What ships.** `sealedStorageMode` `held`. A new job is stored in format
3: under a key that only the custody epoch can unwrap, with a sealed
manifest and an authenticated record. No cloud key service can release
its data keys.

**Before**, all of it (`sealed-batches.md`, "Shadow"):

- 2b has ended, and no image older than image 1 runs anywhere.
- The deploy gate of 1c blocks.
- **The owner:** the bucket's deletion age is 45 days, not 30.
- **The owner:** two things are confirmed at the control plane: it ends an
  authorization that nobody settled, and it refuses to cancel an order for
  a key hash that does not own it.

**What changes for customers.** A create while no instance holds a usable
epoch is answered `503 sealing_key_unavailable` with a time to come back,
where today it would have been accepted. If an epoch is lost, the jobs
under it fail once the loss is established (`410 sealing_key_lost`) and
have to be submitted again. Both are rare by design and both are new, so
they go into the public documentation of batches with this release.

**What to watch.** The lines of step 2: `batch.custody_invalid` (a failed
check; should not occur), `batch.key_lost` and `batch.key_lost_retry`
(should not occur while the key is held), the rate of
`503 sealing_key_unavailable` on creates and reads, and the custody lines
of 1a. An alert on any `batch.key_lost` and on any `custody.epoch_*`
line that is not a planned rotation.

**It has to stop** if epochs are lost in ordinary releases, or if
`sealing_key_unavailable` is answered outside the first minutes of an
instance. Going back means the current image with storage at `shadow`:
new jobs are stored as before, and the format 3 jobs that exist keep
being served. That way exists until 2d and not after it ("How far
back").

**The floor rises here** ("How far back"): from now on no image older
than image 1, none without custody, and none that the custody list in
force does not name.

**Public text.** From this release, and only for **batches created from
it on**: a new batch is stored under a key that no cloud key service can
release, and its record is authenticated. Batches created before it, and
any that an instance of the previous image creates while the release
rolls out, stay under the cloud key service with unauthenticated records
until they have aged out of storage; public text says so until stage 2d
is done. Still not, for any of them: sealed. An unsealed batch is
protected at rest, and an enclave that holds the key can read it.

### 2d. The end of the cloud key

When no job of the old format is left (none under either active prefix,
and the last object of a finished one is older than the bucket's deletion
age), a release removes the code that reads the old formats and calls the
cloud key service, and **the owner** withdraws the key's grant from the
gateway. The test is the empty prefixes, not a number of days.

From here on no image that can call the cloud key service may run, as a
rollback target either. That takes away the storage positions `off` and
`shadow`: the same release removes them and adds `closed` ("The
switches"), which from here on is the way to stop new batches. `closed`
is pinned like every position: with it no create opens, writes or
registers anything, and every job that exists goes on.

### 3a. Step 3's reader

**What ships.** An image that reads schema 2, serves the finished-answers
branch, and honours a deletion marker that it finds: a read of that job
is refused, no worker writes for it, and the deletion task removes what
the marker names. `sealedCreateMode` and `sealedDeleteMode` stay `off`,
so no schema 2 job and no marker exists yet, and nothing an owner sees
changes.

**The way back.** The image before it. The reader has written nothing
that an older image does not know.

### 3b. Deleting

**What ships.** `sealedDeleteMode` `on`. The delete route is open, a read
of an ended job is refused 7 days after its end, and the deletion task
marks ended jobs by age and removes their objects (step 3, "Deleting",
"The seven days"). This is for jobs of format 3. A job from before
`held` is not touched: the bucket's age removes it, as today.

**Before.** 3a runs everywhere: no image that does not honour a marker
is left.

**What to watch.** `batch.deleted` by `owner` and by `age`; reads
answered `410 batch_expired` and `410 batch_deleted`; the time a round of
the deletion task takes; and that the objects of a deleted job are gone
after the task has passed it.

**It has to stop** if anything is removed that was not 7 days past its
end or deleted by its owner, or if a read is refused for age too early.
The way back is the current image with `sealedDeleteMode` `off`: the
route answers as an unknown route again, nothing is marked and no read
is refused for age, and the markers that exist are still honoured and
what they name is still removed. No deletion that was answered is taken
back.

**The floor rises here** ("How far back"): no image older than step 3's
reader.

**Public text.** The 7 days and the delete route, in the documentation of
batches, with the release that starts them, and for batches created
under `held`. If deleting is taken back for longer than one release, the
text says so until it is on again.

### 3c. `accept`: sealed creates

**What ships.** `sealedCreateMode` `accept`. A create with a `seal`
block is opened, run and answered sealed.

**Before.**

- 3b has ended.
- The vectors of step 3 pass in the gateway and in the reference client.
- The rotation constant of step 1 is at 72 hours (step 3, "Epochs"), in
  an image that has rolled out.

**The first sealed batches are ours.** With the owner's yes for each paid
run, on a workspace kept for probes: one managed batch and one Pool batch
from the reference client; then one from each SDK, each read by another
SDK from its job file. For each: the receipt verifies, every answer
verifies and opens, a second read from a build of the gateway that holds
no epoch returns the same answers, a delete removes them, and nothing of
the requests or the answers is in any log line of the run.

**What to watch.** `batch.sealed_created`; `batch.sealed_refused` by
stage (a rise in `sealing_key_unknown` means epochs are not spreading; a
rise in `sealing_key_expired` means clients hold old key documents);
`batch.receipt_repaired` (one that says `wrong` means that somebody
wrote the bucket); `batch.final`; `batch.hard_end` (should be rare: each
line is a request that was paid for and not delivered, and a person
gives its charge back); `batch.deleted`.

**It has to stop** (the current image with create at `off`: sealed
creates are refused again, and the sealed jobs that exist run to their
end and stay readable) if a sealed job's content appears anywhere it must
not, if receipts or answers fail to verify in the field, or if
`batch.hard_end` is not rare.

**The floor** is the one that 3b set, now for a second reason: an image
older than step 3's reader passes every schema 2 job over.

**Public text.** From this release the claim of `sealed-batches.md` is
made, for sealed batches only and in its words: nobody, the operator
included, can read a sealed batch without first publishing a gateway
release that does it. Beside it, every time: the model provider sees the
request unless the customer asks for confidential routes; what stays
visible; what happens when a key is lost.

### 4. SDK batch clients and the tool

1. The vectors and the reference client, with 3a.
2. The three SDKs with a batch client, as a preview, before 3c. `create`
   refuses clearly while the gateway does not take sealed batches.
3. With 3c: the runs above. Then the preview label comes off, the three
   together.
4. The other SDKs from the same vectors.

An SDK release is not a gateway release and needs no soak of its own; its
gate is the vectors and the run across SDKs.

### 5. Media

`sealed-batches-step-5.md`, "Order of releases": the reader with
`sealedMediaMode` `off`; then `images`; then `images+videos`. Before the
reader: the six open points of that document are settled, the storage
hold among them, which is the owner's to decide.

## Calendar

No dates, and no minimum that follows from the gates alone: the gates are
events, and how long they take depends on how often releases go out and
on whether a soak is clean. What can be said:

| Gate | What it needs | With releases about every working day |
| --- | --- | --- |
| The end of 1a | one rotation of the epoch and two releases after `dark` rolls out. Step 1 makes the next epoch when the newest has 24 hours of its 7-day seal window left (72 hours once step 3's constant is in), so the first rotation comes about 6 days after the first epoch | about a week |
| `shadow` rolls out | the end of 1a, image 1, the acceptance test | one release later |
| `held` may roll out | 14 days of `shadow` with two releases and one rotation, counts at zero | two weeks, more if a count restarts them |
| Step 3's reader, deleting, then `accept` | one release each, and deletions seen in production between the second and the third; the code can be reviewed and merged during `shadow` | about a week |

As an estimate, then: the first sealed batch in production comes about
**four to five weeks** after `dark` rolls out, if every soak is clean the
first time and all the code is ready when its stage opens. It can be a few days
less with quick releases, and it is more by the length of any soak that
has to start again. The building that has to be finished in those weeks:
the rest of step 2 (2a), 1b and 1c, step 3, the vectors and three SDK
clients.

The work is ordered so that the soaks start as early as they can: `dark`
first, because everything waits for it; then whatever `shadow` needs;
then the paths of `held`, which `shadow`'s 14 days leave time for.

## The owner's part

Everything else is a reviewed change and a release.

| When | What |
| --- | --- |
| Every release | the two access grants for the new image, as today |
| Before `held` | the bucket's deletion age from 30 to 45 days |
| Before `held` | the two confirmations at the control plane |
| Before the first sealed batches (3c) | a yes for each paid run on the probe workspace |
| From 3c on, when a `batch.hard_end` line says so | giving back the charge of a request that was paid for and not delivered at a job's hard end (step 3, "The hard end"). It should be rare |
| At 2d | withdrawing the cloud key's grant from the gateway |
| Before step 5 | the storage hold: its unit, its quota, its price if any |
| Any time | the decisions that the step documents list at their ends; each can be changed until its step is built |

## When something goes wrong

| What | In `dark` | In `shadow` | In `held` and after |
| --- | --- | --- | --- |
| Every holder stops at once; the epoch is gone | Nothing depends on it. New instances make a new epoch. The stage's count of clean releases starts again | The same, and `would_give_up` shows what `held` would have lost | Jobs under that epoch are given up once the loss is established. Customers submit them again. Finished answers of sealed jobs stay fetchable. Find out why two holders outside the cohort were not enough, before the next release |
| Hand-off is refused everywhere (a list the holders do not accept, a token rule that production does not meet) | Fix forward; each instance keeps what it has | Fix forward | The deploy gate refuses to replace holders. Do not go around it: fix the cause and release again |
| The custody list expires | Holders keep their keys and hand out none. Issue a list (its workflow, by hand if the schedule failed) | The same | The same, and no new sealed batch can be submitted until a list is issued, because clients cannot verify a key |
| An instance holds an epoch and cannot write its mark | Not applicable | It counts `self_stopped` | It stops itself after 30 minutes; if every holder is in that state for two hours, their jobs are given up. A failing storage prefix shows as jobs that stand still: look at the marks first |
| A release has to be taken back | The image before it | The image before it | The current image with one switch moved; never below the floor of "How far back" |
| A check beside a job fails | Not applicable | `side_failed`: a defect or a changed object. The stage does not end until it is explained | `batch.custody_invalid`: the job is passed over and never given up for it. A person looks at it |
| Deleting removes or refuses what it should not (from 3b) | Not applicable | Not applicable | The current image with delete `off`. Markers that exist are still honoured; what was removed does not come back |
| Format 3 storage misbehaves, and new jobs must not use it | Not applicable | Not applicable: no job is in format 3 | Before 2d: the current image with storage `shadow`, create `off` first. From 2d: storage `closed`, which stops every new batch until a fix is released |

A release that failed is followed by a new one from a fix. It is not run
again as it was.

## Status

As of 2026-12-09. This section is the one part of the plan that goes
stale; the pull requests and the release log are the record.

| Stage | State |
| --- | --- |
| Designs | Steps 1 and 2 in full, reviewed and merged. Steps 3, 4, 5 and this plan: these documents |
| 1a | Every piece of step 1 is merged and deployed with the switch at `off`: the core, the token verifier, the list's verification in the sidecar, the manager, the wiring, the custody list's workflow, the reference check. The first custody list is issued. The change that turns the switch to `dark` is in review |
| 1b, 1c | Not started |
| 2a | Merged: the byte formats (deployed), the held key's interface and the format 3 protector, the store's times with the permission and the holder marks. In review: the loss rule with the marker and the two tasks. Written: the looks for a marker. Not started: the adapter, the service's paths, the side fields, the switch |
| 2b and later | Not started |
