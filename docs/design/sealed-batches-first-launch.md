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
4. **The release interlock is one rule in the gateway and checks the
   release already makes.** No instance makes an epoch while a release is
   under way. The independent boot authority, its permits and its audit
   signer are not built.
5. **Qualification is a production run of sealed jobs**, judged by a real
   sealed client and by targeted checks, not by `shadow` facts.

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
- **Owner deletion, the seven days and the hard end**, for sealed jobs.
- **Unsealed batches and all other requests**: unchanged, with today's
  protections and today's 30 days in the bucket.

## The scope of the first launch

| Kind of job | First launch |
| --- | --- |
| Unsealed, managed or Pool, provider-native or not | Format 2 under the cloud key service, as today. No hard end, no delete route (`409 batch_format_old`), removed by the bucket's age |
| Sealed managed | Format 3, schema 2, under the epoch the client sealed to. Everything S says of a sealed managed job, apart from the partial read |
| Sealed Pool | Refused: a create with both a `seal` block and a `pool` block is answered `400 sealed_pool_unavailable`, a rule about the clear part, before anything is opened |
| Format 3, schema 1 | None exists: the storage switch has never left `off`. The code keeps reading it as step 2 says. S's rules for such jobs wait for the later program |
| Format 3, schema 2, unsealed | Reserved for the later program. No image writes one. A reader passes it over as it passes an unknown schema over (`503 batch_format_newer`), and never handles it as format 2 |

Consequences, each of which S or R said otherwise:

- **Schema 2 is written only for a sealed create.** S's "every new job,
  sealed or not, is written in schema 2" does not hold.
- **`sealed:false` does not say "under the held key".** An unsealed batch
  is stored as today. Public text makes the claim for sealed batches
  only, as before.
- **The bucket keeps its 30-day rule.** A sealed managed job lives at most
  25 hours and its answers 7 days more. The 45 days of R are a condition
  of the later programs.
- **The rotation constant stays at 24 hours.** S changes it to 72 for the
  longest Pool orders; a managed job never needs it (S, "Epochs").
- **A sealed job that is given up** answers its owner `410
  sealing_key_lost`. No `partial=1` branch is served, and the answers it
  had sealed are removed with its other objects. Public text says so
  before the launch: a job lost with its key is submitted again, and what
  it was charged is given back ("Compensation").
- **A sealed item never enters an orchestration route.** Those routes make
  charges of their own that do not carry the item's idempotency key
  (`tr-batch:<batch id>:<index>`), so a charge could not be traced to its
  item. The worker marks a sealed item's request, and a route that fans
  out refuses a marked request before any provider is called. The item
  ends as a failed item that was not charged. A create that names a model
  known to be such a route is refused by a rule about the clear part.
- **A sealed create never selects another path.** It has an entry point
  of its own. A missing keyring, a failed storage setup, a missing
  permission or a malformed sealed request ends in a refusal, never in
  format 2 and never under the cloud key service.

## The switches

`sealedCreateMode` gains a position.

| `sealedCreateMode` | A create with a `seal` block |
| --- | --- |
| `off` | refused exactly as an unknown field is today (`400`) |
| `test` | taken from the load-test workspace only, as key validation classifies the caller (L, "The stand-in provider"); from anyone else refused exactly as under `off` |
| `accept` | taken from every caller |

A create without a `seal` block is today's create in every position.

Allowed together for the first launch, and pinned by the test that
refuses every other combination:

| Custody | Storage | Create | Delete | Media |
| --- | --- | --- | --- | --- |
| `off` | `off` | `off` | `off` | `off` |
| `dark` | `off` | `off` | `off` | `off` |
| `dark` | `off` | `off` | `on` | `off` |
| `dark` | `off` | `test` or `accept` | `on` | `off` |
| `dark` | `off` | `test` or `accept` | `off` | `off` |

The last row exists only as a way back (deleting taken back while sealed
creates stay). `dark`, `off`, `off`, `on` is both the deleting release
and the way to stop sealed creates while deleting stays. The rows of R
with storage at `shadow` or `held` belong to the later program and keep
create at `off` until that program's plan says otherwise.

## How far back

An image that cannot handle what is already stored must not run, as a
rollback target either. The rows are capabilities.

| Once this has been on in production | Every image that runs, or can be rolled back to, must |
| --- | --- |
| deleting | honour a deletion marker and complete the removal it names |
| `test` (the first sealed job) | run custody and be on the custody list in force; read schema 2; run, finish and give up sealed jobs; refuse the provider-native path and forward no label for them; keep test jobs on the stand-in, on every takeover, retry and expiry; serve finished answers without a key |

Turning create back to `off` stops new sealed creates. It does not stop
the workers, and it removes none of these capabilities: the jobs that
exist are run, read, finished and deleted by that image. So the image
that first carries `test` ships one release after an image with every
capability of the second row runs everywhere, switches off: readers
before writers, as R says. The same holds for deleting: the image that
starts a deletion ships after the image that completes one runs
everywhere.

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
list, and a hand-off carries the sender's list, which the receiver
adopts if it is newer. A release whose runner stops leaves the list as
it is, so the rule holds until a later release ends.

**At entry**, `continuity-before` requires what it requires today (a
strict, settled inventory of every region, a fresh signed answer from
every instance, two holders of every epoch, the release's list on both
trust hosts) and one thing more: every instance's attested document
names the release's list. Call the epochs that exist then E0.

**Why no epoch joins E0 during the release.** An instance that holds an
epoch of E0 after entry has the release's list or a newer one: it was in
the inventory at entry, or it imported the epoch, with the sender's
list, from one that had. So it makes none. An instance that holds no
epoch has no rotation to make. It makes one only by the cold-start rule,
after no holder answered it for five minutes, and then only if the list
it accepted is not the release's: a copy the trust hosts' caches still
served in the minutes after the release's list was published. With
holders present and answering, that does not happen; a hand-off that
answers nobody for five minutes is a fault of its own.

**Before each wave**, in the rollout job itself and immediately before
the call that replaces instances, a read-only check: every instance of
the wave's regions gives a complete signed answer, and every epoch any
of them holds is proven by two instances outside those regions. The wave
does not start otherwise, and the release fails as any release does.
This is today's reporting gate made blocking, without its drain: during
a release the rule above already keeps every instance from making an
epoch.

**Recoveries and rollbacks need no check of their own.** A recovery or
rollback inside a release removes instances only of the wave in flight.
The last region to roll holds E0 until its own wave, and its wave starts
only after two instances outside it have proven every epoch. So at every moment of a release, whatever fails and
whatever the platform goes on doing after a runner has stopped, a region
that nothing is replacing holds every epoch there is.

**At exit**, `continuity-after` as today: every instance is settled on
the incoming image and proves every epoch. Only then is the list
narrowed, and with that instances may make epochs again.

**Removals outside a release** are by name, one operation at a time: the
tool that moves a group out of a zone without capacity, and what a
runbook tells a person to do. Each takes the shared reservation, puts the named
instances into the drain state, requires their signed `draining` answers
and two holders of every epoch they hold outside them, and only then
removes them, by name. A removal that lets the platform choose is not
used. The runbooks' direct commands are replaced by this procedure, and
a source test fails when a script holds a call that removes or replaces
gateways outside the guarded places.

**What has to be true first.** Every image that runs or can be rolled
back to applies the rule. So the rule ships, then one more release, and
only then does the interlock count.

**What it costs.** While a list names more than one image, no epoch is
made. A release that fails leaves it so until a later release ends. An
epoch is replaced when it has a day of its seal window left, so a day of
releases without a pause between them, or a day of failed ones, would
leave no epoch to seal to: sealed creates would be refused, and nothing
would be lost. An alert fires when the newest epoch has less than twelve
hours of seal window left.

**What this gives up.** D's authority design signed each boot's
clearance with a key in separately administered hands and kept an
independent audit. That separation of duties is not built. It was never
part of confidentiality: it changed when an instance may make or first
advertise an epoch, never who may hold one. Whoever can run a release
can remove every gateway under any design; the interlock is there for
mistakes and faults.

## Qualification

One production run of sealed managed jobs with create at `test`, on the
build that is to carry `accept` (below), against the stand-in provider
and the real store. It passes on four kinds of evidence together:

1. **The sealed client.** For every job: the attested key and a custody
   list the client verified itself, the receipt, an answer for every
   index, every signature, every decryption, the final summary, and the
   expected synthetic content. Every refusal and every uncertain create
   is recorded. The same body sent again, a read through another
   instance, a missing answer and a signature that does not verify are
   each exercised.
2. **The forced cases** of L, each shown by the store and not only by the
   client: an orderly stop of an instance in the middle of a stored job,
   with the job's durable progress, the stop, the takeover by another
   verified boot and the completion; a rewrite that lost a conditional
   write and then went on; finishing, with the final objects there and
   the active record gone.
3. **The control plane and the store.** Synthetic attempts, charges,
   reservations and late work reconciled to zero; holder marks and no
   unexpected loss decision; a finished read from an instance that holds
   no epoch; an owner deletion and a deletion by age, with the objects
   gone.
4. **Targeted failures**, in tests and reviews: an expired permission, a
   missing or invalid manifest, an unsupported schema, a failed write, a
   marker race and an expired epoch each end as S says; no path reaches
   the cloud key service, the provider-native submission, an
   orchestration route or a log line with content.

L's target rate, plateau, bounded queues, spend ceiling and stops for
customer impact stay. No fleet-wide facts collector, lifecycle ledger or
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

- An image with every capability of "How far back" runs everywhere.
- The interlock counts ("What has to be true first"), its checks block,
  and each has refused in a test with a fleet of its own: an instance
  that does not name the release's list, a wave whose epochs are not
  proven outside it, a named removal without two outside holders.
  Custody-list admission blocks every release.
- The store's acceptance test has passed against the production store.
- Test admission is authenticated, test jobs can reach only the stand-in,
  on every fallback, retry and takeover, and ordinary work cannot reach
  it. This binding is specified before the create, item-state and
  finishing formats are frozen.
- The two confirmations at the control plane (R, 2c).

**Before `accept`.**

- One real rotation under the interlock's rule, with every instance
  holding every epoch of before and the new one.
- The gateway's and the reference clients' vectors and negative tests
  pass for what the launch supports.
- The qualification run has passed.
- An owner deletion and a deletion by age were seen in production, and a
  release and a rollback rehearsal passed with sealed jobs outstanding.
- The public text says how to ask for a charge back, and the procedure
  of "Compensation" has been walked through once for each of its cases
  with a real ledger entry.
- A paid probe with the reference client through an ordinary provider,
  approved by the owner for that probe.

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
owner, gives back what is still outstanding, once, and records it. An
amount is never taken from an object in the bucket. An authenticated
owner's claim for an index is accepted: the item's state is sealed, so
nobody else can say which item lost. This is a promise on request. It
does not show that every such charge was found, and the public text does
not say so.

## What is deferred

| Program | What it needs first |
| --- | --- |
| Unsealed batches under the held key (2b, 2c, 2d) | Everything R and L say of those stages, unchanged, with a retention rule that does not lengthen ordinary data's 30 days without saying so |
| Sealed Pool jobs | One contract for acceptance and registration: a signed receipt must never be for a job that registration recovery can sweep away. The 72-hour rotation constant, seen through a real rotation. The longer retention |
| Partial read after a lost key | A bound on how late a loss can be established, or a rule that keeps the sealed answers when it is |
| Sealed items on orchestration routes | Every charge of such a route carrying the item's identity |
| Compensation without a request | An authenticated report from the gateway of what was given up and which items did not run, kept apart from the job's objects |
| First advertisement only with a recent holder in another region | Evidence per epoch and region with its time. It is about a loss outside any release, which the interlock does not claim |
| Independent authority for the interlock | A second administrator |
| Media (step 5) | `accept`, and its own plan for storage |

## The order of work

Each line is one or more reviewed changes. The storage switch is not
touched by any of them. After the first, the second, third and fourth
can proceed side by side; so can the work at the control plane.

1. This amendment.
2. The gateway's rule for making an epoch.
3. The release's checks: the list at entry, the blocking check before
   each wave, the guarded removal by name, the source test, the runbooks.
4. The storage reader: schema dispatch, schema kept on every rewrite,
   loss handling for schema 2.
5. The sealed key interface and the managed sealed create, admission off.
6. Sealed managed execution: answers, item state, the hard end, the
   refusal of orchestration routes.
7. Finishing, the finished-answers branch and the read path.
8. Deletion: the marker, the owner route, the fourth task, the 7 days.
9. Test admission and the stand-in, and the settlement checks.
10. `test`, and the qualification run.
11. `accept` for sealed managed jobs. SDK releases follow it.

## What this replaces

| Text | Now |
| --- | --- |
| D, "What can be claimed": "From step 2 the batch is stored under the held key" and the sentences that follow from it; "Decisions", the row "Unsealed batches" | Unsealed batches stay as today until the later program |
| D, "Operations": the "future boot rules", authority mode and the protected dispatcher; the drain as part of a rollout's gate | "The release interlock" |
| D, "Start, creation, rotation": what making an epoch needs | Add the rule of "The release interlock" |
| S, "The switches": the create table and "every new job, sealed or not, is written in schema 2"; the sentence that ties `accept` to `held` | "The switches" |
| S, "Schema 2", "Finishing a sealed job", "The seven days", "The hard end": what they say of an unsealed job of schema 2, and of a job of schema 1 | "The scope of the first launch" |
| S, "Epochs": the change from 24 hours to 72 | Deferred with sealed Pool |
| S, "A lost key and a sealed job": the partial read, and the answers kept for 7 days | Deferred. The answers are removed when the job is given up |
| S, "What a batch says about itself": the meaning of `sealed:false` | An unsealed batch, stored as today |
| S, "Order of releases"; R, "The switches", "How far back", the stage table from 1c's third piece to 3c, "Conditions for `held`" as a gate for sealed creates, the 45 days, the owner's part "Before `held`" | "The switches", "How far back", "Conditions", "The order of work" |
| R, 3c: the Pool batch among the first sealed batches, and the 72-hour constant | Managed only |
| L as a whole, as the gate of stage 2b | "Qualification". L's stand-in, test workspace, driver limits and forced cases are used as written; its `shadow` facts are not a condition |
| `sealed-batches-step-4.md`: where a client offers the partial read | A client of the first launch reports `sealing_key_lost` and offers none |
