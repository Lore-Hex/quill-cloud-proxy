# Sealed batches: rollout plan

**Amended on 2026-12-17 by [the first launch](sealed-batches-first-launch.md).**
Where the two disagree, that document is right until this text is corrected.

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
- **Soaks are counted in events, not only in days.** Each stage names the
  events that can break it and has to see them: releases, a rotation of
  the epoch, real traffic, load at the sizing target. Days alone do not
  end a stage.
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
| 1a | Custody runs, dark | the custody list is issued and can be verified from both trust hosts; the gateway's verifier accepts the list's signer | two real releases have passed with every instance holding, afterwards, the epochs that existed before them; the virtual-time fleet tests (`custody_ninedays_test.go`, `custody_fleet_faults_test.go`) stand in for the wait for the first rotation. A real rotation is still seen before `held` (2c) |
| 1b | The deploy reports custody | 1a has started | it has reported through one release |
| 1c | Proof of possession, the drain state, the deploy gate | 1b | the gate has passed and has refused, each in a real release or a rehearsal of one |
| 2a | Format 3 code, storage switch off | any time; independent of 1a to 1c | every piece is merged and an image with all of it runs everywhere |
| 2b | `shadow` | 1a and 2a have ended. The store's acceptance test has passed. "What shadow reports" is built and reviewed under C1, C2, C3 and P1, and complete boot evidence can be collected | a load run of the exact digest that runs in production in `shadow` passes, its fresh boots supplying all twelve operation/kind cells and the zero conditions (below) |
| 2c | `held` | 2b has ended; every disqualifying fact from `shadow`, in production or in a failed run, investigated and its cause found or recorded as unexplained; `held` ships the last passing run's batch and custody code, apart from the switch, and every participating boot of that run started after the sample that first reported each fact that needs a run (2b, "The code `held` ships"); 1c has ended; one real rotation of the epoch has been seen in production with every instance holding, afterwards, every epoch of the pre-rotation inventory and the new one(s); custody-list admission blocks the release; the bucket keeps objects 45 days; the two confirmations at the control plane. Lost-key charge identification and settlement are resolved | does not end: this is the new normal |
| 2d | The end of the cloud key | no job of the old format is left | the code that calls the cloud key service is gone and its grant is withdrawn |
| 3a | Step 3's reader | 2c runs everywhere | an image with it runs everywhere |
| 3b | Deleting: the delete route and the 7 days | 3a has ended | deletions by owners and by age have run in production, and one release has passed with them |
| 3c | `accept`: sealed creates | 3b has ended; the reference client's vectors pass | does not end |
| 4 | SDK batch clients and the tool | the vectors exist (with 3a) | the three SDKs are released without the preview label |
| 5a | Media reader | 3c, 4. All six open media decisions and undecided Appendix D rules of step 5 are settled | an image with it runs everywhere |
| 5b | `images`, then `images+videos` | 5a has ended | does not end |

Stages 2a and 4 can run beside the soaks. The code still to be written
sets the pace ("Calendar").

**Watching production.** There are no instance logs to watch. The
production image fixes `tee.launch_policy.log_redirect=never`; the
launcher cannot forward workload output (`tools/write-trust-artifacts.py`
and the image labels). No `custody.*` or `batch.*` line leaves an instance.
At every stage, keep watching the outside checks of 1a and the release
workflow's jobs, including 1b's report once it exists. Later stages add
the service's answers to customers. An internal count is not an outside
observation; where a stage needs one, its reporting is work still to do.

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

**The owner.** Every new gateway image needs its two TLS access grants:
the TLS cache bucket and its wrapping key. Admission checks them with
`tools/check_gcp_tls_admission.py`, before reserving or draining GCP
(`docs/runbooks/gcp-tls-cache-cutover.md`). Every release waits for the
owner's part, including these releases.

**What to watch**, from outside:

| Observation | Expected |
| --- | --- |
| `GET /sealing-key` on every instance, checked by `tools/sealing_key_check.py monitor --json` | answers verify; compare each instance's full epoch ids and list issue time before and after each release (the JSON output has full ids; the text output shortens them). Each instance's list hash and epoch windows are in its verified document, not in the monitor's top-level hash, which is the hash of the list the check was given. Every pre-release epoch remains, not just a new epoch common to all instances |
| `X-TR-Sealing-Key-State` and `X-TR-Sealing-Key-Error` on a 503 | progress through the states in "When the key is not ready" in `sealed-batches.md`. The error is start history, not a live loop-error feed; it may be absent or remain after recovery. A 200 has neither header |
| `trustedrouter-custody/v1/requests/`, `responses/` and `locks/` in the batch bucket | requests after list acceptance, response turnover and eventual epoch convergence; occasional `locks/create.json`. Requests alone do not prove reads, deletes or imports work. Watch aging leftovers and lock churn |
| Processor use on each instance | no sustained busy loop; low use with no progress can still mean an integration failure |
| Public `/attestation` time and status | no serving regression. Watch latency and retryable 503 separately: a single slow custody mint can exhaust the public budget even with low processor use and a healthy sealing document |
| Release admission, rollout and trust publication jobs; the custody-list workflow's `issue`, `confirm` and `report` jobs | the release jobs succeed; `issue` and `confirm` succeed, the degraded and unhealthy outputs are false, and `report` is skipped. `report` runs if `issue` or `confirm` does not succeed, or degraded or unhealthy is true; it creates or comments on an attention issue and fails: investigate it. Independently, the list verifies on both hosts and names the running images. Ordinary release success alone does not prove custody admission |

A document is a cached attested snapshot, not a heartbeat. An initial 200
may contain only `pending` epochs. An instance can open with an imported
epoch at once, but offers it for sealing only after 30 minutes of local
holding (unless the epoch was made at least 12 hours ago), the region
condition and a document mint. Cleanup makes drop objects older than an
hour eligible; bounded scans and deletes can take longer to clear a
flooded prefix. More than one cold-start epoch is allowed.

**What this stage is for.** "Ways the key is lost" in `sealed-batches.md`
lists six. Dark mode exists to meet them before a job depends on the key.
The stage has done its work when the key has been carried across two
real releases without help: after each, every instance holds every epoch
that existed before it. The virtual-time fleet tests stand in only for the
wait for the first rotation; a real rotation is still required before
`held` (2c).

**It has to stop** (back to `off`) if serving is affected in any way:
slower attestation answers than the one extra mint the design allows, any
effect on request latency or errors, growth of memory or of storage
operations beyond the budgets. Custody that merely does not work (refused
hand-offs, epochs that do not spread) is not a reason to go back: it is
what the stage is there to find, and it is fixed forward.

**The way back.** The literal at `off`, one release.

**What it costs.** Each instance polls requests every five seconds,
cleans the three prefixes each minute, and polls its own response watches
every two seconds. It refreshes peer and document tokens every 30 minutes
each, and separately obtains the drop credential. Changed documents,
retries and peer work add to this; the design's budgets bound the work.

**Public text.** Nothing changes. No claim is made about a key that no job
uses.

### 1b. The deploy reports custody

A job of its own in the release workflow, beside the rollout and not part
of it (the rollout's own time is fully spoken for), that runs the
reference check's monitor against every instance before the first region
rolls and after each region, and prints each instance's image digest, its
epochs and its list's issue time. It saves the `monitor --json` output (full
epoch ids; an instance holds the union of its document's `epochs`,
`pending` and `open_only`) and the verified documents, for the comparison
1a describes. It reports and cannot fail the release.

It is the record that stage 1a's end condition is read from: after each
region, every instance that is not being replaced holds every epoch
recorded before the release, as well as any made since. Reports include
503 states and start-error headers; a missing answer is not a pass.

**Admission.** The early advisory custody wait and the monitors above,
including the possession observer, stay advisory. A missed observation
cannot earn permission. Blocking admission runs after the reservation and
before rollout in `continuity-before` (1c).

Today `.github/workflows/deploy-enclave-gcp.yml` runs the early advisory
custody wait after the signed transitional trust check and before the
reservation. Blocking admission runs after the reservation. The custody
issuer runs separately, can wait behind an earlier issue/confirm run, and
can re-issue the old membership on degraded input. Without successful
admission before rollout, old images can hold an epoch while unlisted
successors boot and replacement continues. If no successor imports it,
and no acceptable answer addressed to a surviving boot remains when the
last holder goes, later admission makes a new cold epoch, not the old
one. Admission just before deletion can also be too late for the hand-off.

The successful release gives more overlap than one fleet-wide ten-minute
wait, but no guaranteed spare margin for custody. `tools/deploy-gcp-mig.sh`
uses a 600-second MIG readiness hold, zero unavailable and substitute
replacement. Fixed surge defaults to three; for an autoscaled group it is
`max(3, zones × max(3, ceil(regionalSize/2)))`. RUNNING precedes secrets,
certificates and serving; the workflow allows 5–8 minutes for GCA tokens.
The hold is not ten minutes after custody starts or accepts its list.

The workflow rolls US Central first, then Europe and US East together,
then US West.
On a successful path through existing regions, with one readiness hold
per cohort, the time from first primary readiness to deletion of the last
old cohort is at least 41m30s: three 600-second holds, the primary
watchdog's 60-second grace and three 60-second observations, the parallel
wave's 120-second grace and three 60-second observations, and two
75-second DNS drains. From before the primary drain it is 42m45s. Two
holds per cohort make it 71m30s from first primary readiness. These omit
startup, commands and probes. They assume the epoch was held across the
fleet; an epoch confined to the first cohort has only that cohort's
lifetime. A new last region with no old holder adds no donor time.

These are conditional lower bounds, not promised durations. The primary
36-minute stable limit and secondary 55-minute forward deadlines are
failure caps, not sleeps that preserve holders; an issued MIG update can
keep replacing them after failure. Custody confirmation can itself wait
48m34s plus local work, after issue and scheduling, and fail. There is no
finite maximum admission delay. `continuity-before` closes this entry
ordering gap after reservation and before rollout, though it cannot see
a failed fetch or hand-off after it passes. Stage 1c's synchronous
per-action interlock protects the epoch inventory before deletion. A
longer sleep cannot replace it.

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

**Entry and exit continuity checks.** Two mandatory independent jobs gate
rollout entry and trust narrowing (`sealed-batches.md`, "Operations").
`continuity-before` runs after the reservation and before rollout. It
requires a strict, settled all-region inventory, a fresh signed challenge
response from every instance, no drains, and a nonempty epoch set with at
least two distinct holders of each epoch. It also requires the same
signed, unexpired custody list on both trust hosts naming all verified
donor images and the incoming image. On pass it writes a trusted baseline
through direct job outputs. That baseline is bound to this run, attempt,
source commit and incoming image. `continuity-after` runs after a
successful rollout and before trust narrowing. It requires every instance
to be settled on the exact incoming image. Every instance must prove the
entry baseline epochs plus any verified exit epochs. Both trust hosts must
still serve the same signed, unexpired custody list naming the committed
incoming image and donor images. A failed job blocks its dependent action
and retains the reservation for operator resolution. A missed observation
cannot earn permission. The early advisory wait and monitors, including
the possession observer, stay advisory. Individual replacement, recovery
and cancellation calls are not yet blocked. The per-action interlock code
is exercised only in offline tests with synthetic fleet operations. Entry
and exit checks can miss an epoch created and lost between them. The
strict 240-second per-action limit, single joint wave, existing gates,
earlier cleanup and all `held` prerequisites remain in place. A live old
holder is a usable donor only while the recipient's accepted list still
allows its image.

**Future boot rules for per-action interlock.** Release-boundary checks
(`continuity-before` and `continuity-after`) are live, while individual
replacements remain advisory. Automated repairs stay enabled. The opt-in
paths (`NewWithBootHold`, `NewKeyringWithBootHold`,
`DeploymentInterlock.protected`, `tools/replacement_hold.py`, and
`tools/replacement_authority.py`) run offline only. No new boot behavior
runs in production today. See [Operations](sealed-batches.md#operations)
for authority mode, boot holds, handoff while held, operator drain vetoes,
rollback, recovery, and the migration required before activation.

**The way back.** Before `held`, each piece is a workflow change or a
switch, and the gate can be put back to reporting by a reviewed change.
**Once `held` has been on, the gate stays blocking**, through rollbacks
and recoveries alike: jobs depend on the epochs, and a replacement that
the gate would have refused can lose them. A gate that refuses is fixed
forward (the cause is a holder that is missing, or a proof that cannot be
made), not turned down.

### 2a. Format 3 code, storage switch off

Merged piece by piece, each reviewed against step 2's design: the byte
formats, the held key's interface
and the format 3 protector, the store's times with the permission and the
holder marks, the loss rule with the marker and the two tasks, the looks
for a marker (reads and work), then the adapter to the keyring, the
service's paths for managed and Pool jobs, the side fields of `shadow`,
and the switch.

It ends with **image 1**: the first image that carries all of it. From
image 1 on, every image handles a format 3 job that it finds, whatever its
own switch says. New creates still get format 2.

Storage off keeps new creates in format 2. Once held
storage is configured, holder and clock marks, their cleanup, active-job
search and marker search run with the switch off. These tasks share the
serving store and credentials. Active-job search can read format 2
records, but does not change them merely because custody or permission is
unavailable. Existing format 3 jobs still follow the permission, clearance
and loss rules.

Public managed and Pool reads also look for a lost marker before opening
the record, including for format 2. A fresh cached absence avoids that
lookup; otherwise it adds a storage request, and a marker-read failure can
make an otherwise readable job unavailable. Deployment review must account
for these reads, writes, scans and shared-resource costs before image 1 is
rolled out; storage off does not promise unchanged latency or availability.

Before the next stage, once: **the store's acceptance test** against the
real bucket (the time of a write, the times in a listing, a listing that
follows a write, the conditions of a mark's rewrite, a listing that begins
behind a name). Run it by hand with the deploy's identity in a prefix of
its own. It must leave nothing behind.

### 2b. `shadow`

**What ships.** `sealedStorageMode` `shadow`. A job is stored as today,
and beside it what format 3 would have had: the manifest, the epoch's wrap
of each data key, the record's MAC. Instances that hold the epoch check
what they find beside each job. Nothing fails that would not fail today.
The holder marks, the permission and the three tasks run as they will in
`held`, and nothing is stopped and nothing is given up.

**How it ends, in short.** Storage `shadow` is on in production. The
stage ends when a load run of the exact digest that runs in production in
`shadow` passes: the run's fresh boots supply all twelve operation/kind
cells and the zero conditions. There is no multi-day production window:
the owner judged that days of `shadow` would add little that the run does
not show. Production boots in `shadow` still report
their facts through the same channel; those facts are watched for
diagnosis and do not gate the stage ("Production facts" below).

Under L1 the production fleet takes the load. The release of the exact
digest opens the run and follows an earlier release in `shadow`. Prior
`shadow` digest boots may overlap only during this opening rollout,
before the first create attempt (`sealed-batches-load-test.md`, L1). This
exercises a release in `shadow`, with boots and jobs
that carry side fields on both sides of it. Objects that images at `off`
wrote while `shadow` was turned on stay in the bucket and can still fail
a run that meets them (`sealed-batches.md`, "Shadow"); opening the run
well after the release that turned `shadow` on, once the jobs those
images worked on have ended and been read, makes that unlikely.
Jobs from before `shadow` remain. The checks pass them over ("Shadow"
in the design).

**Before.** The design's `batch.custody` counts exist only inside each
instance. The channel in `sealed-batches.md`, "What shadow reports" and
Appendix B, must be built and reviewed before this stage begins. Its
facts contain no identifiers, counts or customer content. Each snapshot
is a new signed object in a separate reporting
bucket whose name is a compiled constant. Workload access is create-only,
with a separate lifecycle ledger and collector archive. There is no
shadow reporting route or caller-requested instance answer. Complete
its code tests, byte vectors, lifecycle-source review, restart accounting
and missing-tail rehearsals before the qualifying load run.
Neither a release report nor a list of the VMs still alive proves that all
instances have been counted.

The stage owner assigns and records responsibility for each piece and
accepts its evidence before the qualifying load run. A quiet dashboard
cannot establish that these requirements are met.

| Piece | Who makes it, and what must be ready |
| --- | --- |
| Instance facts and signed objects | Gateway maintainers build the 26 exported facts, local readiness ordering, typed observation hooks, one identity per process across custody retries, a snapshot signer and the compiled hourly object publisher. They add bounded create-only writes under unique names for each boot and hour mark, plus one closed object, and independent reporting clients. They prove all local batch work joins before `closed` and test the object channel and byte vectors with an independent implementation. Tests include varying observation times with the same final facts, plus non-hour closure and short-lived boots. They verify the combined timing inference in P1 and that readiness and manifest-write failure are not exported. |
| Collector and decision tool | Release maintainers build `tools/collect-shadow-facts.py` and `.github/workflows/collect-shadow-facts-gcp.yml`, its five-minute schedule, one-run concurrency, bounded collection, inventory reconciliation and offline decision. They connect stage 1b reports and stage 1c's pre-deletion gate to the same tool and archive. The infrastructure owner provisions the workflow identity, API read grants and network access for inventory, lifecycle records and boot objects. |
| Separate reporting bucket | The infrastructure owner provisions a bucket separate from the batch bucket and archive, with its name compiled into the gateway. Grant `roles/storage.objectCreator` on it to the gateway workload identity pool as one pool-wide principal set. Every accepted report has its own verified signature, attestation, accepted digest and matching boot lifecycle, so no per-image reporting grant is needed at release. Remove inherited or other grants that add workload access. The workload may create only: no list, body get, metadata get, overwrite or delete. Only collector, release and review roles may list and read bodies and metadata. Public, customer and unrelated identities have no access. Lock retention for at least 45 days and use owner-managed holds through the `held` decision if later. Nobody deletes or overwrites retained objects before that period ends. |
| Reporting grants across releases | Release maintainers make the grant path (`tools/reconcile-gcp-batch-image-access.sh`), the prune path (`tools/prune_batch_image_access.py`) and their tests preserve bucket separation. The broad `roles/storage.objectAdmin` batch-bucket grant stays scoped there and cannot reach the reporting bucket. The infrastructure owner verifies the reporting bucket's pool grant and effective permissions before collection and after every release reconciliation, including grant and prune. Allow workload creation; refuse workload list, body get, metadata get, overwrite and delete. Refuse an unrelated identity outside those grants all six operations, including creation. Allow collector, release and review roles to list and read bodies and metadata; refuse overwrite and delete of retained objects by every role. Check the archive's separate policy too. If these controls cannot be enforced, stage 2b stays blocked. |
| Retained signed archive | The infrastructure owner provisions a dedicated collector archive bucket, separate from the batch and reporting buckets, and fixes its destination in the collector deployment. It stores signed snapshots, lifecycle source records and delivery evidence, verification material, private load-run records and the signed index. Retention is locked for at least 45 days; owner-managed object holds protect records through the `held` decision if later. The workload and batch-bucket writers have no write or delete grants. The collector can append objects under unique names, not replace or delete retained evidence or release holds. Read access is restricted to the collector, release and review roles. The owner demonstrates these controls before collection starts. |
| Archive signing and verification | Release maintainers implement the index signature using the collector workflow identity and file hashes. The infrastructure owner provisions its signing trust and restricted grants. Reviewers pin the accepted workflow identity and verification policy. The collector saves the token issuer material and first-receipt evidence needed for later offline verification. The same archive protections cover this material. |
| Lifecycle source and export | The infrastructure owner configures a separate retained ledger from the candidate source, Google Cloud Audit Logs Admin Activity and System Event records for Compute instance creation, start, reset, stop, deletion, repair and automatic replacement. It covers all gateway templates and service-account instances in every region, including pending regions and instances outside expected MIGs. Source records, export configuration, delivery checkpoints and full inventory reconciliations go to the protected archive. Before the qualifying load run, an open item is to demonstrate delivery and completeness through a run boundary, source retention sufficient to recover delayed exports, and archive retention for the required lifetime. Another open item is coverage of process restarts on the same VM, or proof from the measured launcher policy that each process restart requires a recorded VM lifecycle boundary. None of these properties is established today. Current MIG lists and an empty audit query do not prove them. If this source cannot meet them, the stage waits for another reviewed source. |
| Capacity and evidence rehearsals | Release maintainers and the infrastructure owner demonstrate fleet and lifecycle collection within the design's call, page, body and deadline bounds. They rehearse delayed delivery, a short-lived VM, process restarts, autoscaler removal, missing tails and closed exits. Reviewers verify that any gap fails the whole run and that retained records support the offline decision. |
| Exact-image load harness | Batch maintainers build the stand-in-provider path for the unchanged production image, real-store run, forced cases and private coverage record. The infrastructure owner provisions the deployment under L1 and the archive grants. Release maintainers open the run with the release of the exact digest after setup. They verify every participating boot starts inside the run, apply the dating rule to the run's boundaries and archive a dated witness for each of the twelve cells. Rehearse C3's abrupt loss separately. Tests reject coverage from a reused boot's earlier yes. |

Reviewers check the infrastructure evidence and code acceptance tests
before the owner starts the qualifying run. No lifecycle guarantee is
assumed from the source's name.

**Owner decisions C1, C2 and C3.** All three were accepted on 2026-12-12
under the owner's delegation.

- **C1.** Within each boot, `no_epoch_at_create` is allowed before
  readiness and disqualifies after it. The shadow create epoch-selection
  path sets local `ready` immediately on finding an epoch usable for that
  create under "Choosing the epoch", including its deadline bound, before
  returning the selection or attempting the manifest write. It never
  clears. Readiness is not exported. `no_manifest_at_create` remains an
  internal, non-gating storage failure and is not exported; in `held`,
  the same create is answered with today's storage error. This gives up
  the ratio's bound on startup and storage failures, and removes its small
  allowance for epoch failures after readiness. A monotonic fact cannot
  express a ratio over a run that may improve with more creates.
  Systematic manifest-write failure leaves
  `ok[create,kind]` missing, so the existing coverage requirement still
  prevents qualification.
- **C2.** A `side_none` observation with `not_usable`, met or written,
  disqualifies only after the boot was ready. Before readiness it is
  allowed. This replaces "first minutes" with an ordering, giving up any
  elapsed-time limit before readiness and any grace after it. Later loss
  of usability never restores the allowance; readiness for one create
  does not promise an epoch that fits every later job. Both C1 and C2 use
  the design's atomic ordering in production and qualifying load runs.
  Neither needs a count or timer. Import, create usability and offering
  keep their existing meanings.
- **C3.** Use an orderly stop during an unfinished stored job for the
  qualifying run. Join local work, capture signed `closed` facts and
  prove recovery on another instance. Rehearse abrupt loss separately.
  Show recovery and require the collector to refuse the gap. The
  rehearsal supplies no coverage. The unreported tail cannot establish
  zero internal failures.

A C1 or C2 failure fails the run it falls in, like the other zero
conditions, and its cause takes the same route as a production fact's
("Production facts" below). A missing fact is never treated as no.

**Owner decision P1.** Accepted on 2026-12-12 under the owner's delegation.
This decision covers reporting only. Permit the boot id,
identity public keys, attestation (including its issuer key reference)
and VM lifecycle identity in restricted records. Each boot is linkable
across its objects, names and publication metadata. Periodic samples bound
when each fact first became yes: first exercise and first success of each
cell, or failure recorded by `disqualified`. Hour marks, orderly closure
at a non-hour minute, boot start and the lifecycle record together can
narrow a first exercise, first success or failure to less than an hour,
down to a short boot's lifetime, with Appendix B's clock margins and the
lifecycle source's uncertainty. Closure also discloses shutdown timing.
Missing samples can widen the interval between periodic samples; boot and
closure bounds can still narrow it. These facts disclose existence and
timing, never a count, a job or a customer.

The fact payload remains identifier-free. Literal absence of every
identifier cannot prove which boot of which VM reported. Keep both raw
boot objects and the archive private under their separate list and read
policies. No job, batch, workspace, epoch, customer or sealing key id, service request
id, model, customer field or content-derived value may leave through this
channel. No new operator input selects fields or rules.

Changing this disclosure requires review. A coarser compiled cadence
widens intervals between periodic samples, gives fewer datable coverage
witnesses and increases the wait for after-end samples. It does not remove
the finer bounds from boot start, closure and lifecycle evidence.
Interval-only facts require a new design to date coverage to fixed
intervals without retaining transition history;
they cannot supply this design's in-run first-yes proofs.
Both still need evidence after the end for surviving boots and closed
facts for ended boots. Neither closes an abrupt-exit tail. Coverage
requires evidence that the operation occurred.

Instances create a new object with `ifGenerationMatch=0` on a compiled
cadence of every hour on the hour in UTC, whether or not facts changed,
and at orderly exit with `closed`. Appendix B fixes names by boot and hour
mark, plus one closed object per boot. Hour marks bound timing between
periodic samples, subject to clock margins. Boot start, closure and
lifecycle evidence can give finer bounds under P1. Hourly samples write
less than a five-minute cadence; a load run therefore lasts several hours,
to collect dated samples inside it.
Load runs begin and end on those marks. There are
no startup, bit-change or catch-up writes. A missed tick waits for the next
hour. A name conflict or uncertain write response is not retried or
overwritten; the next tick uses a new name. The collector may recover a
valid object whose write response was lost. Collector reads every five
minutes do not trigger new snapshots.

**What to watch.** The outside checks of 1a, 1b's release reports, holder
marks in the bucket, and ordinary create, read and finish answers. These
show progress and serving effects, but cannot establish that the side
checks passed. The new reporting must establish these internal conditions
for the qualifying load run:

| Internal observation | Condition |
| --- | --- |
| `side_failed`, `side_missing`, `self_stopped`, `would_give_up` | zero on every participating boot throughout the qualifying load run |
| `side_ok` | a dated in-run witness from the exact digest's fresh boots for each of the twelve combinations of operation (create, read, claim, rewrite, finishing, recovery after a stop) and job kind (managed, Pool) |
| `no_epoch_at_create` (C1) | allowed only before the same boot sets `ready` |
| `no_manifest_at_create` (C1) | internal and non-gating. Create still needs a success witness for each kind |
| `side_none` with `not_usable`, met or written (C2) | allowed only before the same boot sets `ready` |

**How the record decides.** Use the offline decision in "What shadow
reports". Record C1, C2, C3, P1 and L1–L9 in the archive.
`tools/collect-shadow-facts.py` runs every five minutes in its own workflow,
and from 1b's reports and 1c's pre-deletion gate. Each collection is
bounded to four minutes, with bounded calls, bodies and inventory pages. A
limit or missing page is incomplete evidence. The workload never waits for
it.

The restricted, signed archive keeps raw signed snapshots and attestations,
receipt times, bucket generations, verification material, lifecycle records
and their delivery evidence, the run's boundaries and release record,
and one row for every VM interval and boot. Retain it for at least 45 days
and through the `held` decision. Reconcile initial, periodic and final
inventories with retained provider lifecycle events, including automatic
removals and restarts. Demonstrate the source's completeness and process
restart coverage, delivery and retention before 2b, as listed in "Before";
the repository's current MIG inventory is not that evidence. A quiet log
query is not a completeness certificate.

Under L1 every gateway boot in the production project that is alive at
any time from the harness's first create request, accepted or not, to
the run's end participates. A boot that starts after the end does not
participate. Full inventory and the lifecycle ledger must verify deletion
of the last boot of any other digest before that request, allowing for
the ledger's uncertainty and the driver's clock margin
(`sealed-batches-load-test.md`, L1). Keep external lifecycle ledger
coverage over earlier retained boots and through post-window closure.
Require a
final `closed` snapshot for every participating boot that ended in the
run, and a snapshot whose full clock interval is after the end for every
one that survived. The sample at the ending hour mark straddles the
boundary under Appendix B's clock margin; a later hour's sample is
needed. A participating instance that ran and left no facts, or whose
last facts leave an unreported tail, is a gap. **Any gap fails the whole
run**, not just that instance's coverage. Autoscaler deletion and
failures get no exception. Retained earlier objects and pool-wide
creation do not change this rule. Conflicts or collection limits can
withhold evidence, never make a gap pass. A new run, with new boots,
follows the gap and needed repairs. A boot of an earlier digest that the
release deleted before the first create request is recorded in the
ledger and needs no closure for the run. Its facts remain evaluated as
production facts ("Production facts" below).

A `disqualified` bit in any required sample of any participating boot
fails the run, even when set after the end but before the closing sample.
The 26 exported facts are the 24 coverage bits, `disqualified` and
`closed`. Readiness stays local and permanent within the boot. It does
not turn allowed earlier observations into failures and is not a per-boot
pass condition. Manifest-write failure stays internal and non-gating;
create success coverage still gates. Neither is exported or changes the
other zero conditions. Appendix B keeps bits 0–25 in place and reserves
bits 26–31 as zero.
Each of the twelve operation × kind cells needs a dated witness from a
fresh participating boot of the exact digest. The twelve cells are
create, read, claim, rewrite, finishing and recovery, each for managed and
Pool. Where the run shares the production fleet, customer work on those
boots can supply a witness too: it is an in-run success of the same
digest. Boot facts are never reset. Every participating boot started
inside the run, so its facts began at no inside it; apply the design's
dating and clock rules, which can conservatively reject a run. Archive
each cell's boot and dated witness sample. Tests, store acceptance,
the real release and later rotation and deploy gates retain their own
evidence and requirements.

**It ends** when a load run passes the offline decision in "What shadow
reports". Storage `shadow` must be on in production with the exact digest
under test. Only `shadow`-capable images may run anywhere during the run,
under L1's opening-rollout and fresh-boot rules
(`sealed-batches-load-test.md`, L1). The step 2 tests and the store's
acceptance test must pass. Verify their records separately. Require all
of the following in the run.

- The signed archive establishes complete lifecycle evidence, fresh
  participating boots of the exact digest and closure of their intervals.
  The harness record covers the same run, including C3's orderly mid-job
  stop and recovery.
- Every required sample has `disqualified=no`. The zero conditions above
  apply throughout. After a boot sets local `ready`, C1 and C2 also
  disqualify `no_epoch_at_create` and `side_none` with `not_usable`.
  Manifest-write failures stay internal and non-gating.
- Every one of the twelve cells, including create for each kind, has a
  dated in-run `seen=yes` and `ok=yes` witness. The record lists the
  digest, boot and witness sample for each cell.

**The load test.** The pieces to build, deployment, stand-in provider,
driver, forced procedures and owner decisions are in
[Sealed batches: the stage 2b load test](sealed-batches-load-test.md).
It runs the batch paths of an exact image digest that
runs in production in `shadow`, with a stand-in provider in place of the
model providers, against the real store. The production fleet takes the
load right after the release of that digest, whose rollout gives the run
its fresh boots. Revisit L1 and L2 only if rehearsal cannot tie the stop
case's job to one VM. The private record names the image digest, the
sizing target and its unit (requests per minute), how long the target
rate was held (at least an hour), the number of jobs and requests of
each kind, and the forced cases. These are the orderly mid-job stop and
recovery, a rewrite under contention, and finishing. The conditions in
the table above apply. The harness's totals describe its own synthetic
schedule and stay in the private load-run record; they are not facts
exported by production instances and are not published here.

Keep the signed boot evidence and complete inventory described above.
Complete setup before its recorded hour-aligned start.
Every participating boot, including recovery boots, must start within the
run's recorded boundaries. Its lifecycle evidence must place its start
wholly inside the run. Bind each boot to the run and verify the exact
unchanged production digest. A reused boot is not eligible; its earlier
yes counts for nothing. Apply the witness-dating rule against
the run's boundaries: coverage requires facts that became yes inside the
run, with an in-run `seen=yes` and `ok=yes` sample from that fresh boot.
Its full sample interval must lie inside the run under Appendix B's clock
margin. A final yes after the run ends earns no in-run coverage. Archive
the boot, lifecycle start, signed witness, sample interval and verification
result for each of the twelve cells. Plan enough hour marks for those witnesses
and after-end samples for surviving boots. Code acceptance tests must
reject a reused boot's setup or earlier-run yes, even if its final facts
are yes and its outer operations succeed. Also test fresh and recovery
boots, boundary-straddling samples and first witnesses after the run.
A deployment in another project has a separately pinned verifier policy;
its facts cannot qualify a run. Keep
stand-in-provider and real-store checks, target-rate duration, forced-case
results, and the twelve-cell coverage matrix with the archive. If the exact
image cannot use the harness's stand-in provider, the test is blocked;
a different test build does not qualify. Every participating boot that
ends needs closed facts. The design explains how to stop mid-job without
finishing the stored job, and why an abrupt unreported tail cannot pass.

A count required to stay zero fails the run if it is nonzero. The fact
that failed it takes the same route as a production fact (below).

**Production facts.** Production boots in `shadow` report their facts
through the same channel, and the collector keeps them as it keeps a
run's. Outside a qualifying run they are watched for diagnosis and do not
gate 2b: they supply no cell and fail no run. A disqualifying production
fact is not ignored: `held` waits until it is investigated and its cause
is found or recorded as unexplained. The evidence is one bit per boot,
dated only by its samples, with no logs, so a cause may not be knowable.
A cause is found when a reviewed record, kept with the archive, names what
set the bit from outside evidence: bucket objects and their generations,
holder marks, lifecycle and release records, custody reports, or a test
that reproduces it. If no cause is found, the owner records the fact as
unexplained. A fact **needs a run** when its cause is a defect, whose fix
then runs in production in `shadow`, or when it is recorded as
unexplained. The disqualifying fact that fails a run takes the same
route. The next paragraph says what answers such a fact.

**The code `held` ships.** `held` ships the batch and custody code of the
last passing run, changed only in the storage switch's value. Every
participating boot of that run started after the sample that first
reported each fact that needs a run: the boot's lifecycle start
interval, with the lifecycle source's uncertainty, lies wholly after
that sample's interval under Appendix B's clock margin. For a defect,
that run's digest carries the fix. So a run that predates such a fact, or a digest without
its fix, cannot be the one `held` ships from. The batch and custody code
is the gateway module's `go.mod` and `go.sum`, the Go toolchain that
builds the image (the builder stage of
`enclave-go/Dockerfile.enclave.gcp.multi`), and every file other than a
`_test.go` file in these places:

- `enclave-go/internal/batch/`, `enclave-go/internal/custody/` and
  `enclave-go/internal/shadowfacts/`;
- every other package of the module that these import, as
  `go list -deps` lists them with the image's build tags (`cloud_gcp`,
  `llm_multi`, and `pq_required` when the build sets it, as the same
  Dockerfile does), at both commits compared;
- in `enclave-go/cmd/enclave/`: every file that imports `internal/batch`
  or `internal/custody`, every `batch*.go` and `sealed_*.go` file, and
  `main.go`;
- the whole sidecar module, `enclave-go/sidecar/`, and the local modules
  its `go.mod` replaces in (today `enclave-go/third_party/tinfoil-verifier/`).

The release record of every release in `shadow` keeps its comparison with
the last passing run's release commit, and the result. A release in
`shadow` that changes this code needs a new passing run before `held` can
ship that code; other releases need none. In the production fleet a run
is possible only for the digest whose release opens it: that release, or
a later one with the same code.

**The way back.** `off`. A job created in `shadow` is a job of today's
format; an image at `off`, or without this code, reads it and drops the
fields beside it.

**Public text.** Nothing changes.

### 2c. `held`

**What ships.** `sealedStorageMode` `held`. A new job is stored in format
3: under a key that only the custody epoch can unwrap, with a sealed
manifest and an authenticated record. No cloud key service can release
its data keys.

**Before**, all of it (`sealed-batches.md`, "Shadow"):

- 2b has ended, and no image older than image 1 runs anywhere.
- Every disqualifying fact that a production boot in `shadow` reported, or
  that failed a run, has been investigated, and its cause found or
  recorded as unexplained (2b, "Production facts").
- This release ships the batch and custody code of the last passing run,
  apart from the storage switch's value. Every participating boot of that
  run started after the sample that first reported each fact that needs a
  run: the boot's lifecycle start interval, with the lifecycle source's
  uncertainty, lies wholly after that sample's interval under Appendix
  B's clock margin. For a defect, its digest carries the fix. The release
  record shows the comparison (2b, "The code `held` ships").
- One real rotation of the epoch has happened in production: the monitor's
  per-instance epochs (`monitor --json`, full ids; an instance holds the
  union of its document's `epochs`, `pending` and `open_only`) from before
  and after it show every instance holding every epoch of the verified
  pre-rotation inventory and the new one(s). This does not have to fall
  inside 2b's load run.
- The deploy gate of 1c blocks.
- The custody-list admission check of 1b blocks before the first
  replacement action, through rollbacks and recoveries too.
- **The owner:** the bucket's deletion age is 45 days, not 30.
- **The owner:** two things are confirmed at the control plane: it ends an
  authorization that nobody settled, and it refuses to cancel an order for
  a key hash that does not own it.
- **The owner:** resolve lost-key charge identification and settlement
  under stage 2b's reporting constraints ("What to watch").

**What changes for customers.** A create while no instance holds a usable
epoch is answered `503 sealing_key_unavailable` with a time to come back,
where today it would have been accepted. If an epoch is lost, the jobs
under it fail once the loss is established (`410 sealing_key_lost`) and
have to be submitted again. Both are rare by design and both are new, so
they go into the public documentation of batches with this release.

**What to watch.** The outside checks of 1a and the release reports and
gates of 1b and 1c. In the service's answers, watch
`500 batch_state_invalid`, `410 sealing_key_lost` and
`503 sealing_key_unavailable` on creates and reads. Compare them with
holder marks and loss markers in the bucket and the epochs reported by
each instance. Investigate a lost pre-release epoch or an unexpected new
epoch. These checks cannot expose every failed worker check or retry;
any such internal condition needed to judge this stage needs safe
reporting under 2b's constraints before this stage begins. How to identify
and settle charges left by a lost key must also be resolved before `held`;
the design's internal `batch.key_lost` line cannot notify anyone outside.

**It has to stop** if epochs are lost in ordinary releases, or if
`sealing_key_unavailable` persists on established instances, or a rollout
leaves no instance able to accept creates while replacements warm. An
instance first needs the epoch and the permission and create conditions
in the design. A pending epoch can already open; an unsealed create can
use it with a fresh mark from another holder. Offering it for sealing
still needs the region condition and a document mint, and 30 minutes of
local holding unless the epoch was made at least 12 hours ago. Going back
means the current image with storage at `shadow`:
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

**What to watch.** Successful owner delete answers, reads answered
`410 batch_expired` and `410 batch_deleted`, deletion markers and the
removal of the objects they name, for both owner and age deletion.
Measure the time from a marker to removal from outside; the duration of
an internal task round is not visible. Keep the checks of 1a and the
release reports and gates running.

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
the requests or the answers is in the reference client's diagnostics.
Production probes cannot inspect workload logs; source review and tests
must check that those carry no content.

**What to watch.** Create answers and their verified receipts; refusals
with `sealing_key_unknown` or `sealing_key_expired`; verified final
summaries and answers; and delete and subsequent read answers. Unknown
keys can mean epochs have not spread; expired keys can mean a client has
an old document. Keep the checks of 1a and the release reports and gates
running. A receipt repair or a charged answer lost at the hard end is not
fully observable through these answers. Before this stage, resolve how
to detect and settle those cases without exporting workload logs or
customer-dependent diagnostics (2b's constraints). Customer answers alone
do not establish that all charges for undelivered work were returned.

**It has to stop** (the current image with create at `off`: sealed
creates are refused again, and the sealed jobs that exist run to their
end and stay readable) if a sealed job's content appears anywhere it must
not, if receipts or answers fail to verify in the field, or if
charged work left undelivered at the hard end is not rare. That condition
needs the evidence above; missing diagnostics do not show it is rare.

**The floor** is the one that 3b set, now for a second reason: an image
older than step 3's reader passes every schema 2 job over.

**Public text.** From this release the claim of `sealed-batches.md` is
made, for sealed batches only and in its words: nobody, the operator
included, can read a sealed batch without first publishing a gateway
release that does it. Beside it, every time: the model provider sees the
request unless the customer asks for confidential routes; what stays
visible; what happens when a key is lost.

Once a request that names no privacy level goes to confidential providers
alone (`sealed-batches-first-launch.md` has the rule and the time from
which it holds), public text calls a sealed batch end-to-end encrypted,
with no qualification beside it. The three points above are then stated
where the documentation describes them; the first is about a request that
asks for a lower level.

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
`sealedMediaMode` `off`; then `images`; then `images+videos`. Before 5a
(the reader): all six open media decisions of that document are settled
(including the storage hold, which is the owner's to decide), together
with its undecided Appendix D format rules.

## Calendar

The remaining work includes blocking per-action possession checks, the
load run and its reporting, step 3 and the SDKs. The waits below still
apply once that code is ready. Each stage requires releases and clean
observations.

| Gate | What it needs | With releases about every working day |
| --- | --- | --- |
| The end of 1a | two real releases after `dark` rolls out, every instance holding the epochs that existed before each; the fleet tests stand in for the first rotation | a few days |
| `shadow` rolls out | the end of 1a, image 1, the acceptance test, safe reporting for the internal checks | one release later, if that work is ready |
| `held` may roll out | every disqualifying fact from `shadow` investigated and its cause found or recorded as unexplained; the last passing load run, whose batch and custody code `held` ships, whose boots all started after the sample that first reported each fact that needs a run, and whose internal conditions are established; the admission and possession gates blocking; and one real rotation of the epoch seen in production. Step 1 makes the next epoch when the newest has 24 hours of its 7-day seal window left (72 hours once step 3's constant is in), so the first rotation comes about 6 days after the first epoch | the later of the passing run and the first real rotation |
| Step 3's reader, deleting, then `accept` | one release each, and deletions seen in production between the second and the third; the code can be reviewed and merged during `shadow` | about a week |

The earlier **four to five weeks** from `dark` to the first sealed batch
assumed all code was ready when each stage opened and every soak passed
the first time. It is a conditional wait estimate, not the current
delivery forecast. Unfinished code and any repeated soak add time.

The owner decided two changes to the calendar: 1a ends after two real
releases that preserve the epochs on every instance, with the virtual-time
fleet tests standing in only for the wait for the first rotation, and a
real rotation is still seen before `held`; and `shadow` ends when a load
run in production passes, with no multi-day window; the owner judged that
days of `shadow` would add little that the run does not show. This
replaces 14 days, and later 3 days plus a load test.

Start `dark` first, then build what `shadow` needs. The paths of `held`
can be built during `shadow`. Merge them before the qualifying run so
that its digest includes the code `held` will ship.

## The owner's part

Once these owner tasks and each stage's prerequisites and decisions are
settled, the remaining code work is a reviewed change and a release.

| When | What |
| --- | --- |
| Every release | the two TLS access grants for the exact new gateway image: the cache bucket and wrapping key. `tools/check_gcp_tls_admission.py` stops admission if either is missing; see `docs/runbooks/gcp-tls-cache-cutover.md`. Every release waits for this owner's part |
| Before shadow | assign and complete [stage 2b's prerequisites](#2b-shadow), including the compiled reporting bucket, create-only pool grant, retention and access checks after release grant and prune, retained archive and holds, lifecycle export, delivery, source and archive retention, completeness, and process-restart coverage evidence (or measured launcher proof), collector grants and signing trust, the stand-in service and its access controls, the test workspace and its key, and the run's deployment |
| Before `held` | the bucket's deletion age from 30 to 45 days |
| Before `held` | the two confirmations at the control plane |
| Before `held` | resolve lost-key charge identification and settlement under stage 2b's reporting constraints (`batch.key_lost` never leaves an instance) |
| Before the first sealed batches (3c) | a yes for each paid run on the probe workspace |
| From 3c on, when charged but undelivered work is established | giving back its charge (step 3, "The hard end"). It should be rare; the evidence and settlement gap in 3c must be resolved first, since its log line never leaves the instance |
| At 2d | withdrawing the cloud key's grant from the gateway |
| Before 5a (step 5 reader) | settle all six open media decisions of step 5, including the storage hold (its unit, its quota, its price if any) |
| Any time | the decisions at the ends of the step documents and the decisions for stage 2b. The owner can change each until its part is built |

## When something goes wrong

| What | In `dark` | In `shadow` | In `held` and after |
| --- | --- | --- | --- |
| Every holder stops and no acceptable answer remains for a surviving boot with its hand-off key and remembered request; the epoch is gone | Nothing depends on it. New instances make a new epoch. The stage's count of clean releases starts again | The same, and the internal `would_give_up` check shows what `held` would have lost, once 2b's safe reporting exists | Jobs under that epoch are given up once the loss is established. Customers submit them again. Finished answers of sealed jobs stay fetchable. Find out why two holders outside the cohort were not enough, before the next release |
| Hand-off is refused everywhere (a list the holders do not accept, a token rule that production does not meet) | Fix forward; each instance keeps what it has | Fix forward | The deploy gate refuses to replace holders. Do not go around it: fix the cause and release again |
| The custody list expires | Holders keep their keys and hand out none. Issue a list (its workflow, by hand if the schedule failed) | The same | The same, and no new sealed batch can be submitted until a list is issued, because clients cannot verify a key |
| An instance holds an epoch and cannot write its mark | Not applicable | It counts `self_stopped` | It stops itself after 30 minutes; if every holder is in that state for two hours, their jobs are given up. A failing storage prefix shows as jobs that stand still: look at the marks first |
| A release has to be taken back | The image before it | The image before it | The current image with one switch moved; never below the floor of "How far back" |
| A check beside a job fails | Not applicable | The internal `side_failed` condition, reported safely under 2b: a defect or a changed object. It fails a load run it falls in. In a run or in production, `held` waits until it is investigated and its cause found or recorded as unexplained (2b, "Production facts") | A read answers `500 batch_state_invalid`; workers pass the job over and never give it up for that. A person investigates; the internal log is unavailable |
| Deleting removes or refuses what it should not (from 3b) | Not applicable | Not applicable | The current image with delete `off`. Markers that exist are still honoured; what was removed does not come back |
| Format 3 storage misbehaves, and new jobs must not use it | Not applicable | Not applicable: no job is in format 3 | Before 2d: the current image with storage `shadow`, create `off` first. From 2d: storage `closed`, which stops every new batch until a fix is released |

A release that failed is followed by a new one from a fix. It is not run
again as it was.

## Status

As of 2026-12-17. The pull requests and release log are the record.

| Stage | State |
| --- | --- |
| Designs | Steps 1 to 5, this plan and the load test are merged. The step 3 and 4 byte rules and their vectors are merged. Further step 4 vector sets are in review. |
| 1a | Complete. Two releases preserved the epochs and later releases did too. Custody remains in `dark`. A real epoch rotation was seen on 2026-12-17: afterwards every instance proved the earlier epoch and the new one. |
| 1b | The release reports custody at each boundary. The admission wait reports only. |
| 1c | The proof route, drain state, reporting gate, and release-boundary checks (`continuity-before` and `continuity-after`) are in place. Individual replacements remain advisory in the active workflow. The authority design is not pursued: [the first launch](sealed-batches-first-launch.md#the-release-interlock) replaces it with one rule in the gateway and blocking checks in the release, which remain to be built. The offline interlock and boot-hold modules stay offline. |
| 2a | Complete. All pieces are merged and image 1 or later runs everywhere. Storage remains `off`. The tagged store acceptance test is written and has yet to run. |
| 2b | The side fields, facts word, signed hourly and closing snapshots and create-only reporting client are merged. So are paced managed progress and the load tools (stub, driver, verifier, controller and helper). The stand-in adapter, control-plane test workspace, collector and decision tool, infrastructure and rehearsals remain. |
| 2b, 2c, 2d | Deferred to a later program by [the first launch](sealed-batches-first-launch.md): sealed creates do not wait for them, and the storage switch stays `off`. What is merged for them stays merged. |
| 3 | The formats package and vectors are merged. The gateway's side remains to be built, in the order the first launch gives. |
| 4 | Sealed batch client code is merged in the Python, Go and JavaScript SDK repositories. No package with it is released. |
