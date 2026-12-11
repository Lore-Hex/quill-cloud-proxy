# Sealed batches: the stage 2b load test

This is a design for work to build. It is not a run record or a capacity
claim. It implements [stage 2b](sealed-batches-rollout.md#2b-shadow) and
[Shadow](sealed-batches.md#shadow). Those documents own the shadow rules.
The owner must accept the decisions below before a qualifying run.

Run managed and Pool text batches against the real production store, using
a stand-in provider. Run fresh boots of the exact digest that runs in
production in `shadow`. Hold the approved rate, in logical requests per
minute, for at least 60 consecutive minutes. Keep the target, duration,
job and request counts by kind, forced cases, and signed shadow evidence
in a restricted record. One passing run ends stage 2b: its fresh boots
supply all twelve operation/kind cells and the zero conditions. There is
no multi-day production window. `held` ships the batch and custody code
of the last passing run, changed only in the storage switch's value, and
every participating boot of that run must have started after the sample
that first reported each disqualifying fact that needs a run. The rollout plan defines that code
as a comparison between release commits, and which facts need a run
([stage 2b, "Production facts" and "The code `held`
ships"](sealed-batches-rollout.md#2b-shadow)). So a later release in
`shadow` that changes that code needs a new passing run before `held` can
ship it; other releases need none. A test build cannot stand in for the
digest.

The recommended deployment is the production fleet, right after a release
of the exact digest: that release replaces every instance inside the run
and gives the run its fresh boots. It needs one addition to the production
image, in that digest or an earlier one: a fixed stand-in provider adapter
that only the authenticated test workspace can use (L3). It does not exist
today. It ships normally. The harness then runs the released bytes
unchanged. An older digest without it is blocked, not repairable by a
launch setting; release an eligible one. A temporary instance group of the
exact image is the documented alternative. It also needs separation of
test batch scheduling from ordinary batch scheduling (L2), released before
its eligible digest.

## Where it runs

The bucket, key service and workload identity provider are compiled in
[batch_config_gcp.go](../../enclave-go/cmd/enclave/batch_config_gcp.go).
Custody uses that bucket and the production token policy in
[sealed_custody_gcp.go](../../enclave-go/cmd/enclave/sealed_custody_gcp.go)
and [cstoken.go](../../enclave-go/internal/custody/cstoken/cstoken.go).
Changing projects or identities would change what can participate. A
separate project is useful for component tests but cannot host this run.

| Choice | What it touches and can reach | Cost and cleanup |
| --- | --- | --- |
| Load through the production fleet, right after a release of the exact digest (recommended) | Production custody, epochs, holder marks, batch bucket, wrapping key, control plane, TLS resources and billing paths, plus shared serving connections, CPU, memory and worker slots. Test load can delay customer requests and jobs directly. Every serving boot can claim test jobs. Reused serving boots cannot supply fresh-boot load coverage, so the release's rollout replaces every one of them inside the run, before any test job is submitted. | No dedicated instances, but capacity headroom for the load and a hold on other planned releases remain. Any release, rollback, region drain or recovery, or group change that customers need still goes ahead at any time; it fails the run and ends the hold. Autoscalers stay in their steady scale-out-only mode. Stop the driver, finish test jobs, reconcile billing and restore approved capacity. Do not delete serving groups. The forced stop drains one serving VM first. |
| Temporary group, exact production image, production project, no serving backend membership (alternative) | Production custody, epochs, holder marks, batch bucket, wrapping key, control plane, TLS resources and billing paths. No customer ingress through the balancer. Without the scheduling boundary (L2), these workers can claim customer jobs and serving workers can claim test jobs. | Extra instances, stub, driver, network, store, key-service and control-plane work. Bound group size. Drain and close every boot, preserve epochs elsewhere, delete the group and its temporary resources. Keep evidence and retained objects. |

**Owner decision L1, revised:** run the load through the production fleet,
right after a release of the exact digest. Approve that release and the
run window, the regions and each group's size at the start, the driver's
network path and the spend ceiling. The earlier recommendation, a
temporary group, mainly kept synthetic jobs out of production coverage
and protected serving capacity. With no production window, the first
reason is gone. The driver's bounds and stop thresholds cover the
second, and the owner accepts that the run shares the serving fleet with
customer work. The temporary group stays the
documented alternative, and the owner may still choose it.

- **Fresh boots from the release.** The run opens on the UTC hour mark
  before the release begins replacing instances, with enough margin that
  lifecycle uncertainty places every new boot's start wholly inside the
  run. The rollout is the run's opening phase. Admission, including the
  TLS grants and the custody-list check, may finish before the mark. That
  release should follow an earlier release in `shadow`, so the boots it
  replaces are already in `shadow`, and come well after the release that
  turned `shadow` on (the rollout plan, 2b).
- **No test work until the fleet is fresh.** The driver submits nothing
  until the lifecycle ledger and a full inventory show every boot of the
  earlier digest deleted, and every live gateway boot in the production
  project a boot of the exact digest that started inside the run. The
  participating boots are every gateway boot in the production project
  alive at any time from the driver's first create request, accepted or
  not, to the run's end. The ledger must show, allowing for its own
  uncertainty and the driver's clock margin, the last boot of any other
  digest deleted before that request. Participating boots count from
  their start: their customer work counts toward the zero conditions too.
  Boots of the earlier digest, and boots that start after the run's end,
  do not participate: they are recorded in the ledger but need no closure
  for the run, and their facts are production facts.
- **A hold that yields to customers.** Hold other planned releases from
  the run's start until its closing samples are in. Any release, rollback,
  region drain or recovery (`tools/recover-gcp-region.sh`), or group change
  that customers need may still be made at any time; it fails the run and
  ends the hold. Leave each group's autoscaler, where one exists, in the
  steady scale-out-only mode that the release workflow resumes after
  promotion (`tools/gcp-mig-autoscaler.sh`). A boot it adds before the
  run's end is a fresh boot of the exact digest inside the run and
  participates; one it adds later does not. The harness never limits or
  stops the autoscaler: its own policy bounds what it adds, and their cost
  counts toward the spend ceiling, whose limit stops new submissions.
  Nothing scales in during the run.
- **Boots the platform replaces.** The groups have no autohealing
  (`tools/deploy-gcp-mig.sh` clears it). Two replacements can still
  happen: a VM that host maintenance terminates (the template's
  `--maintenance-policy=TERMINATE`) comes back as a new boot, and the
  launcher restarts a workload that exits (`tee-restart-policy=Always`).
  Each new boot is a fresh boot of the exact digest, recorded like the
  rest. A participating boot replaced before its closing sample usually
  leaves neither closed facts nor a sample after the end, so such an
  event usually fails the run.
- **Customers.** The driver's bounds and stop thresholds (L6, L7) protect
  the customers who share the fleet: new submissions stop at the
  owner-approved serving and control-plane latency and error thresholds.
  The stand-in provider (L3) and zero prices (L4) stay required. No test
  request reaches a real provider, and no customer request reaches the
  stand-in.
- **The driver's path.** Load goes to the ordinary public name through the
  serving balancer. Where a case needs one particular boot, the driver
  reaches that instance's address while retaining the production TLS name,
  certificate checks and attestation checks. Do not disable TLS
  verification to reach an address directly. Prove this path in
  rehearsal.
- **The forced stop** is done on one production VM after draining it: out
  of the serving backend and DNS, so no customer request is in flight on
  it or sent to it, then into the custody drain state, with the
  possession gate showing that two VMs outside it hold every epoch it
  holds. Then the ordinary orderly stop ("Stop during a job, then
  recover"). The group replaces it with a fresh boot inside the run. The
  DNS reconciler publishes every running, attested VM with the
  `quill-enclave` tag (`tools/reconcile-enclave-dns.py`), so leaving the
  balancer alone is not enough, and no procedure takes one VM out of both
  today. Build and rehearse one (piece 5), or drain the VM's whole region
  as a release drains a cohort; the owner approves which. That planned
  drain is part of the run and does not fail it. Lift it as soon as the
  stopped VM's closure is archived, or when the stop is called off: a
  one-VM drain ends with that VM once it is stopped, and is lifted
  otherwise; a region drain, set as an operator drain
  (`tools/reconcile-enclave-dns.py --set-drain-region <region>`), is
  cleared at once with `--clear-drain-region <region>`, both under the
  release workflow's `QUILL_API_HOST` and `QUILL_DNS_ZONE`, and recorded
  with the run. `tools/cleanup-enclave-rollout-drains.sh` clears only drains a
  rollout recorded, so it never clears this one. Leaving the serving
  backend and DNS does not stop the VM's batch workers: they still hold,
  and can still claim, customer jobs in the shared active prefix. The
  orderly stop cancels their dispatch, so those customer items are
  interrupted and retried on other VMs, as when a release replaces a VM.
  The owner accepts this as an ordinary one-VM replacement.

**What each choice still needs.**

- *The production fleet:* an eligible release timed to the run, its digest
  carrying L3's adapter and the closed-exit lifecycle, after an earlier
  release in `shadow`; a hold on other planned releases for the run's
  hours, which yields to any change customers need; headroom in the
  serving groups for the approved rate ("What scale means today"); a
  rehearsed drain of one VM from the balancer and DNS before the forced
  stop, or of its region; a way to bind the stop case's job to one
  VM without sole worker eligibility ("Stop during a job, then recover");
  the stub's ingress allowlist refreshed to the run's boots; and, from
  L2's list, only the test-workspace classification, the run binding and
  their stop tests, which move to L4. A repeat run needs fresh boots
  again, so it waits for the next eligible release. It needs no group
  template, direct ingress rules, cohort policy or teardown.
- *A temporary group:* L2, released before the eligible digest; its
  participating boots are those assigned synthetic batch work under L2.
  Approval of its project, regions, machine type, fixed maximum size,
  launch template, network access, run window and spend ceiling. The same
  measured identity and launch policy as production, including disabled
  workload log forwarding. No public DNS or serving backend registration.
  The driver reaches instance addresses through a restricted network path,
  under the same TLS and attestation rules as above. Teardown under the
  custody gate. In return it reduces direct serving contention, gives
  fresh boots and controlled stops without a release, and gives the stop
  case a sole eligible worker.

Neither choice isolates custody, cloud quotas or the control plane. The
run's boots join the real epoch hand-off, import and hold real epochs, and
may create epochs under the ordinary custody rules. In `shadow` they also
write holder and clock marks. The design's shadow tasks apply to them;
[held_marks.go](../../enclave-go/internal/batch/held_marks.go) writes
every five minutes and makes old marks eligible for removal after 24
hours. Never delete custody objects or shared holder prefixes as test
cleanup. Before removing a VM or a cohort, use the custody drain and
possession gate to prove that two surviving instances outside it hold
every epoch it holds. Retain the before and after inventories. Include
every run boot in fleet inventory, temporary boots too, even though they
are outside the usual groups.

### The scheduling boundary

Today [service.go](../../enclave-go/internal/batch/service.go),
`runAvailable`, scans a fixed active prefix. Pool's
[auction_worker.go](../../enclave-go/internal/batch/auction_worker.go)
combines store scans with control-plane ready orders. There is no test
workspace filter or instance-group boundary. A firewall on incoming traffic
does not change this. Merely adding instances is not an isolated test.

**Owner decision L2, revised:** build the permanent, narrow scheduling
boundary below only for a temporary group. The recommended production-fleet
run does not need it:

- *Fresh boots.* After the release, every boot that can claim a test job
  is a fresh boot of the exact digest, because the driver waits for the
  last earlier boot to go (L1). A boundary adds nothing there. With a
  temporary group it is what keeps test jobs off reused serving boots,
  which cannot supply coverage, and customer jobs off the temporary boots.
- *A clean record.* The boundary mainly kept synthetic jobs from counting
  as production coverage. With no production window there is no
  production coverage to keep apart. The harness's job and request totals
  come from its own schedule and markers, never from facts. The facts
  cannot tell whether a customer job or a test job set a bit, and the
  decision does not need to: customer work on a participating boot adds
  only real in-run successes of the same digest, or failures that fail
  the run.
- *Customers.* In the production fleet the load runs on serving boots by
  design. The driver's bounds, stop thresholds, stand-in-only route and
  zero prices protect customers; a boundary would not.

Three parts of the list below stay needed without it and move to L4: the
authenticated test-workspace classification at key validation, accepted
by every boot instead of only synthetic ones; the binding of the test key
to one run with a hard expiry; and the stop tests that include cached
authorization and already-issued grants. The stop case loses sole worker
eligibility and binds its job to one VM by evidence instead. If rehearsal
shows that this evidence cannot attribute the job, the production fleet
cannot run the stop case. It then needs a temporary group with this
boundary, or another reviewed selection mechanism; either must be
released before a run can use it, and the owner decides L1 and L2 again.

With a temporary group, approve a permanent, narrow scheduling boundary in
the gateway and control plane before an eligible digest is released:

- Keep the real bucket and store implementation. Add two fixed batch
  namespaces: the existing namespace and a synthetic namespace outside
  its scan prefixes. Use the same job, artifact, lease, shadow and finishing
  code for both. Select names through one namespace value; do not clone
  the worker implementation. No arbitrary bucket, prefix or URL input.
- At authenticated bootstrap, the control plane assigns a boot either
  ordinary or synthetic batch service. Bind the assignment to verified
  project, VM identity, boot and digest, and to an owner-approved cohort
  inventory. Freeze it for the boot. A missing or invalid assignment admits
  no batch work. An existing production VM must never acquire synthetic
  work from a request header, model name or launch environment variable.
  Custody continues independently and unchanged.
- Key validation returns an authenticated test-workspace classification.
  A synthetic boot accepts only that class; an ordinary boot refuses it
  for this harness. Check before create, read and order registration.
  Bind Pool orders to the same namespace at registration. Ready, claim,
  status, renew, settle and cancel enforce it; a ready-order response cannot
  lead a worker to a job in the other namespace. Recovery inherits the
  stored namespace, never an operator-supplied object path.
- Bind the synthetic assignment and test key to one run with a hard expiry.
  New runs cannot resume an earlier run's jobs. Scope ready orders and
  dispatch eligibility to that run, even though the synthetic storage
  prefix is fixed. Keep settlement and cleanup possible after dispatch
  expires. The stop tests are in L4.
- Use actual physical object names in every MAC and additional-data
  binding that requires them. Apply the same name limits, manifests,
  schemas, generation conditions and shadow checks. Keep shared custody
  and holder objects at their existing names. Job cleanup and search tasks
  must respect the namespace too.
- Test cross-namespace create, get, scan, ready order, recovery and cleanup
  refusals, including stale assignments and wrong-workspace keys. Exercise
  both namespaces with the same format vectors and worker tests. Roll this
  out everywhere before submitting synthetic jobs.

This is scheduling separation, not a new storage permission boundary.
The image and its production identity still have broad batch-bucket access
and hold production epochs. The owner accepts that authority under L2.
In either deployment, the driver and stub receive no customer data. Their
credentials grant no ordinary batch reads. The helper described below can
access only named synthetic records. A test prefix still exercises the
real store, but does not measure contention on customer job objects;
record this limitation. Without the boundary, test jobs share the ordinary
prefixes with customer jobs.

No new operator input goes to the shadow reporter. Its facts stay the same
26 bits. The collector's load policy pins the production project and
service account, the exact digest, the run's boundaries and lifecycle
evidence, and for a temporary group its approved cohort. It labels the
evidence as a load run. Do not omit any production-project boot from the
ledger or hide its failures.

## The stand-in provider

A control-plane catalog entry cannot supply an arbitrary host today.
[provider_egress.go](../../enclave-go/internal/llm/provider_egress.go)
permits compiled hosts, HTTPS on port 443, and public destination addresses.
[multi.go](../../enclave-go/internal/llm/multi.go),
`newBootstrapDirectClients`, accepts only compiled provider specs with a
credential. [providers.go](../../enclave-go/internal/directproviders/providers.go)
defines their endpoints. Pool also requires `CanDispatchPrepaid` to accept
an open grant's provider.

**Owner decision L3:** reserve one owner-controlled DNS name and provider
slug. Ship its fixed HTTPS endpoint, adapter, credential bootstrap and
dispatch tests in the production gateway. Add no runtime endpoint override.
The image must refuse this provider outside authenticated synthetic batch
work, including ordinary direct requests, fallback and grants. Synthetic
batch work is a job created under a key that key validation classifies as
the test workspace's (L4). In the production fleet every serving boot
carries the adapter, so this refusal is what keeps customer work off the
stub. The control plane must enforce the same restriction. Missing
credentials mean refusal, never selection of a real provider. This is a
release prerequisite, not a modification to the digest during a run.

The owner runs the stub on a separately capped service in the production
project. Use a public HTTPS frontend with valid TLS, because the current
provider transport refuses private destination addresses. Restrict ingress
to approved gateway egress addresses and require a dedicated provider
credential. In the production fleet the run's release changes those
addresses: refresh the allowlist to the run's boots before the driver
starts, and again whenever a boot is added or replaced during the run.
Put administration on a separate authenticated interface that only the
harness can reach. Do not grant the stub bucket, key-service, custody or
control-plane credentials. Keep the endpoint and credential valid until
all run jobs and retries have ended.

The first contract is OpenAI-compatible chat completions. It accepts the
ordinary adapter's JSON and streaming requests. It returns fixed synthetic
text, a deterministic result marker, a finish reason, and bounded input
and output token usage. For streams it returns valid chunks, a usage chunk
and a terminal marker. It also supports a normal JSON response. Reject
unknown models and non-synthetic bodies without storing their content.
Fixtures carry a run marker and item sequence in synthetic text; these
are harness data, never customer-derived prompts.

The stub has a versioned, seeded response schedule: delay to first byte,
chunk spacing, total delay, output length, selected HTTP 429/5xx responses,
connection endings and bounded barriers. The normal capacity plateau uses
a declared latency distribution and no deliberate errors. Separate phases
exercise errors and long responses. Barrier release, cancellation and
timeouts are recorded. On timeout a barrier ends; it cannot hold work
forever. Keep an append-only ledger of synthetic markers, attempt numbers,
arrival and answer times, status, bytes and connection cancellation, and
each request's real client address as the stub's own frontend reports it,
never a header the caller can set. It distinguishes retries from new
work. The stub never forwards a request.

**Owner decision L4:** create the test workspace and key, the restricted
model route and Pool allocation rules in the control plane repository.
This document does not implement that repository's changes. Required work:

- Authorize only the owner-created test workspace, with server-side expiry,
  request and outstanding-work caps. Hide the model from customer catalogs,
  and refuse direct selection, aliases, grade routing, fallback, BYOK and
  native batch selection from any other workspace. Hiding alone is not
  authorization. Test with a separate owner-controlled ordinary workspace.
- Route managed items only to the stand-in. For Pool use an existing valid
  grade, `min_privacy: open`, and test-workspace-only matching to open grants
  for the stand-in. This measures Pool storage, claims and settlement, not
  confidential provider transport. The current grade validation is in
  [auction_validate.go](../../enclave-go/internal/batch/auction_validate.go);
  [batch_executor.go](../../enclave-go/cmd/enclave/batch_executor.go),
  `ExecuteGranted`, pins each grant's provider. Do not call a plain stub
  confidential. Confine any spot deadline route to the same stand-in too.
- Give the synthetic route zero prices for input, output, cached tokens,
  request fees and every minimum charge. Pool reservation, grants, spot,
  refunds, settlement, provider payouts and any partner credit must all be
  zero. Preserve ordinary authorization and settlement processing. A
  prepaid balance, later refund or zero usage response is not this rule.
  Demonstrate zero ledger deltas, zero holds and no payouts before scaling,
  then reconcile again after all retries and outbox work end.
- Return an authenticated test-workspace classification at key
  validation, which every boot accepts in the production fleet. Bind the
  test key to one run with a hard expiry, so that a later run cannot
  execute an earlier run's leftover jobs; after expiry their items are
  refused, never sent to a real provider. With a temporary group, also
  implement the boot/namespace contract under L2. Add per-run quota
  enforcement, stopping new authorizations and grants, and continued
  settlement/cancel access during cleanup. Include cached authorization
  and already-issued grants in the stop tests; stopping new creates alone
  does not stop their work. Provide restricted counters and
  ledger receipts for the run. Test that revoking new work cannot reroute it
  to a real provider or prevent existing holds from being released.

Infrastructure still costs money. Zero billing here means no workspace,
customer or provider-account inference charge. L1 funds the cloud costs.

Provider-native batches are excluded from the first qualifying harness.
Record their job and request counts as zero, with that reason. Their
submission allowlist and real service URLs are compiled in
[batch_native_config.go](../../enclave-go/cmd/enclave/batch_native_config.go).
A synthetic model is ineligible for native submission at the control plane
and gateway. Assert that no native files or jobs are made. **Owner decision
L5:** accept managed and Pool coverage with native excluded. Adding native
coverage later needs a reviewed fixed adapter for the stub's file upload,
submit, poll, results, cancel and delete protocol, released to production
first. It cannot use the real native providers for this test.

## Driver, rates and limits

Build a restartable driver in the gateway repository under
`tools/batch-load/`. Run it outside the enclave on capped infrastructure.
It uses only the owner's test key, loaded from a secret service into memory.
No key appears in arguments, artifacts or logs. It calls
`POST /api/beta/batches` and `GET /api/beta/batches/{id}` through the exact
image. Those routes are in [batch.go](../../enclave-go/cmd/enclave/batch.go).
It creates ordinary unsealed requests: stage 2b creates format 2 with shadow
side fields, not step 3 sealed client requests.

Let `R` be logical requests per minute, `f[k]` the fraction for kind `k`,
and `B[k]` its job size. Schedule `R * f[k] / B[k]` creates per minute,
spaced across the minute with a seeded offset. Fractions sum to one.
Count items, not API calls, tokens or provider attempts. For example, a
hypothetical 6,000-item target with equal managed and Pool shares and
100-item jobs requires 30 creates per minute of each kind. This is sizing
arithmetic, not measured capacity. At 100,000 items per minute, that job
size requires 1,000 creates per minute in total.

**Owner decision L6:** approve `R`, kind mix, job-size distribution, request
and response byte sizes, token caps, latency profiles, Pool lifetime and
deadline policy, polling frequency, error allowance, completion deadline,
latency limits and maximum backlog. The manifest is immutable once the run
starts. Use 100-item jobs as an initial sizing case; separately test small
jobs and larger jobs up to the approved size. [validate.go](../../enclave-go/internal/batch/validate.go)
limits a batch to 50,000 requests and requires `endpoint` and `model` before
`requests`; Pool also requires its block before `requests`. A smaller limit
comes first: [main.go](../../enclave-go/cmd/enclave/main.go) sets
`maxRequestBodyBytes` to 10 MiB, enforced on the whole HTTP body before the
batch route runs. At 50,000 items that leaves about 200 bytes per item. The
driver checks the full encoded create body against it. More items in one
job do not increase that job's worker concurrency.

Keep an append-only schedule and accepted-job ledger. Record refused and
ambiguous creates separately. A timed-out create may have made a job:
today `Create` generates a random ID and offers no create idempotency
contract. Do not resubmit it silently. Charge it against the outstanding
budget, and reconcile it only from the test workspace's own records: the
stub ledger's markers, the control plane's receipts and, with L2, the
synthetic namespace. Never read customer records to find it. Fail complete
accounting if it cannot be resolved. Deterministic synthetic item markers
let the driver reconcile the stub ledger with returned results. Restarting
the driver resumes polling and accounting; it does not replay creates.

Use an open arrival schedule. A semaphore bounds outstanding HTTP calls,
jobs and bytes. If a bound prevents a scheduled create, record the missed
arrival and fail that plateau rather than queuing unlimited work or
reporting the achieved lower rate as the target. Poll with jitter and a
global calls-per-second cap. Stream final results to a bounded verifier;
check every expected item once, status, marker, usage and terminal count.

For each minute report scheduled, accepted, first provider arrivals,
provider attempts, unique successful answers, durable completed items and
failed items by kind. Provider arrival is not durable completion. Retain
final API checks and generation/metadata observations of synthetic
checkpoints to reconcile durable totals. Large jobs can finish after the
plateau, so measure checkpoint progress during it and final results after
it. If checkpoint timing cannot be established externally, report bounds
and do not claim an exact completion rate from stub timestamps.

The target passes only with at least 60 consecutive minutes at the declared
accepted item rate, a matching sustained processing rate within the
predeclared tolerance, bounded queue age and no growing backlog across the
plateau. Predeclare minute-level tolerance; do not average a burst and a
long idle period into an hour. Check completion of all accepted work by the
deadline and the error/latency limits too. Keep p50, p95 and p99 for create,
provider response, item completion and job completion, with the sampling
method and clock uncertainty. Track retries, duplicates, HTTP errors,
expired jobs, incomplete result streams and unresolved work separately.

**Owner decision L7:** approve hard maxima for elapsed time, accepted items,
outstanding jobs and bytes, the harness's own instances (driver, stub
and, with a temporary group, the group) and cloud spend, and a stop
threshold for store operations. The serving fleet's size is not the harness's to cap:
in the production fleet its autoscaler stays as L1 says, and the cost of
what it adds counts toward the spend ceiling. Accepted work keeps checkpointing,
renewing, retrying and recovering after new submissions stop, and idle
workers keep scanning, so store operations are not capped by the driver or
the stub: the threshold carries an allowance for detection delay,
outstanding work and cleanup. Set a deadline in both the driver and an
independent controller.
Estimate worst-case operations, retention and cleanup cost before starting;
reserve cleanup capacity within the ceiling. Cloud billing alerts alone
are too late to bound the run. Enforce request quotas at the control plane
and attempt/time caps at the stub even if the driver disappears.

Stop new submissions on any limit, unexpected real-provider route, nonzero
charge, missing evidence, or owner-approved serving/control-plane latency
and error threshold. Stop issuing synthetic grants and authorizations;
allow settlement and cleanup. Drain existing test work within the remaining
budget. A hard stop takes precedence over collecting a passing record. If
it interrupts closure, the run fails. The harness never extends itself or
scales up its own resources beyond the approved manifest; the serving
fleet's autoscaler is not the harness's (L1). The stop controller never
stops serving VMs;
the planned forced stop below is a separate procedure, not its action.
At the work deadline it ends synthetic batch work; the stub's independent
expiry ends remaining responses. With a temporary group it also obtains
closure, and stops VMs only after the custody gate permits it. In the
production fleet the boots keep serving, and their samples after the end
close the run. Retain unfinished records for scoped reconciliation without
allowing another run to execute them. Budget later reconciliation and
retained storage in advance. L7 must also fund a custody reserve and name
the owner escalation if the gate refuses a temporary group's teardown.
Keep the necessary holders running with batch work closed while that
incident is resolved. The driver and provider work still stop on time;
total cloud cost cannot have an unconditional hard bound while epoch
preservation is required during a custody incident. Do not promise both. Record reserve
use and residual holders in the failed run, and permit no new load.

## The run and its forced cases

Finish infrastructure, routing, credentials, evidence collection and
component rehearsals before the recorded start. No rehearsal boot may
participate: dispose of temporary ones; in the production fleet the
release replaces them. The run starts and ends on UTC hour marks. Start
each run boot after the opening boundary (in the production fleet, through
the release, L1) with enough margin that lifecycle uncertainty places the
whole start interval inside it. Record all replacements and recovery boots.
Wait for ordinary custody import, usable epochs and holder permissions;
do not prewarm the participating boots outside the run.

Plan several hours, not a one-hour reservation. One example is an opening
phase for fresh boots and readiness (in the production fleet, the
release's rollout, which can itself take an hour or more; see the rollout
plan's 1b), an hour or more of sustained load, then forced cases and
result reconciliation, followed by an interior hour mark for coverage and
a later ending mark. Actual phase times come from
the manifest. Under Appendix B a sample spans its minute minus five
minutes through the next minute plus five minutes. An ending-boundary
sample is insufficient. Leave time for later samples from survivors, or
close them fully. Samples after the end can close an interval but cannot
earn in-run coverage. If the deadline leaves no valid witness, fail and
repeat with new boots.

Run the following procedures for both managed and Pool. They are separate
from the clean capacity plateau. Keep their item totals separately and in
the run's overall totals. Synthetic events and storage receipts show what
the procedure did; the unchanged signed facts prove the shadow conditions.
Neither replaces the other.

### Stop during a job, then recover

1. Submit one long enough job, with more items than the per-job
   concurrency. Let some items checkpoint, then hold the next responses at
   a bounded stub barrier. Verify an active lease, incomplete counts and a
   live stub request. Bind that work to one boot without adding per-job
   facts to the reporter. With a temporary group, use a phase with one
   eligible synthetic worker boot: sole worker eligibility binds it. In the
   production fleet any fresh boot can claim the job. There the stub
   records the real client address of each request, and the harness
   matches the held requests to one VM in the inventory and lifecycle
   record. Prove in rehearsal that each VM's provider requests leave from
   an address of its own. A Pool job's grants are claimed separately and
   can run on several VMs: the case binds only when all its held requests
   come from one VM, and is repeated otherwise. Other production holders
   remain available for custody.
2. In the production fleet, drain that VM first (L1); the barrier's bound
   must outlast the time the drain takes. Then request the ordinary
   orderly instance stop; in the production fleet it interrupts the VM's
   customer batch work too, as L1 says. The required lifecycle code stops
   admission, cancels dispatch, joins local workers and observations, and
   produces signed `closed=yes` facts while the stored job is unfinished.
   Wait for the collector to verify and archive closure, then lift the
   drain (L1); lift it too if the stop is called off. A health change or custody drain alone does not
   establish closure. Prove the epoch inventory is held outside this
   instance before its removal; if the gate refuses, do not stop it. The
   held requests' connections must end at the stop, and the job's lease
   must not be renewed after it.
3. Start a new boot of the same digest inside the run; in the production
   fleet, the group's replacement and the other fresh boots are already
   there. Verify the recovering boot's lifecycle and attestation. Release
   the stub barrier for subsequent attempts. Let ordinary lease release or
   expiry and scans recover the job. Do not edit its lease to accelerate
   recovery. Allow for the actual job and grant lease durations, polling
   and any retry delay.
4. Check that durable earlier results remain, every pending item reaches its
   expected outcome, counts agree and settlements remain zero. Distinguish
   repeated provider attempts from duplicate kept results; interruption does
   not promise one provider attempt. Collect in-run `ok[recovery,kind]` and
   the other cells from fresh boots. The facts cannot tie that cell to
   this case: it may come from any recovery on a participating boot in
   the run, including a customer job recovered after the release replaced
   its VM. This case's own evidence shows that its job was recovered.

Evidence: barrier arrival/cancel/release receipts, active record generations
and counts before and after stop, cloud lifecycle records, sole-worker
assignment or the client-address match, signed closure, replacement
identity, later lease generations, result reconciliation and dated
recovery witness. If the binding or unfinished state was lost, repeat the
case within budget.

The required closed-exit lifecycle work is not present in today's
[main.go](../../enclave-go/cmd/enclave/main.go) and batch `Start` contract.
Build it as part of “What shadow reports” before releasing the digest.
Prove cancellation can leave stored work unfinished while joining every
local observation. Do not assume a cloud stop waits long enough.

**Owner decision C3:** accept the closed mid-job stop for the qualifying
run if “stopped” was intended to require abrupt loss. Keep a separate
abrupt-loss rehearsal: stop without closure, show later job recovery, and
require the collector to refuse the missing tail. That rehearsal cannot
pass or donate coverage. Run it outside any qualifying run: inside one,
its missing tail is a gap that fails the run. Run it on a VM outside the
serving backend and DNS: one temporary VM of the exact image that DNS
never publishes (it does not carry the `quill-enclave` tag the reconciler
looks for), or a production VM after the same drain as the forced stop,
with the possession gate passed in either case. Without L2 that VM's batch workers can hold customer
jobs, which the loss interrupts more abruptly than the forced stop; they
are recovered after their leases expire. C3 cannot excuse a missing tail
in the qualifying run. If the owner declines this distinction, the
existing fact design cannot establish a passing abrupt-stop run.

### Rewrite under contention

1. Start a synthetic job and pause its next responses at the stub after a
   durable checkpoint. An external helper reads that job's active object
   and generation. Its allowlist contains only the synthetic job created
   for this case. It never receives ordinary-bucket enumeration rights.
   Without L2's synthetic prefix the job's objects sit beside customer
   objects, so grant the helper access by their exact names, once the job
   exists.
2. The helper writes the exact same bytes to the same name with
   `ifGenerationMatch` set to the generation just read. No record fields,
   leases, side fields or MACs are changed. Release responses so the worker
   rewrites progress. Bound the helper to a fixed small number of attempts.
   This competes for the real object's generation. Do not hold a bucket-wide
   fault or change store connectivity for other work.
3. Require a recorded generation conflict between the helper and worker,
   followed by a successful worker rewrite and normal recovery/completion.
   If the helper wins, the old worker's next conditional write must not
   replace the newer generation. If the worker wins, retain the helper's
   precondition refusal and the matching worker generation change. No
   observed conflict means the case was not exercised; retry within budget.
4. Read the final results and retain an in-run `ok[rewrite,kind]` witness.
   A claim race alone or a helper-only write is insufficient. Pair the
   generation trace with checkpoint/count changes showing worker progress.

**Owner decision L8:** approve this narrowly scoped helper and its temporary
read/conditional-write permission. Store receipts retain names, generations,
byte hashes, times and status in the restricted archive, not job bodies.
Prove in rehearsal that restricted cloud storage access evidence plus helper
receipts can attribute the required conflict. If the available evidence
cannot do that, this procedure is blocked pending a reviewed observation
method; do not infer it from a successful job. These receipts add nothing
to the production fact payload. [gcs.go](../../enclave-go/internal/batch/gcs.go)
maps conditional writes to generation matches and precondition failures;
`jobLease.update` and `auctionJobLease.update` treat a stale write as loss
of the lease. Byte-identical writes preserve name-bound side checks.

### Finishing

1. Submit a finite managed job and a finite Pool job. Delay the final item
   at the stub. Confirm they are active and not complete, then release it.
2. Require a terminal record, removal of the corresponding active record,
   and a complete streamed API result with exactly the expected item set.
   For Pool also require closed grants, final kept results and no remaining
   reservation. A terminal status alone does not prove those steps.
3. Fetch the results again through another fresh run boot. Compare counts,
   markers and result hashes. Collect in-run `ok[finishing,kind]` and
   `ok[read,kind]` witnesses. Save the final store generations and zero
   billing reconciliation.

This covers the managed `finishTerminal` in `service.go` and Pool's
`finishAuctionBatch` / `moveFinishedAuctionJob` in `auction_worker.go`.
Pool writes terminal state, copies to the finished name and deletes the
active generation. The shadow implementation must make the side field for
the destination name. Add deadline/cancel and spot finishing as separately
counted cases if L6 includes them; do not silently mix them into normal
completion statistics.

## What scale means today

These are source constraints, not measured capacities. Re-read them at the
release commit and include that commit and changed constants in the record.
Today's storage switch is still `off` in
[sealed_storage_config.go](../../enclave-go/cmd/enclave/sealed_storage_config.go).
The final shadow wiring and reporting add work that must be measured.

| Bound in the current gateway | Consequence and measurement |
| --- | --- |
| `service.go`: default concurrency 8, job workers 2; production `main.go` leaves both at defaults. Pool has its own two-job worker pool using the same job-worker setting. Each active grant or spot run uses up to 8 item workers. | Up to 16 managed item executions and separately up to 16 Pool item executions per instance under these paths; not one global limit of 16. Measure occupancy, CPU, memory and waiting for checkpoints. Both pools compete for the same resources. |
| Managed `runAvailable` lists up to 1,000 active entries per page, checks leases and waits for that page's work before the next pass. Default poll is 5 seconds; job leases are 2 minutes with renewal every third of the lease. | Many instances scan the same namespace and compete for claims. Measure scan calls, unsuccessful claims, queue age and page delay as instance and job counts grow. Adding instances can increase store work faster than useful progress. |
| Managed `storeItemCheckpoint` and `storeItemStateCheckpoint` in [native_service.go](../../enclave-go/internal/batch/native_service.go), then `process` in `service.go`: two create-only artifact writes and one serialized active-record rewrite per completed item. | Baseline about 3 writes per item, before create, manifests, reads, claim/renewal, shadow work, retries and finishing. Each active object is a serialized hot spot. Measure write latency and throttling; eight provider workers do not give eight concurrent progress writes. |
| Cloud Storage documents a limit of one write per second to the same object name; faster writes can get throttling answers (HTTP 429). Managed `process` rewrites the active record after every completed item, one at a time and unpaced. `gcs.go` does not retry a throttling answer, so a throttled rewrite ends the pass with an error. The same worker can claim the job again on a later scan before its lease expires; another worker waits for expiry. Claims, the first rewrite of a pass, restored counts, heartbeats and finishing write the same object. Pool already spaces its progress writes `auctionJobWriteGap` (one second) apart and combines completions. | One managed job can complete about 60 items a minute before its rewrites risk throttling, whatever its worker count. With two job workers, that is about 120 managed items a minute per instance from this bound alone. Measure throttling answers, failed passes, reclaims by the same worker and takeovers after expiry, per job at each step. |
| Pool `storeAuctionItemCheckpoint` writes a result and a state per attempt kept on disk. `auctionJobLease.pace` sets a one-second gap between progress writes and combines ready completions. Spot `stillOwned` lists the active name before each dispatch. | About 2 artifact writes per checkpointed attempt, plus grouped progress and grant writes. Spot adds roughly one ownership list per attempt. Discarded or repeated runs cost operations too. Measure group size, progress wait, renewals, kept versus discarded work, and actual operations per useful result. |
| Pool defaults in `auction_service.go`: live ready poll 15 seconds, quiet poll and store scan 60 seconds; grant lease 600 seconds, renewal 200 seconds. `auction_worker.go` bounds ready retrieval at 500 and claim batches at 100. | Measure ready/claim pagination, time to first grant, grant size, renewals, settlement and order completion. These settings are not request-per-minute guarantees. |
| `service.go` create/get call key validation; [client.go](../../enclave-go/internal/trustedrouter/client.go) `ValidateKeyInfo` calls `/internal/gateway/validate`. Managed items run through ordinary authorize/settle/refund handling via `batch_executor.go`. | Creates and status polling add control-plane calls. Synchronous managed success normally requires authorize and settle per item; async settlement, caches, retries and refunds alter wire counts. Measure actual endpoint calls, queueing and outbox drain for the selected production mode. |
| Pool `ExecuteGranted` uses the pinned grant and records settlement locally, with no ordinary per-item control-plane calls. Orders, ready, claim, renew, overload, aggregate settle and cancel remain; spot uses the ordinary execution path. | Large grants amortize control-plane work. Small grants, errors and spot fallback can erase that gain. Record the grant distribution and calls per completed item. Zero-price routes still exercise these calls. |
| [crypto.go](../../enclave-go/internal/batch/crypto.go) caches data keys for one hour with 256 entries. The gateway's GCS client caps an object at 256 MiB (`maxGCSObjectSize` in `gcs.go`); managed plaintext leaves space for encoding. `batch.go` streams result checkpoints, but create/input processing holds request data in memory. | Key-service work is not one call per item on a warm job. Measure cold jobs, eviction, recovery unwraps, memory by job size, output bytes and result-read cost. Include shadow manifest and side-field CPU/storage overhead. |
| Provider transport, request timeouts, retries and concurrency; stub service and network caps | Vary first-byte and total latency, output size and error rate. Measure provider attempts per useful result and stub saturation. A stub result cannot establish a real provider's quotas, model throughput or confidential transport capacity. |

For a rough concurrency calculation, let `L` be mean seconds occupying an
item slot, including its checkpoint work. Managed needs at least
`R * L / 60` concurrent slots, or `ceil(R * L / (60 * 16))` fully occupied
instances before other limits and headroom. At a hypothetical one-second
slot time, 100,000 requests per minute needs at least 1,667 slots, about
105 managed instances. A ten-second slot time needs about ten times the
slots. These are lower-bound arithmetic, not a recommendation to provision
that fleet.

Compare that with the per-object write limit. Per instance, the slots
give about `960 / L` managed items a minute and the write limit about 120,
so the write limit binds first when items hold their slots for less than
about eight seconds. Then holding `R` managed items a minute needs at least
`R / 60` managed jobs in progress at once, and `ceil(R / 120)` instances.
At 100,000 with one-second items that is about 1,667 jobs and 834
instances, eight times the slot estimate; at a few thousand a minute it is
already tens of instances. With slower items the slot estimate is the
larger. Both are estimates before the other writes of the record, overhead
and headroom. Pool's paced writes do not have this bound in the same form;
measure Pool separately.

At 100,000 successful managed items per minute, the baseline three writes
alone imply about 300,000 writes per minute, or 5,000 per second, before
all other operations. An hour creates at least six million logical items
and twelve million item artifacts at two per item. A synchronous two-call
managed billing path would add about 200,000 control-plane calls per minute
before creates, reads and retries. Estimate bytes and retention cost from
the declared object sizes, then measure the actual multipliers. Pool has
different multipliers; do not reuse the managed estimate for it.

Start with a small functional run, then stepped capacity experiments in
the thousands. Compare managed-only, Pool-only and the approved mix at
fixed latency and sizes. Increase instances only while useful throughput
rises and shared service thresholds hold. Then vary latency, job size and
grant size. Rehearse stopping before a higher step. A 100,000 target needs
explicit L1/L6/L7 approval after lower steps establish store, key-service,
control-plane, network and stub headroom. Provider limits for actual models
need separate evidence. If progress writes, scans or polling bind first,
design and review batching, scheduling or concurrency changes, release
them, and test the new production digest. Never tune a special test image
and attribute its result to production.

The managed progress bound above is known from the source, so its change
need not wait for a measurement: pace managed progress rewrites to at most
one a second per job, combining completions as Pool does, and retry a
throttling answer with backoff instead of ending the pass. Item results and
states are already durable in their own create-only objects, so a combined
rewrite loses no result. Healthy pacing adds at most one second before a
write is attempted; the counts a reader sees can lag longer, by the store's
latency, retries and recovery. A pass that ends after results are durable
but before the combined rewrite leaves the counts stale until recovery
rebuilds them from the item states. Retries are bounded, stop with the
context, keep the lease's generation condition and end inside the lease.
This is piece 3a below. It also helps today's managed jobs with short
requests, which can meet the same limit in production.

## Record, decision and cleanup

**Owner decision L9:** use the restricted collector archive specified by
“What shadow reports”, separate from both the batch and reporting buckets.
Lock retention for at least 45 days and keep owner-managed holds through
the `held` decision if later. Restrict reads to collector, release and
review roles. The harness appends under unique run names; it cannot replace
evidence, delete retained objects or release holds. Keep secrets out of
all records. This public document contains no run figures or identifiers.

The record has a version and content hashes, covered by the collector's
signed index. It contains:

- Exact image digest, release commit, proof it runs in production in
  shadow (in the production fleet, the release that started the run's
  boots), unchanged launch/image checks, harness and stub versions, seeds,
  approved manifest and owner decisions C1/C2/P1/C3 and L1–L9.
- UTC run and phase boundaries, target value and `requests/minute` unit,
  duration held, job sizes, payload/response sizes, latency/error profiles,
  instance inventory and, with L2, boot assignments. Keep numerical targets
  private.
- Job and logical-request totals by managed, Pool and native, including
  scheduled, accepted, refused, ambiguous, completed, failed, expired and
  unresolved work. Keep attempts and forced-case totals separate. Include
  minute series, latency summaries, queue bounds, stop triggers, real-store
  receipts, route-only-to-stub checks, zero-charge ledger reconciliation
  and infrastructure cost/operation measurements.
- Every forced procedure's evidence and outcome. Store only synthetic job
  references and hashes needed for reconciliation. Store no API/provider
  credentials, customer material or copied workload logs.
- Verified signed facts, lifecycle source records and completeness checks,
  attestation verification material, first-receipt evidence, closure and
  custody inventory. For each of the twelve operation/kind cells: digest,
  boot, lifecycle start interval, signed `seen=yes`/`ok=yes` witness, full
  sample interval and verification result. The decision builds the
  twelve-cell matrix from these alone; the run must supply all twelve. A
  matrix refers to evidence; it is not evidence by itself.
- Cleanup receipts, residual objects and their expiry, final control-plane
  state, retained-resource cost and the signed pass/fail decision.

The decision tool first requires accepted C1/C2/P1, C3 if applicable, and
the reviewed reporting and lifecycle prerequisites. Missing boot inventory,
clock evidence, closure or delivery completeness fails the entire run.
In the production fleet it takes the participating boots from the
lifecycle ledger: every gateway boot in the production project alive at
any time from the driver's first create request to the run's end. It
requires every one of them to be a fresh boot of the exact digest, and
the last boot of any other digest to have been deleted before that
request, allowing for the ledger's uncertainty and the driver's clock
margin. An ended participating boot needs closed facts. A boot of an
earlier digest, or one that starts after the run's end, needs none for
the run; it is recorded in the ledger, and its facts are production
facts. Survivors need evidence closing the run interval under the
existing clock rule. A disqualifying fact fails; later
success never removes it. Reused boots, boundary-straddling witnesses and
first successes after the end supply no coverage. Test all those refusals
in the offline decision tool.

Stage 2b ends on one passing record: a run of the exact digest that runs
in production in `shadow`, with all twelve cells and the zero conditions
from its fresh boots. There is no production window. Facts from
production boots outside the run do not enter the decision; `held` waits
until a disqualifying one is investigated and its cause found or recorded
as unexplained (stage 2b, "Production facts"). A run with a nonzero
condition fails, and the fact that failed it takes the same route.
`held` then ships the code of the last passing run, whose boots all
started after the sample that first reported each fact that needs a run
(stage 2b, "The code `held` ships"). Publish only an approved pass/fail summary, digest and coverage
description; keep run rates, counts and infrastructure identifiers
restricted.

Cleanup is a recorded phase, also on failure. Stop creates first. Let
accepted work finish or expire, cancel Pool orders through the owner
control-plane operation, reconcile grants, refunds and outbox work, and
check no future dispatch remains. The current batch API has no general
DELETE or cancel route; do not invent one in the driver. Keep the test key
and stub usable for reconciliation, then revoke them and disable the
synthetic route and, with L2, new assignments. With a temporary group,
stop the group from recreating VMs before its final removal, so it cannot
create an unrecorded boot, close workers and preserve epochs using the gate, then
delete the group, template, addresses and firewall rules. In the
production fleet, restore the approved capacity and end the hold on other
releases once the run's closing samples are in. In both, remove helper
grants and driver/stub compute.

With L2, use a scoped janitor only after all workers and orders are
settled. It deletes objects on the manifest's synthetic allowlist, in the
synthetic namespace, with generation conditions, respecting bucket
retention and holds. Without L2, run no janitor: test objects sit in the
prefixes customer jobs share, and finding all of a job's objects would
take a list right over customer objects. The bucket lifecycle removes
them; record the jobs from the accepted-job ledger, their expiry and their
storage cost. Failed and ambiguous creates need reconciliation too. Record
anything that must wait for the bucket lifecycle and its cost. Do not
lower the shared bucket's retention or delete custody, holder, reporting
or archive prefixes. Owner-managed
evidence holds are released only after the decision and retention floor.
Verify the serving fleet, shared custody inventory and control-plane
health after cleanup. Stop funding new work even if evidence is incomplete;
preserve the failed record and unresolved cleanup list.

## Pieces to build and review, in order

| Piece and repository | Reviewable result and prerequisite |
| --- | --- |
| 1. Owner plan; gateway design and infrastructure configuration | Accept C1/C2/P1 and C3 as needed; L1–L9. Pin budgets, thresholds, scope, retention, the run's release and each group's starting size, and with a temporary group its cohort identity. Validate lifecycle delivery and restart coverage. No run starts on an unproved source. |
| 2. Control-plane contract; owner's control plane repository | Test workspace/key and its authenticated classification, run binding and expiry, restricted stand-in model and Pool matching, all-zero billing, quotas, stop/reconcile operations and audit receipts; with a temporary group, also attested boot assignment and namespace enforcement (L2). Contract tests prove refusals for ordinary work and, with L2, for stale or wrong assignments. |
| 3. Image prerequisites; gateway repository | Fixed provider spec and bootstrap credential, dispatch guards that refuse the stand-in outside the authenticated test workspace, and the shadow checks/reporting/closed lifecycle already required by stage 2b; with a temporary group, also shared namespace selection in batch paths and physical-name binding tests (L2). Unit and store acceptance tests cover races, recovery and shutdown, and both namespaces with L2. No load-only image flag. |
| 3a. Paced managed progress; gateway repository | Every write of a managed job's record by its lease at least one second after the previous one, combining completions; throttling answers retried with a bounded, cancellation-aware backoff under the same generation condition. Tests: a job with many fast items keeps one rewrite a second and its final counts are exact; a throttled rewrite does not end the pass; a pass that ends after results are durable but before the combined rewrite recovers exact counts. Ships before capacity steps above the per-object bound, in an eligible digest. |
| 4. Stub and driver; gateway `tools/batch-load/` | Versioned configuration schema, seeded fixtures, stub barriers/errors, a stub ledger with each request's real client address, paced driver, durable accounting, streamed result verifier, bounded helper, independent stop controller and cleanup. Local contract tests cover accounting after timeout/restart and refusal when limits are reached. |
| 5. Infrastructure; owner's gateway deployment configuration and cloud resources | Stub DNS/TLS/credential and an ingress allowlist that follows the run's boots, driver identity and secret access, the driver's path to one chosen instance, a drain of one VM from the balancer and DNS (or the choice of a region drain instead), collector/archive grants and scoped helper; with a temporary group, also its template, real-store grants and restricted direct ingress. Demonstrate stand-in-only routing, zero billing, clock/lifecycle evidence, storage conflict attribution and the stop case's binding to one VM at small scale. Rehearsal evidence is not qualifying coverage. |
| 6. Release; gateway pipeline plus owner's control-plane deployment | Deploy compatible control-plane support and image prerequisites. The exact eligible digest must run in production in shadow. In the production fleet its release opens the run and follows an earlier release in shadow; hold other planned releases until the run's closing samples are in. Any release, rollback, region drain or recovery, or group change that customers need still goes ahead at any time; it fails the run and ends the hold. Autoscalers stay in their steady scale-out-only mode. With a temporary group, verify serving workers cannot consume the synthetic namespace. Keep the digest admitted to custody for its load run. Do not substitute a rebuild. |
| 7. Run and offline decision; gateway harness and shadow collector | Fresh boots inside the run, rate plateau, forced cases, closure, cleanup, signed record and the twelve-cell matrix. One passing run ends stage 2b. |

The main unresolved implementation risks are delivery of complete lifecycle
and closed-exit evidence, the cloud stop grace, attribution of storage
conflicts without workload logs, binding the stop case's job to one VM in
the production fleet, and the cost of shared production services at higher
rates. The control-plane contracts above are requested work;
their implementation has not been inspected here. Each is an acceptance
gate, not an assumed capability. The owner may decline a prerequisite;
that leaves stage 2b blocked until a revised design is reviewed.
