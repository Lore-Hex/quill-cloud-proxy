# The gateway load balancer

A Google Cloud proxy Network Load Balancer stands in front of the four GCP
gateway groups. It is defined in quill-router (`infra/gateway_lb.tf`; the
design note is `docs/design/gateway-load-balancer.md` there). It relays TCP:
TLS still ends inside the measured workload, the certificate a client sees is
the one the attestation binds, and the balancer holds no key.

**It is unpublished.** No API name resolves to it, and clients are served the
way they always were: the DNS reconciler attests every instance and publishes
the instances' own addresses. Nothing in this runbook changes that until an
operator changes the setting below, and one value of it (`only`) cannot be set
at all yet.

Never print, paste or commit the balancer's address. The tooling reads it at
run time by resource name (`tr-gateway-lb`) and redacts it from everything it
logs. This repository's workflow logs are public.

## The setting

The reconciler (`tools/reconcile-enclave-dns.py`) has one setting with three
values:

| Value | The canonical name and the names derived from it resolve to |
|---|---|
| `off` | the attested instances (the default; what a missing record means) |
| `mixed` | the attested instances and the balancer |
| `only` | the balancer alone |

Derived names are the mirror (`api.quillrouter.com`), the confidential and
trusted names, the NYTE names, and the backup domains' copies. The per-region
names (`api-<region>.quillrouter.com`) keep instance addresses in every
setting: the rollout's gates and the regional monitors need them.

The setting lives in the drain record,
`_rollout-drain.api.trustedrouter.com` (TXT, zone `trustedrouter-com`), next to
the drains: `off` is the payload it always had (`v2;...`), `mixed` and `only`
are `v3;balancer=<mode>;...`. Every reconcile pass reads it, so there is no
variable to keep equal across writers. Read it:

```bash
QUILL_API_HOST=api.trustedrouter.com QUILL_DNS_ZONE=trustedrouter-com \
  uv run --script tools/reconcile-enclave-dns.py --balancer-mode
```

Both variables are needed on every hand-run of the reconciler, the drain flags
included. Without them it reads and writes another name's drain record, which
no production writer uses.

### The way back

```bash
QUILL_API_HOST=api.trustedrouter.com QUILL_DNS_ZONE=trustedrouter-com \
  uv run --script tools/reconcile-enclave-dns.py --set-balancer-mode off
```

Never refused, no lease, no precondition, from any checkout, by anyone who can
write the zone. The next pass (two minutes at most) publishes instance
addresses, and one record lifetime (60 s) later no resolver holds the
balancer's. It changes no backend capacity. Do not use the workflow for this:
it queues behind a rollout.

It holds during a rollout too. A drain flag that is waiting out its settle
time writes the record from what it reads after the wait, not from what it
read before, so it records its drain under `off` and does not turn the
setting back on.

With no checkout at hand, edit the record directly: keep every
`<region>=<origin>` entry and replace the leading `v3;balancer=<mode>` with
`v2`.

### Turning it on

Run the workflow **Set gateway balancer mode** with `mixed`. It shares the
deploy's concurrency group, so it never runs beside a rollout. The reconciler
refuses, and leaves the setting as it was, unless all of this holds:

1. No rollout drain is set.
2. quill-router's Terraform leaves the balancer's backends alone. Check:
   ```bash
   gcloud compute backend-services describe tr-gateway-backend --global \
     --project=quill-cloud-proxy --format='value(description)'
   ```
   must contain `[gateway-rollout-owns-capacity]`. Without that change an
   apply of that root during a roll would put a drained region's capacity
   back to 1.
3. Every region's two newest instance templates carry an image marked as
   reading the balancer's PROXY line (see "The image floor").
4. The balancer is publishable now (`--balancer-status` says why not).
5. GEO routing is off.

Items 1, 2, 3 and 5 are checked first, and a refusal there changes nothing.
The reconciler then brings every backend's capacity in line with the drain set
(0 for a drained or excluded region, 1 for the others) and judges item 4. A
refusal at that point leaves the capacities as it set them; with the setting
`off` they decide nothing a client sees. Then it writes the setting, runs one
pass, copies the result to the backup domains, and waits for the scheduled
reconciler job to report the new setting. If any of that fails, or the run is
cancelled, it sets `off` again. A run that refused wrote nothing, and leaves
the setting as it was.

`only` is refused by the workflow and by the flag. Two things have to change
first, in a reviewed change: the control plane collects receipt keys from one
target per address of the canonical name, so with one address it would
collect one instance's key per run; and no region can be tested through the
balancer before it takes balancer traffic.

Before `mixed`, these have to be measured or seen (none is yet):

- how long a capacity change takes to stop new connections (the settle time
  below is a guess);
- how `gcloud compute backend-services describe` shows a backend at capacity
  0. The tooling reads `capacityScaler` and takes a missing value as unknown:
  if the field is left out at 0, a drain does not read back and the drain
  flag fails, so no rollout can start while the setting is on;
- the standing probe reporting "ok" for days;
- the page for the reconciler's EMERGENCY line arriving, from a test entry;
- attestation through the balancer for every derived name;
- a certificate renewal for a canonical name while it resolves to the
  balancer.

## What a pass checks before it publishes the balancer

All of it, every pass. Any failure publishes instance addresses, exactly what
`off` publishes.

- Every target TCP proxy in the project writes the PROXY line, and ours fronts
  our backend service; the backend service carries the capacity marker.
- Every backend is a gateway group of the inventory; a region that is drained,
  pending or excluded is at capacity 0.
- Every instance the balancer lists behind a backend with capacity above 0 was
  attested by its own address in this pass, on an image marked as reading the
  PROXY line; at least two of them are healthy.
- A plain TLS handshake through the balancer completes, and one that follows a
  PROXY line of the probe's own does not.
- For each name: every such instance qualified for that name, and attestation
  through the balancer's address passes for it, with the exporter channel
  binding required.

Log lines (the address is shown as `<balancer>`):

| Line | Meaning | Pass exits |
|---|---|---|
| `reconcile: balancer setting is mixed; verified with N ...` | published | 0 |
| `reconcile: BALANCER WITHDRAWN (setting ...): <reasons>` | not published this pass; instance addresses went out | 0, or 1 if a drained region is still a balancer target |
| `reconcile: EMERGENCY gateway path check failed (B7)` | see below | 3 |

A withdrawal that lasts is alerted on. The usual cause is an instance that
does not attest: the reasons name it. Either drain its region (below), after
which the balancer is publishable on the others, or delete the instance.

### Below the floor

With fewer than two attested instances a pass refuses to shrink the canonical
record and leaves the last-good one in place, as it always has, and fails.
With the setting on, that record can still hold the balancer's address from
an earlier pass, with nothing verified behind it. So such a pass does one
thing first: it rewrites the canonical record and its mirror without the
balancer's address, keeping the instance addresses that were there
(`reconcile: floor: withdrawing the balancer's address from ...`). It still
fails. Two things it does not do:

- **The backup domains keep their last copy.** The Route 53 copy runs after a
  pass that succeeds, so below the floor the backup names keep the balancer's
  address if they had it. This is open, and has to be closed before `mixed`.
- **A record that is the balancer's address alone is left as it is**
  (`... is the balancer's address alone; left in place`). That is the setting
  `only`: nothing attested can take the address's place. What a pass should
  do then has to be decided before `only` can be set.

## B7: the balancer took a caller's PROXY line

The gateway believes the PROXY line on a connection from the balancer, because
the balancer writes its own line first. The probe sends a line of its own and
then a TLS handshake. If that handshake completes, the balancer is not writing
its line: a caller could name any address to the failed sign-in limiter.

It runs in every reconcile pass while the setting is on (page from the
reconciler job's log line), and in every setting from the five-minute DNS
workflow, whose step then fails with a generic message.

1. The reconciler has already withdrawn the balancer from every name. Leave
   the setting; do not turn it back on by hand.
2. Read the proxy: `gcloud compute target-tcp-proxies describe
   tr-gateway-tcp-proxy --global --format='value(proxyHeader)'` must print
   `PROXY_V1`. If it does not, find what changed it (audit log) and re-apply
   quill-router's infra root.
3. Never "fix" this by making gateways accept connections without a line.
4. While it stands, no gateway rollout starts: the deploy's own preflight and
   every reconcile step refuse.

## Drains

With the setting `off`, a drain is what it was: the region leaves the
canonical records.

With the setting on, `--set-drain-region` first takes the region's backend to
capacity 0 (no new connections; open ones finish), waits 90 s for the balancer
to stop sending, then reads the record again and records the drain in it: a
setting or a drain that someone changed during the wait is kept.
`--clear-drain-region` clears the drain and then puts the backend back to
capacity 1, but only if every instance there attests an image marked as
reading the PROXY line, and only if the region was not drained again while
that was being checked (`... was drained again while this clear was checking
it`).

- `balancer: <region> stays OUT of the balancer`: the drain was cleared, the
  region is served by instance address, and its backend is still at capacity
  0. The line says why. Fix the cause and repeat `--clear-drain-region`.
- `<region> is not drained but its backend is at capacity 0`: the same state,
  seen by a pass. Harmless for correctness, less capacity behind the balancer.
- A set that cannot change the capacity fails before the drain is recorded.

To take a region out of everything by hand: an operator drain
(`--set-drain-region <region>`). To put it back: `--clear-drain-region`.

## Rollouts

A rollout's steps and gates are the same in every setting. With the setting on,
the drain at the start of a region's roll also takes it out of the balancer,
and the clear after its gates puts it back.

- `tools/deploy-gcp-mig.sh` refuses to roll a region whose backend is not at
  capacity 0 while the balancer is published: a new instance takes balancer
  traffic as soon as its liveness port answers, before any gate. Drain first.
- A deploy run from before this tooling cannot roll while the setting is on:
  its reconciler refuses the `v3` record, so it stops before its first drain.
  Do not re-run such a run. Cancel one that is queued before turning the
  setting on.
- The gates verify each instance by its own address. Nothing can test a region
  through the balancer before its capacity is restored; the first region
  restored is the canary for a release on that path.

### Manual rollback

Set an operator drain for the region first, roll back, verify, then clear the
drain. If the image you rolled back to is from before the floor, the clear
leaves the region out of the balancer, which is right: such an image closes
every connection from the balancer while its liveness check stays green.

### The image floor

The gateway reads the balancer's PROXY line from commit `2e4f4d10` on. The
deploy's build job marks a release image whose commit descends from it with
the tag `gcp-proxy-line-<sha>` (`tools/tag-proxy-line-image.sh`). List what is
marked:

```bash
gcloud artifacts docker images list \
  us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi \
  --include-tags --filter='tags~gcp-proxy-line-' --sort-by=~UPDATE_TIME --limit=5
```

Images built before the build job had that step carry no mark and count as
older than the floor, whatever their commit.

## Named port, new regions, autoscalers

- The balancer resolves each backend group's port by the name `tls`.
  `tools/deploy-gcp-mig.sh` gives a new group `tls:443`, gives it to an
  existing group that lacks it, and refuses to roll a group whose `tls` is
  another port.
- A new region's group does not become a backend by itself. quill-router's
  Terraform ignores the backend set, so adding one is an operator's
  `gcloud compute backend-services add-backend` (at capacity 0, with the
  balancing mode the others have), followed by the edit of
  `local.gateway_groups` there. With the setting on, the clear at the end of
  the region's next rollout restores its capacity; turning the setting on
  brings every backend's capacity in line with the drain set.
- No group has an autoscaler today. `tools/gcp-mig-autoscaler.sh` suspends one
  before a region is drained and resumes it after the region is promoted,
  recovered or cleaned up; the deploy script never resizes an autoscaled
  group; the stockout workflow detaches it first.
