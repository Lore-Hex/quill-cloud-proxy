# The gateway load balancer

A Google Cloud proxy Network Load Balancer stands in front of the four GCP
gateway groups. It is defined in quill-router (`infra/gateway_lb.tf`; the
design note is `docs/design/gateway-load-balancer.md` there). It relays TCP:
TLS still ends inside the measured workload, the certificate a client sees is
the one the attestation binds, and the balancer holds no key.

Whether an API name resolves to it is the setting below. With `off` clients
are served the way they always were: the DNS reconciler attests every
instance and publishes the instances' own addresses. `mixed` publishes the
balancer beside them, and `only` publishes the balancer alone, which keeps
every client in its nearest region. `mixed` and `only` are earned by the same
checks; neither is ever published under a policy name. Read "Entering
`only`" and "Before a clear" before setting `only`.

The public trust page says that an API name may resolve to the balancer, and
what it can and cannot see (`tools/write-trust-artifacts.py`, "DNS
Requirement"); that is true in every setting.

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

Derived names are the mirror (`api.quillrouter.com`) and the plain NYTE name
(`api.nytokenexchange.com`). The per-region names
(`api-<region>.quillrouter.com`) keep instance addresses in every setting: the
rollout's gates and the regional monitors need them. So do the backup
domains' copies in Route 53 (`tools/sync-route53-api-aliases.py`): a backup
name never holds the balancer's address, in any setting, and the copy reads
the address and leaves it out under `off` too. How it reads it follows the
setting the pass before it ran under, which the pass hands over with what it
published (below). After a pass with `off`, it reads it once, within 10 s,
and if that fails it still copies, printing every address list as a count:
such a pass publishes only attested instances, never the balancer's
address, and the copy takes nothing that pass did not publish. After a pass
with the setting on, or with no handover, it reads it with the retries, and
when it cannot be read it refuses the ordinary source (`... is not copied:
the balancer's address could not be read, ...`). Every gcloud and aws
command the copy runs is stopped after 60 s, and counts as one that failed,
so a command that hangs never holds up the copy, the withdrawal after it, or
the job.

The copy copies only what the reconcile pass before it, in the same job,
handed over: from each source record, the addresses that pass published
there (or found there already) and that the record still holds, under the
drains that pass published them under. A record the pass did not publish is
not copied, and its backup names keep what they hold, less the balancer's
address: the canonical record below the floor, or every record after a pass
that failed before it got to them. A backup name whose source is the
balancer's address alone (under `only`) gets instead the attested membership
the pass handed over with the setting on: the instances that attested in
that pass, outside drained, pending and excluded regions, that their own
group lists as staying (current action `NONE`, `VERIFYING` or `REFRESHING`),
each confirmed by name. Each region's group is read on its own: one that
cannot be read leaves only its own region's instances out (`reconcile: left
out of the attested membership handed to the Route 53 copy, as not
confirmed staying in their group: [...]`), and so do an instance its group
does not list and one it lists as doing anything else. With fewer than two
confirmed, no membership is handed over.

What a pass hands over is a file (`QUILL_MEMBERSHIP_FILE`) new for that
pass: every caller makes it in a private directory of its own
(`new_pass_handover` in `tools/enclave-rollout-drain-lib.sh`) and removes that
directory after the copy (`end_pass_handover`, which removes no folder of
any other shape), so a copy never reads what an earlier pass wrote,
not even a file that pass could not remove. The pass writes it once its
records are published, and below the floor or after a failure in one record
too, with only what it did publish; it writes nothing if it failed before
that, or if the drains or the setting changed under it, and a dry run
writes nothing. A file named again by hand that cannot be removed (a
directory, say) is an error, and the pass goes on with DNS; its write then
fails too, so the copy after it copies nothing and fails: never name the
same file for two passes. The file is written as a new file of the pass's own (created
exclusively, mode 0600) and renamed into place, and read only if it is a
plain file of this user's that no one else can write, not a link, at most
64 KiB and at most ten minutes old. With no `QUILL_MEMBERSHIP_FILE` a pass
hands nothing over, and a copy refuses every source and fails. The stockout
workflow's last step and every recovery pass name a file of their own in
the same way, so each copy takes only what its own pass handed over.

Every source and every backup name is copied on its own: one that is
refused or fails does not keep the others from being copied, the policy
names above all. When the only sources not copied are ones the pass
published nothing current in, or handed over no membership for, every other
source was copied, the withdrawal (below) reached every backup name and no
certificate delegation failed, the copy exits 5 (`nothing more is copied:
every backup name copied from a source above keeps what it holds, less the
balancer's address`): its own status, not the reconciler's 4 for the
membership record ("The membership record", below). Any other failure
fails it as before.

Every copy carries the drains its source was published under: those the
pass pinned while it published that record (a policy name's included), or
computed the attested membership under, never drains read later. The copy
reads the drains again before every write, and stops if they changed
(`... the drains changed after the reconcile pass published <source>`) or
cannot be read: a drain set after the pass is not undone by a copy of what
the pass published before it.

The policy names keep instance addresses in every setting too, `mixed` and
`only` included: the confidential and trusted names
(`api.confidential.*`, `api.trusted.*`) and NYTE's confidential name. Each
holds the instances that passed its tier's policy probe in that pass, by
their own addresses, and nothing of it is checked through the balancer. The
reason is that the balancer can send a connection to an instance that the
policy probe has not covered:

- **A region put back by `--clear-drain-region`.** Its backend gets capacity
  back after only the canonical attestation (`region_balancer_refusal`). A
  drained region's instances are not policy-probed, and no rollout gate runs
  the probe either. So a release that broke policy enforcement would serve
  the balancer's traffic from the moment its capacity is restored.
- **An instance that is leaving.** One its group is deleting or abandoning,
  while the balancer still reports it `HEALTHY`, is left out of the pass's
  probes, but the balancer can still send it connections.

A check of the balancer's own path cannot see either case, so the rule is
simply that a policy name never takes the balancer's address
(`BalancerPublisher` in `tools/reconcile-enclave-dns.py`; the tests are
`PolicyNameTests` in `tools/test_reconcile_balancer.py`).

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
balancer's: about 3 minutes in all, from `only` as from `mixed`. Setting it
changes no backend capacity. Do not use the workflow for this: it queues
behind a rollout.

Until a pass has taken the address out of the canonical record, its mirror
and the plain NYTE name (`api.nytokenexchange.com.`), callers still reach the
balancer, so drains still follow it: a drain flag still takes the region's
backend to capacity 0 (and a clear puts it back), and a roll still refuses a
region whose backend is not at capacity 0. Each reads those records to tell
(`balancer: the setting is off, but [...] still hold the balancer's address;
drains still follow the balancer until a pass takes it out`), and a record
that cannot be read counts as still holding it: an empty answer from gcloud,
one that is not a list of record sets, one that lists the record twice, one
with an entry whose name or type is blank, one whose values are not a list
of addresses or are an empty one, and a GEO policy of no item, included.
Once no record holds it, `off` is what it always was.

Every tool here (the reconciler, `gcp_gateway_balancer.py`, the Route 53
copy and `deploy-gcp-mig.sh`) reads what gcloud and the aws CLI answer by
the same rule; for a Cloud DNS record set it is one function,
`cloud_dns_records.listed_record`. An empty answer, or one of only
whitespace, is a read that failed, and is tried again; so is a listing
that says on stderr that it could not reach some of what it lists. The
deploy's group listing asks for its own region only, so a zone elsewhere
that cannot be reached does not stop a roll.
Every entry must be of the shape asked for, and every value it acts on is
read by the value rule (`cloud_dns_records`): a name, an address, a type
or a location is text that is not blank; a list that says what belongs (a
record's values, a GEO policy's items and each item's endpoints and
rrdatas, a group's ports and zones) is not empty where it is there (gcloud
leaves out a field that is null or empty, so one it lists empty or null is
unreadable, never the empty case); a collection keyed by a name (record
sets, GEO locations, instances by zone and name, the fleet by name, a
group's ports by name and port, the health listing's regions and
instances, drained regions) lists no key twice; and a state or an action
(an instance's health or current action, a group's redistribution type, a
drain's origin) is one the tool knows. An A record's address has no
whitespace around it, a record with a GEO policy lists no rrdatas of its
own, a backend's capacity is a number from 0 to 1, and a named port is
from 1 to 65535, with `tls` naming one port at most. What cannot be read
is the tool's error for an unreadable
answer, which never says what the answer held, and never an absent record,
an empty group, a healthy target or `off`: only a well-formed empty
listing is one. A roll whose group listing does not show the group it then
finds refuses: the balancer check never ran for it.

The backup domains never hold the balancer's address, so the way back
changes nothing there by itself; the next copy after that pass (the
five-minute workflow runs it) copies the attested instances, as before. A
copy takes only what a pass in the same call published, so a copy run on
its own refuses every source and fails. To copy by hand, run a pass and the
copy together, with Route 53 credentials and the five-minute workflow's
variables:

```bash
export QUILL_API_HOST=api.trustedrouter.com QUILL_DNS_ZONE=trustedrouter-com \
  QUILL_CANONICAL_DNS_MIRRORS=quillrouter-com:api.quillrouter.com. \
  QUILL_NYTE_API_ALIASES_ENABLED=1 QUILL_PUBLISH_REGIONAL=1 \
  QUILL_REGIONAL_ZONE=quillrouter-com QUILL_REGIONAL_SUFFIX=quillrouter.com
source tools/enclave-rollout-drain-lib.sh
reconcile_and_copy_backup_dns   # an applied pass, then the copy of what it published
```

Below the floor `off` still takes the address out wherever something can
take its place ("Below the floor", below): from a record that holds instance
addresses beside it, keeping them, and from a record that is the balancer's
address alone, by publishing the instances that attest in that pass, even
one, each confirmed by name as staying in its group (the floor fallback,
written at a time to live of 59 s; later passes below the floor keep it
following the instances that attest). One attested instance serves callers;
a balancer you turned away from may not. With none confirmed, the pass keeps
the record and fails with an error that says so (`... the setting is off,
but nothing can take its place (...); left in place, so callers still reach
the balancer`); see "Below the floor, by hand". The copy still reads the balancer's address under `off` and leaves it out,
so no backup name takes it from a record the way back left.

It holds during a rollout too. A drain flag that is waiting out its settle
time writes the record from what it reads after the wait, not from what it
read before, so it records its drain under `off` and does not turn the
setting back on.

With no checkout at hand, edit the record directly: keep every
`<region>=<origin>` entry and replace the leading `v3;balancer=<mode>` with
`v2`.

### Before a clear

A clear puts a region's backend back to capacity 1, and the balancer then
sends it callers. Before that the region is checked only by each instance's
own address: by the rollout's gates, and by the clear itself
(`--clear-drain-region`), which leaves the backend at capacity 0 unless every
instance the balancer lists there was reached by address and attests an
accepted image marked as reading the PROXY line ("The image floor", below).

Nothing tests a region through the balancer's own path before it takes
balancer traffic. So the first region restored after a release (its drain
cleared, its backend back at capacity 1) is the canary for that release on
that path, and under `only` that path is every client's. Watch that region's
first minutes after its clear (the `reconcile:` lines of the next pass,
which attests through the balancer and runs the caller's-line probe, "B7",
below; `--balancer-status`; the regional monitors) before the next region
rolls, and set `off` (above) at the first doubt.

Two designs for a check before the clear do not work. Do not try them again:

- **A test path per region through a second backend service.** A test
  listener per region (a forwarding rule and a backend service of its own
  over the region's group) was tried and removed (quill-router#3217): while
  another backend service names a group, GCP refuses to set that group's
  capacity on `tr-gateway-backend` to 0 (`400 INCOMPATIBLE_BACKEND_SERVICES`),
  so every drain failed. Any design that puts a second backend service over
  the gateway groups breaks drains the same way.
- **A PROXY line sent to an instance's own address.** The gateway reads a
  PROXY line only from Google's proxy ranges (`35.191.0.0/16`,
  `130.211.0.0/22`; `enclave-go/cmd/enclave/proxy_line_gcp.go`) and from no
  other peer, so a runner cannot exercise the line-reading path directly.
  That is deliberate: otherwise a caller that connects directly could name
  any address to the failed sign-in limiter.

Open item: a check of a region through the balancer's path before its
clear that puts no second backend service over the gateway groups.

### Entering `only`

Run the workflow **Set gateway balancer mode** with `only`, from `off` or from
`mixed`. It is held to exactly what `mixed` is ("Turning it on", below) and
does the same: it brings every backend's capacity in line with the drain set,
writes the setting, runs one pass, copies the result to the backup domains,
waits for the scheduled reconciler job to report `only`, and sets `off` again
if any of that fails or the run is cancelled.

Before it:

- `mixed` has been live with no withdrawal you cannot explain (the
  `reconcile:` lines in "When a pass withdraws", below).
- `--balancer-status` reports it publishable.
- quill-router's control plane collects receipt keys from each instance, not
  from one target per address of the canonical name. With the balancer's
  address alone, a per-address collection reaches one instance per run. That
  was one of the two reasons `only` was refused here; it is quill-router's to
  confirm. The membership record ("The membership record", below) is what a
  collector can read for the instances.

After it:

```bash
QUILL_API_HOST=api.trustedrouter.com QUILL_DNS_ZONE=trustedrouter-com \
  uv run --script tools/reconcile-enclave-dns.py --balancer-mode   # prints only
dig +short api.trustedrouter.com | wc -l                              # 1
```

Count the answers; do not paste them. The per-region names
(`api-<region>.quillrouter.com`) and the policy names keep instance
addresses.

### Turning it on

Run the workflow **Set gateway balancer mode** with `mixed` or `only`. It
shares the deploy's concurrency group, so it never runs beside a rollout. The
reconciler refuses, and leaves the setting as it was, unless all of this
holds:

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
6. The balancer's health check is the gateway's readiness answer: HTTP on
   8081, path `/ready`, `response` `ready` ("Readiness and new instances",
   below). Read by resource name, through the backend service; a check that
   cannot be read refuses.

Items 1, 2, 3, 5 and 6 are checked first, and a refusal there changes nothing.
The reconciler then brings every backend's capacity in line with the drain set
(0 for a drained or excluded region, 1 for the others) and judges item 4. A
refusal at that point leaves the capacities as it set them; with the setting
`off` they decide nothing a client sees. Then it writes the setting, runs one
pass, copies the result to the backup domains, and waits for the scheduled
reconciler job to report the new setting. If any of that fails, or the run is
cancelled, it sets `off` again. A run that refused wrote nothing, and leaves
the setting as it was.

`only` is held to the same checks and to nothing more; there is no override
and no separate step. The two reasons it was refused before are in "Entering
`only`" (receipt keys, quill-router's) and "Before a clear" (nothing tests a
region through the balancer's path before it takes its traffic; that is
still an open item, and the first region restored after a release is the
canary).

Before `mixed`, these had to be measured or seen. Measured on 2026-12-04:

- **The settle time.** Taking one backend from capacity 1 to 0 stopped new
  connections to that region within 69 s of the write beginning; the write
  itself took 38 s. Restoring it took 62 s. No connection was refused or
  reset. The 90 s settle time holds.
- **Capacity 0 reads back.** `gcloud compute backend-services describe`
  reports `capacityScaler: 0.0` explicitly, so a drain reads back.
- **Attestation through the balancer** passed for all 15 derived names, with
  the exporter binding.
- **A certificate renewal** for a canonical name while it resolves to the
  balancer is safe by analysis: the DNS-01 renewer writes the shared sealed
  cache, so a renewal does not depend on which gateway a TLS-ALPN-01
  validation reaches.
- **The page** for the reconciler's EMERGENCY line arrived from a synthetic
  log entry.

Seen on 2026-12-05:

- **The standing probe** reported "ok" on every DNS workflow run from
  2026-12-03 to 2026-12-05 (five runs).
- **No connection to an instance reported not healthy, with no panic mode.**
  Measured on a scratch copy of this balancer (same scheme, backend service,
  health check, proxy and forwarding rule; proxy header off, one group of four
  instances whose readiness answer could be flipped), with 300 sequential and
  300 parallel connections per case, counted by the client, by each instance
  and by firewall logs:
  - one of four reported unhealthy: it got 0 of 600;
  - three of four reported unhealthy: all 600 went to the healthy one, so
    there is no "send to everyone when too few are healthy" behaviour;
  - all four reported unhealthy: every connection was accepted and closed
    with no data about 0.3 s later, and none reached an instance. A client
    sees a failed handshake. P4 withdraws the balancer at the next pass
    (fewer than two healthy targets); until then, and for one TTL after,
    it stays published.
  - When an instance turns unhealthy, connections keep arriving for 2 to 4 s
    after get-health reports it, so (inferred: two failed checks 5 s apart)
    for roughly 8 to 13 s after it begins answering 503.
  - Coming back is slower: up to about 100 s after its check passed again
    for one instance of four; the others within 30 to 45 s.
- **An instance its group is deleting does get connections, with connection
  draining 0.** On the same scratch copy it served new connections for 1.4
  to 2.8 s after the group reported `DELETING`, while get-health still
  reported it healthy. get-health then dropped it without ever reporting it
  unhealthy, and the firewall logs show the proxy still sending it new
  connections up to about 6 s after `DELETING`. For about 11 s some 10% of
  new connections (21 of 222) were accepted and closed with no data, most
  of them after holding the client about 4.8 s.

The gateway itself does not cover that lag: on SIGTERM it closes its 443
listener at once (`serveWithDrain`, `enclave-go/cmd/enclave/shutdown.go`);
its 90 s drain covers only requests in flight, and idle connections are
closed at once. So any stop or
deletion of an instance whose region's backend has capacity loses roughly
the next 11 s of the connections the balancer would have sent it.

That is why every tooled path drains first. Under `mixed` a drain sets the
region's backend to capacity 0 and waits the settle time before the drain is
recorded (two regions that roll together wait at the same time:
`--start-drain-region`, docs/design/gateway-secondary-waves.md), and all of
these set one before they replace, delete or stop anything: the deploy's roll
(the primary region and `tools/roll-secondary-region.sh`), the stockout
relief's `relieve` and `remove-vm` modes, and `tools/recover-gcp-region.sh`.
Scale-in stays off in
every setting, `only` included (`tools/gcp-mig-autoscaler.sh resume` sets
`ONLY_SCALE_OUT`, and sets an autoscaler it finds `ON` back to it), and no
group has autohealing.

Stops nothing drains remain, and none of them is new with the balancer:

- host maintenance: the gateway templates set `onHostMaintenance: TERMINATE`
  with `automaticRestart: true` (TDX VMs do not live-migrate);
- a VM that fails (the groups'
  `instanceLifecyclePolicy.defaultActionOnFailure: REPAIR` recreates it
  afterwards);
- `quill-enclave-mig-eu`'s redistribution, `PROACTIVE` with the `EVEN`
  shape from before `tools/deploy-gcp-mig.sh` created groups `BALANCED` with
  redistribution off; with two instances it moves one only when both sit in
  one zone. `tools/deploy-gcp-mig.sh` now sets an existing group's
  redistribution to `NONE` on its next roll and reads it back before it
  rolls (gcloud sets the type only on a group with no autoscaler; an
  autoscaled group that has it is left and logged), so this ends with the
  EU group's next roll. Check:
  ```bash
  gcloud compute instance-groups managed describe quill-enclave-mig-eu \
    --region=europe-west4 --project=quill-cloud-proxy \
    --format='value(updatePolicy.instanceRedistributionType)'
  ```
- a hand deletion (don't).

Each already cuts the direct path: callers that resolved the stopped
instance's address fail until the next pass removes it (up to two minutes)
and one TTL after. `mixed` still publishes the instance addresses, so that
cut is unchanged, except that the dead address is one answer among more
(1/9 rather than 1/8 of the record); the balancer adds about 11 s of the
stopped instance's share of its own new connections. So `mixed` costs less
than the direct path already does. The kind of failure differs: through the
balancer the connection is accepted and then closed, so a client cannot
fall back to another address at connect time, as it can from a dead
address. Raising connection draining would cover a deletion, not a
host-maintenance stop; it is not done. Under `only` the direct path is gone
from the canonical name, so these stops cost about 11 s of the stopped
instance's share of new connections, and no dead address lingers there.

## What a pass checks before it publishes the balancer

All of it, every pass. Any failure publishes instance addresses, exactly what
`off` publishes, less any instance a group is removing ("Instances a group is
removing", below).

- Every target TCP proxy in the project writes the PROXY line, and ours fronts
  our backend service; the backend service carries the capacity marker, and
  its health check is the gateway's readiness answer (so that `HEALTHY`,
  below, means an instance that has served an attestation).
- Every backend is a gateway group of the inventory; a region that is drained,
  pending or excluded is at capacity 0.
- Every instance the balancer sends to (reports `HEALTHY`) behind a backend
  with capacity above 0 was attested by its own address in this pass, on an
  image marked as reading the PROXY line, and there are at least two of them.
- A plain TLS handshake through the balancer completes, and one that follows a
  PROXY line of the probe's own does not.
- For each name: every such instance qualified for that name, and attestation
  through the balancer's address passes for it, with the exporter channel
  binding required. The policy names are never published through the
  balancer ("The setting", above), so nothing of them is checked here.

Two kinds of listed instance are not judged: they need not attest, and they
never count toward the two.

- One that the balancer reports anything but `HEALTHY` (a new instance
  before it can attest, or one already taken out) and that did not attest.
  The balancer sends it nothing. The published line then ends
  `; N listed instance(s) that the balancer sends nothing and that did not
  attest: ...`. One that did attest is a target whatever its health, so a
  name it does not qualify for keeps instance addresses.
- One that its group is deleting or abandoning, while the balancer reports
  it not `HEALTHY` ("Instances a group is removing", below). One it still
  reports `HEALTHY` must have attested, and is still no target and never
  counts.

A `HEALTHY` instance that did not attest, or was not reached by its address,
withdraws, as before, and so do a backend with no health answer, a health
list that cannot be read, and a health check that is not the readiness
answer or cannot be read.

Log lines (the address is shown as `<balancer>`):

| Line | Meaning | Pass exits |
|---|---|---|
| `reconcile: balancer setting is mixed; verified with N ...` | published | 0 |
| `reconcile: BALANCER WITHDRAWN (setting ...): <reasons>` | not published this pass; instance addresses went out | 0, or 1 if a drained region is still a balancer target |
| `reconcile: EMERGENCY gateway path check failed (B7)` | see below | 3, or 1 if the pass ended before the rest of the check was in |

A withdrawal that lasts is alerted on. The usual cause is an instance that
does not attest: the reasons name it. Either drain its region (below), after
which the balancer is publishable on the others, or have the instance removed
as [enclave-deploy-debugging.md](./enclave-deploy-debugging.md), section 11, says.

### Below the floor

With fewer than two attested instances a pass refuses to shrink the canonical
record and leaves the last-good one in place, as it always has, and fails.
That record can still hold the balancer's address from an earlier pass, with
nothing verified behind it. So such a pass first looks at the canonical
record and its mirror (`canonical_below_the_floor`):

| Setting | A record that holds the balancer's address beside instances | A record that is the balancer's address alone |
|---|---|---|
| `only` | not looked at | kept; in the B7 emergency, as under `mixed` |
| `mixed` | rewritten without it, the instance addresses kept | kept, and reported as an error |
| `off` | rewritten without it, the instance addresses kept | replaced by the instances that attest in this pass, even one (the floor fallback, which later passes below the floor keep following); kept, and reported as an error, if there are none |

`reconcile: floor: withdrawing the balancer's address from ...` and
`reconcile: floor: ... is the balancer's address alone and the setting is
off: publishing the 1 instance(s) that attest in this pass [...] in its
place, below the floor of 2 (the floor fallback, TTL 59)` say what was
done. `reconcile: floor: ... is the
balancer's address alone (setting mixed), and fewer than 2 instances attest,
so nothing current can take its place; left in place` and `reconcile: floor:
... is the balancer's address alone and the setting is off, but nothing can
take its place (<why>); left in place, so callers still reach the balancer`
say what was not. The pass still fails. It hands the Route 53 copy what it
did publish (the NYTE and policy names), never the canonical record or its
mirror, and no attested membership. If the B7 emergency stands as well, it fails with the
emergency's status, 3 (`[FAIL] only N healthy (< MIN_HEALTHY=2); the
last-good record is left in place, and the B7 emergency stands`), and its
lease is released as failed.

In the scheduled job all of this ends 155 s into the pass at the latest, as
the canonical names would ("The membership record", below). A read, a group's
read or a write that this deadline cuts short says nothing: it is not a
record that could not be read, nor an instance not confirmed as staying.
Nothing more is written (`reconcile: ERROR: the floor phase reached its
deadline ...; the canonical and mirror records it had not finished with are
as they were, unless a write it cut short landed`), and the pass ends with
`[FAIL] only N healthy (< MIN_HEALTHY=2); the floor phase reached its
deadline (the ERROR line above)`, followed by `, and the B7 emergency
stands` and with status 3 if it does. The next pass reads the records again.

Two more records to know about:

- **The backup domains follow the withdrawal.** The full Route 53 copy runs
  only after a pass that succeeds. After a pass that fails, or a full copy
  that fails, the caller runs
  `tools/sync-route53-api-aliases.py --withdrawal-only`, which copies
  nothing and makes one change: a backup name that holds the balancer's
  address loses it, whatever its source holds (the source is not read),
  keeping its other addresses, on the condition that the name still holds
  what it was read as: a copy that writes the name in between (a rollout's,
  in another job) is never undone, and the name is read again. It does that
  in every setting (after the way
  back, `off`, a backup name must not keep the address either) and never
  prints the address. The ordinary
  copy takes every source and every backup name on its own (above), and,
  in every setting, does the same withdrawal when any source was not
  copied or any name not updated, for any reason, or the run was cancelled
  part way (the names it did not reach would otherwise keep the address),
  then fails as before, or exits 5 (above). The error the copy fails with
  is printed with the balancer's address redacted, and so is a cancellation during the
  withdrawal of either. Both try every backup name of every source on its
  own. A name that cannot be read or changed, for any reason (`<name>
  could not be read or changed: ...; it may still hold the balancer's
  address`, naming the error's kind if its own text cannot be made), keeps
  what it holds and fails the run, and every other backup name still loses
  the address.
  Only a cancellation stops it part way. If the balancer's address cannot
  be read, no backup name is checked: both say so (`the balancer's address
  could not be read; the backup names were not checked for it`) and fail,
  and the copy redacts every IPv4 address written in dotted decimal, with
  octets of at most three digits, in the error it fails with, glued to
  other digits or not, since any of them could be the balancer's (what it
  misses is below). The address is read in every setting, `off` included,
  and redacted wherever it is printed. A backup name that is the balancer's
  address alone gets the attested membership the pass before handed over
  (above), if there is one that is fresh, holds two addresses or more, and
  was computed under the drains that are still the drains when it is
  written; otherwise it is left (`... is the balancer's address alone; left
  in place: ...`, saying why) and the run fails. A policy name that is the
  balancer's address alone is never given it, and is left so too: an address
  its probe did not qualify has no place there.
  The certificate delegation's failure (`confidential certificate
  delegation failed: ...`), printed before the address is read, is
  redacted as with the address unreadable. One thing can still print the
  address in clear: an address that a CLI's message writes other than as
  it was read. With the address read, redaction replaces that exact text,
  so any other way of writing it prints in clear: dotted but different
  (zero-padded octets, or the octets reversed in an `in-addr.arpa` name)
  or not dotted at all (with dashes, or as one integer). With the address
  unreadable, every address written in dotted decimal with octets of at
  most three digits is redacted, the reversed form and one zero-padded to
  three digits included. Any other form can still print in clear: dotted
  with octets zero-padded to four digits, dotted with octets in hex, or
  not dotted at all.

  Every step and script that copies after a pass goes through
  `tools/enclave-rollout-drain-lib.sh`, and each fails, or not, exactly
  where it did before:
  - The five-minute workflow, the mode workflow, the primary region's
    rollout steps and the stockout workflow's drain
    (`reconcile_and_copy_backup_dns`) fail with the pass's own status, as
    they always did, after the withdrawal. After a pass that succeeded and
    a full copy that failed, they run the withdrawal too and still fail
    with the copy's status. A pass whose one failure is the membership
    record (status 4, "The membership record") reconciled every name
    customers resolve: it gets the full copy, and the step then goes on
    with a warning (or fails with the copy's status, after the withdrawal,
    if the copy failed). The mode workflow entering `only` alone fails with
    4 after the copy (`--fail-on-membership`). The copy withdraws on its own
    only with the address read, and only when it stops inside its loop over
    the names; with the address unreadable, when it fails before that loop
    (a cancellation in the certificate delegations, say), or when the copy's
    own process is killed and the step goes on, the names it did not reach
    would keep the address. A kill of the whole step or job runs nothing
    after it, the withdrawal included.
  - **A secondary roll goes on after a failed pass, as it always has**
    (`reconcile_and_copy_backup_dns_going_on` in
    `tools/roll-secondary-region.sh`). Failing the roll would send a healthy
    region to recovery over a transient DNS error, in every setting. It
    runs the full copy after the pass whatever its status, exactly as
    before, and returns the copy's status. The copy is what follows the
    withdrawal there: it copies a canonical record that lost the balancer's
    address, or refuses a source that is too small and takes the address
    out of the backup names. No withdrawal follows a copy that fails there. A
    reconcile step whose copy fails runs one more pass and copy before it
    fails the roll (`::warning::<region>: the copy to the backup domains failed
    ...`): the scheduled reconciler may have changed a record between the two,
    a withdrawal of the balancer say. And not every failed copy fails the roll:
    the wait for the group to become stable ignores it, as it always has. What
    covers the names such a copy did not reach is the next copy: the wait's
    next round, the roll's next reconcile step (which fails the roll if its
    copies fail, and a recovery that then fails runs the withdrawal on its way
    out), or the five-minute workflow, which runs the withdrawal after a failed
    copy. One copy that fails does not fail the roll there either: one that
    exits 5 (above:
    only sources the pass published nothing current in, or no membership
    for, were not copied; the copy's own status, never the reconciler's 4
    for the membership record), and the roll warns and goes on. Their backup
    names keep what they hold, less the balancer's address, as after a pass
    that failed before the copy was bound to what passes publish, when that
    copy succeeded. Except at the step right after the roll drains its
    region (`rollout_step reconcile_dns draining`): there such a copy may
    have left the region's instances in a backup name, and the roll's wait
    for the drain (`tools/wait-canonical-drained.sh`) reads no backup name,
    so status 5 fails the roll there (`::error::the backup domains were not
    all copied from the pass that drained this region ...`), before the
    region is touched. Everywhere else status 5 fails the step as any
    failed copy does. A pass whose one failure is the membership record is
    a failed pass like any other in a secondary roll: the roll goes on.
  - A recovery runs each pass and the copy after it under one hold of the
    wave's lock (each pass hands its copy a file new for it, and a peer's
    drain change in between would stop the copy). A failed recovery runs a pass and the
    withdrawal on its way out, under one hold too, and still fails.
  - The stockout workflow's last step copies after a failed pass as it
    always did; the copy then follows the withdrawal itself.
- **A record that is the balancer's address alone.** Under `only` it is
  kept, and that is the decision: nothing attested in this pass can take the
  address's place, and the balancer itself still sends connections only to
  instances its readiness check passes (`reconcile: floor: setting only: the
  canonical records are left as they are ...`). The way back is `off`
  (above). In the B7 emergency `only` does what `mixed` does: the balancer
  may then be what is broken, so keeping it is not a decision but an error.
  Under `mixed` it is kept too, and that is logged as an error:
  fewer than two instances attest in this pass, so nothing current can take
  its place. Under `off` it is replaced by the instances that attest in this
  pass, even one: `off` is the way away from a balancer that may be what is
  broken. They are the ones outside drained, pending and excluded regions
  that their own group lists as staying (current action `NONE`,
  `VERIFYING` or `REFRESHING`), each confirmed by name; the groups are read
  for this, each region's on its own, though `off` reads them nowhere else.
  An instance whose region's group cannot be read, that its group does not
  list, or that it lists as doing anything else (deleting, abandoning,
  restarting or recreating it, say) is left out, and said; with none left,
  or none attesting, nothing is published and the record is kept, with an
  error that says why. What is published is the floor fallback: it is
  written at a time to live of 59 s, one short of the ordinary 60, and that
  marks it. Every later pass below the floor under `off` gives a record so
  marked the instances that attest in that pass, so an instance that stops
  attesting does not stay the one address callers get (with none, it is
  kept, as an error); the first pass above the floor writes it again at
  60 s, and it is an ordinary record again. An older list of addresses is
  never used. The
  per-region records, say, keep what each region's last-good pass left,
  which can be an instance that no longer attests, or one its group is
  deleting, and publishing them would replace a working balancer with
  addresses that may not answer. The first pass above the floor publishes
  the attested instances in its place; see "Below the floor, by hand" for
  when that cannot wait.

### What the other names do below the floor

The floor holds back the canonical record and its mirror only. Every pass,
below the floor included and in every setting, `only` too, first reconciles
the plain NYTE name (`api.nytokenexchange.com`) and the policy names (the
confidential and trusted names, and NYTE's confidential name), each from the
instances that pass that name's own checks (its own certificate and
attestation, and for a policy name its tier's policy probe):

- such a name holds exactly those instances, by their own addresses, even
  one;
- a name none of them qualifies for has its record deleted (`... has no
  qualified instances; removing A record`), and it comes back with the first
  pass in which one qualifies;
- none of them holds the balancer's address below the floor: a policy name
  never does, and the plain NYTE name takes it only in a pass that finds the
  balancer publishable, which needs at least two attested instances behind
  it.

So no hand step is needed for them, and none should be taken: an address
another name holds has not passed their checks.

A pass with the setting `off` below the floor takes the balancer's address
out of the canonical record and its mirror whenever they hold anything
(above): after `mixed`, from beside the last-good instances; after `only`,
by publishing what attests in that pass. The address is the one the run
read at its start, once, within 10 s; it is not read again. If that read
failed, no record is known to hold it and none is changed for it, which is
said (`reconcile: floor: the last-good records were not checked for the
balancer's address, so one that holds it keeps it: it could not be read at
the start of this run`); the floor fallback still follows what attests, and
the next pass reads the address again. It reads the groups only for a
record that is the address alone, or the floor fallback. Above the floor,
the first `off` pass publishes the attested instances as it always did.

### Below the floor, by hand

A pass does what it can itself (above). By hand is for a canonical record
that is the balancer's address alone below the floor, which a pass under
`off` keeps only when nothing can take its place (`... is the balancer's
address alone and the setting is off, but nothing can take its place (...);
left in place`), when waiting for the fleet to come back above the floor is
worse; or for a write that failed (`reconcile: floor: could not withdraw ...`). Do not
publish an older list of addresses, the per-region records included: they
can hold instances that no longer attest, or that their group is deleting.
Publish only instances checked now, each of them: running, in a region not
drained, pending or excluded, not being removed by its group, and attesting
by its own address. Set `off` first (above), so that no pass puts the
address back. Never paste an address into a ticket or a log; the commands
below do not print the balancer's. Only the canonical record and its mirror
are published by hand; the NYTE names and the policy names qualify their own
instances in every pass ("What the other names do below the floor", above).

```bash
export CLOUDSDK_CORE_PROJECT=quill-cloud-proxy
# 1. The drained regions: leave their instances out, and the pending ones
#    (tools/gcp-enclave-migs-pending.txt).
QUILL_API_HOST=api.trustedrouter.com QUILL_DNS_ZONE=trustedrouter-com \
  uv run --script tools/reconcile-enclave-dns.py --list-drain-regions --regions-only
# 2. The running enclave instances, and what each group is doing to them:
#    keep only those whose current action is NONE, VERIFYING or REFRESHING.
gcloud compute instances list --filter='tags.items=quill-enclave AND status=RUNNING' \
  --format='table(name,zone.basename(),networkInterfaces[0].accessConfigs[0].natIP)'
gcloud compute instance-groups managed list-instances <group> --region=<region> \
  --format='table(instance.basename(),currentAction)'
# 3. Each one left, by its own address: it must attest for the canonical name,
#    against the accepted set a pass reads (a rolling deploy spans two images).
uv run --script tools/verify-attestation.py --api-host api.trustedrouter.com \
  --connect-ip <address> \
  --expect-digest "$(curl -fsS https://trust.trustedrouter.com/accepted-image-digests-gcp.txt)"
# 4. At least one that attests, or stop and do not publish (one is what a
#    pass under `off` publishes below the floor too).
ips=<address>,<address>
gcloud dns record-sets update api.trustedrouter.com. --zone=trustedrouter-com \
  --type=A --ttl=60 --rrdatas="${ips}"
gcloud dns record-sets update api.quillrouter.com. --zone=quillrouter-com \
  --type=A --ttl=60 --rrdatas="${ips}"
# 5. The backup domains, with Route 53 credentials: take the balancer's
#    address out of every backup name that holds it. Nothing is copied: a
#    copy takes only what a pass in the same call published, and it refuses
#    a source of fewer than two addresses anyway. The first pass above the
#    floor, and the copy after it, put the instances there.
python3 tools/sync-route53-api-aliases.py --apply --withdrawal-only
```

A backup name that is the balancer's address alone is left as it is by
step 5, and the run says so and fails: by hand no pass handed over an
attested membership to take its place.

A pass below the floor with `off` leaves a record without the balancer's
address as it is (one at the ordinary time to live is not the floor
fallback), so these stay as published by hand; the first pass above the floor
publishes the attested instances in their place. What was checked by hand is
true when it was checked: this is a last resort to take the balancer's
address out, not a health statement.

## Readiness and new instances

The gateway's health port (8081) answers two questions.

- **Liveness**, every path except `/ready`: `200 ok` from the moment the
  workload accepts work, `503 draining` once it is told to stop. The
  balancer's health check (`tr-gateway-liveness`) read it, at path `/`, until
  2026-12-05; it reads readiness now (below). Nothing else reads the port: no
  gateway group has
  autohealing (`tools/deploy-gcp-mig.sh` clears it on every roll), so
  liveness heals nothing, and no other health check probes these instances.
- **Readiness**, `/ready`: `503 draining` once told to stop, as liveness;
  before that `503 starting` until the workload has served an attestation
  over its TLS listener (a certificate for one of its API names and a
  document bound to that connection), and `200 ready` from then on. Nothing
  dials the gateway or mints a token to find out: the first success is
  normally the reconciler's own probe of the instance by its address, which
  every pass makes, so an instance is ready at most one pass after it can
  attest. It never turns back: a later failure is the reconciler's to find
  (P4 withdraws), and a readiness that came and went with a stopped
  reconciler would empty the balancer. An image from before readiness
  answers `/ready` as liveness, with `ok`.

A new instance answers liveness before it can attest. Under the liveness
check the balancer reports it healthy, and sends it connections, as soon as
its workload starts. So neither published setting stands without the
readiness check: `--set-balancer-mode mixed` (and `only`) refuses, and every
pass with the setting on withdraws, unless the check reads `/ready` with
`response` `ready` (item 6 of "Turning it on"). With it, an instance is
reported healthy only once it has served an attestation, and a pass judges
only the instances reported healthy, so a new instance neither takes
connections nor withdraws the balancer before it can attest, and the first
pass after that attests it like any other. The switch was a separate change
in quill-router (Lore-Hex/quill-router#3178, applied 2026-12-05, after every
region ran a release with readiness; all eight instances reported healthy
under it at once):

- `http_health_check { port = 8081, request_path = "/ready", response = "ready" }`
  on the balancer's health check. HTTP 200 is the only status a check
  counts as healthy, and `response` requires the body to contain `ready`,
  which no answer of an older image contains, so an image without readiness
  never passes it.
- The plan was to wait until every region's two newest instance templates
  carried a release with readiness (this release and one more), as for the
  image floor. The switch came after one: until a second release with
  readiness rolls, a region rolled back to its previous template shows
  unhealthy under the check and takes no balancer traffic. It is served by
  instance address, and if fewer than two healthy targets remain, the
  balancer is withdrawn. That costs balancer capacity on a rollback, not
  correctness.
- Keep everything else of the check: port 8081, plain HTTP, no PROXY header.
  The reconciler accepts nothing else as the readiness answer.

An instance that never becomes ready stays out of the balancer and is never
judged; its region's name and the canonical name leave it out too, because
it does not attest by its address. It shows in the published line.

`--clear-drain-region` is unchanged: it puts a region back only when every
instance the balancer lists there attests.

## Instances a group is removing

With the setting on, every pass reads each group's instances
(`gcloud compute instance-groups managed list-instances`) and leaves out the
ones whose current action is `DELETING` or `ABANDONING`
(`reconcile: leaving out [...]`): they leave every name the pass publishes,
the per-region names included, and are no balancer target. One the balancer
still reports `HEALTHY` may still be sent connections, so it must have
attested, or the pass withdraws. Scale-in, which
the tooling never turns on, deletes instances with no drain
before it; with connection draining raised (step 5), such an instance keeps
running for the draining time, and this is what takes it out of its
region's name at the start of that time and not at its end. Other actions
(`RECREATING`, `RESTARTING` and the like) keep the instance a member: it is
judged by attestation like any other.

- A group that cannot be read leaves nothing of its own region out, which
  is what every pass did before (`reconcile: the instances of <group> could
  not be read (...); none of <region> is left out as leaving, or confirmed
  as staying, this pass`). Every other region's group is still read and
  used on its own. The groups are read all at once, so any number that do not
  answer cost a pass what one does: 48 s at most (three attempts of 15 s each
  and the waits between them). The pass's later reads of the groups, before
  it writes the derived and the regional names ("The membership record",
  below), go by the same rule, and do not read again a group that could not
  be read. Their line ends `no more of <region> is left out as leaving this
  pass`: only the first read confirms who is staying.
- A region whose every instance is leaving keeps its last-good regional
  record, as a region with no attested instance always has.
- With the setting `off` no name is read from the groups, and every name is
  what it was, except below the floor for a canonical record that is the
  balancer's address alone or the floor fallback ("Below the floor",
  above). The groups are read for the membership record alone (below).
- The attested membership handed to the Route 53 copy holds only instances
  that their own group lists as staying (`NONE`, `VERIFYING` or
  `REFRESHING`), each confirmed by name: one whose region's group could not
  be read, that its group does not list, or that it lists as doing anything
  else (`RECREATING` and `RESTARTING` included) is left out of it, and with
  fewer than two left none is handed over ("The setting", above).

## The membership record

Every pass that writes the canonical name first writes the attested
membership beside it, in every setting, as an A record of its own:
`_gateway-vms.api.trustedrouter.com` (zone `trustedrouter-com`) and, for the
mirror, `_gateway-vms.api.quillrouter.com` (zone `quillrouter-com`). It holds
the instances the canonical name would get with `off` (attested this pass, in
a region that gets canonical traffic: not drained, pending or excluded), less
any instance its group is deleting or abandoning, in every setting. It never
holds the balancer's address. Its lifetime is the canonical record's (`TTL`,
60 s). quill-router's receipt-key collector reads it, so that under `only`,
when the canonical name is the balancer's address alone, it still reaches
every instance once.

The record is compared whole: a flat A record of exactly those addresses
with the 60 s TTL. One with the right addresses but another TTL, a routing
policy, or a CNAME in its place is replaced in one atomic change before its
marker is touched (`reconcile: membership ... (replacing TTL 3600)`), so no
resolver keeps an instance that left for longer than a minute. The canonical
names' own writer still compares addresses only.

Beside each A record is a freshness marker, one TXT value at the same name:
`v2 at=<unix seconds> set=<digest>`, the time a pass last verified the record
(wrote it, or read it back as right) and which addresses it verified. The
digest is the first 16 hex digits of the SHA-256 of those addresses, each as
its dotted quad, without duplicates, sorted as strings (so `203.0.113.10`
before `203.0.113.9`) and joined by newlines, with no newline at the end:

```bash
printf '%s' "$(dig +short _gateway-vms.api.trustedrouter.com A | LC_ALL=C sort -u)" | shasum -a 256 | cut -c1-16
```

The marker is written only after the A record is verified, for the set
verified. A pass rewrites it when it is missing, malformed, more than 30
seconds ahead of the pass's clock (`MEMBERSHIP_MARKER_SKEW_SECONDS`; up to
that it counts as written now), for another set, or five minutes old
(`MEMBERSHIP_MARKER_REFRESH_SECONDS`), so about one Cloud DNS write per name
every six minutes, and while passes succeed it is at most about seven
minutes old. One rewrite is tried three times, two and then four seconds
apart, with the same verb; it switches between update and create only when
a read shows the marker appeared or disappeared meanwhile. The collector
refuses a membership whose marker is missing, malformed (`v1 at=<seconds>`,
from before the digest, included: no reader ever accepted it), more than 15
minutes old, more than five minutes ahead of its clock, or for another set
than the A record it reads beside it, and refuses either answer if it came
through a CNAME or under another name. That run is incomplete (503, no
heartbeat), so a record that stopped being reconciled, or that anything but
a verifying pass changed, is refused rather than trusted.

- Below the floor the pass writes neither the canonical name nor this record:
  both keep their last-good value, and the marker ages. Fifteen minutes on,
  receipt-key collection stops succeeding; the `[FAIL] only N healthy` alert
  will have fired long before.
- It is written just before the canonical record, so an instance joins it no
  later than the name, and leaves it no later either. The scheduled job, with
  flat records, writes it earlier: before the NYTE, confidential and Trusted
  names, whose probes and writes can take most of a pass and would otherwise
  use up its deadline (below).
- The groups read for it are those of its members' regions alone, so a
  drained, pending or excluded region's group, which may be the one that
  cannot be read, never keeps it from being written. With `off` they are
  read for this record alone, only above the floor, so every other name is what
  it always was: after `only` and then `off`, an instance being deleted or
  abandoned is back in the canonical name, as it always was with `off`, and
  not in this record. With the setting on, the pass has read every group
  with an instance already, each region's on its own; if one of those
  reads failed, the members' groups are read again for this record. If they cannot be read, this record is not
  written.
- An A record write is tried three times, two and then four seconds apart,
  on a server error, a conflict, a rate limit, a transport failure (refused,
  reset, timed out or truncated) or a token failure; each attempt reads the
  record again, re-checks the drains and sends one change request. One that
  still fails, or fails otherwise (a 403, say), fails the pass at once.
- The whole phase, the groups' read included, has a deadline
  (`MEMBERSHIP_PHASE_SECONDS`, 45 s, and no later than a minute before the
  job's 180 s timeout, counted from when the run began), so that its retries
  never keep the pass from the canonical names, the mirror and the regional
  names after it. Every read, write and backoff in it is bounded by the
  deadline, a change request's answer included: one that is still arriving
  at the deadline, however steadily, is abandoned there (it may still land,
  and the next pass reads the record again). A phase the deadline cuts
  short, the groups' read included, fails the pass.
- In the scheduled job, which Cloud Run stops after 180 s, the names after it
  have deadlines of their own, counted from when the run began: the derived
  names (NYTE, confidential and Trusted) 140 s in (`DERIVED_RESERVED_SECONDS`,
  40 s before the timeout), and the canonical phase (the canonical name, its
  mirrors and the regional names; below the floor, what "Below the floor"
  says is done there instead) 155 s in (`CANONICAL_RESERVED_SECONDS`, 25 s
  before it). Every probe, read, write and delete in them is bounded the same
  way, and one that a deadline cuts short raises rather than answering: a
  derived name whose probes were cut short is not a name with no qualified
  instance, so it keeps its last-good record, as does every name its phase
  did not reach. The pass then ends with `[FAIL] the derived names (NYTE,
  confidential, Trusted) were not all reconciled: ...` or `[FAIL] the
  canonical phase reached its deadline ...` (below the floor, `[FAIL] only N
  healthy ...`, as any pass there does), releases its lease and exits 1.
  The release comes after those lines and must be over 165 s in
  (`CLEANUP_RESERVED_SECONDS`), or 2 s after it begins if that is later
  (`CLEANUP_MINIMUM_SECONDS`); one that is cut short leaves the lease to
  expire (240 s). The run then ends with status 1, unless something had
  stopped the pass already, which stands, or it found the B7 emergency, whose
  status 3 stands (`reconcile: failed to release the lease: ...`).
- A pass that a workflow, a recovery or an operator runs has neither the
  job's order nor those three deadlines: one that fails there, or outlasts
  its step's own timeout, can stop a rollout or a recovery with a region
  drained. What tells the two apart is `CLOUD_RUN_EXECUTION`, which Cloud Run
  sets in the job and nothing else does.
- Right before it writes the derived names, and again before the regional
  names, a pass reads which instances are still running and, with the setting
  on, which of them their groups are deleting or abandoning, because the
  probes it writes those names from were started earlier. A group that cannot
  be read leaves nothing of its own region out, as in the pass's first read of
  the groups ("Instances a group is removing", above). When the list of
  running instances cannot be read, or answers what cannot be understood, no
  instance is taken to be gone: the job keeps those names' last-good records
  and exits 1, with no `[FAIL]` line, unless a read beside that one reached the
  phase's deadline, which has its own. A regional record whose own read fails,
  or reaches that deadline, keeps what it holds (`regional <name>: left as it
  is, unread: ...`). The regions are written in order: those before it without
  waiting for it, those after it in the time it leaves, until a write fails.
  The pass then fails as that read or write did.
  Any other pass, for the same reason as above, does not fail: then, or after
  10 s (`STAYING_READ_SECONDS`) without every answer, it logs `not using the
  ... probes started ahead, probing now`, probes the instances it began with
  where it writes each name, and goes on.
- Only two failures may wait for the next pass: a read that failed (the
  groups', or the record's own before any write), and a marker that alone
  could not be rewritten. Each is a warning while the record's marker is
  younger than eight minutes (`MEMBERSHIP_MARKER_ALERT_SECONDS`, 480 s) and,
  unless the groups could not be read, names the set the pass would publish
  (for a record it could not read, a marker for another set says the record
  holds a set the pass would not publish):
  `reconcile: WARNING: membership <name> not reconciled (<why>); its marker
  is N s old, and the next pass tries again`. The next pass does try again,
  and the collector still trusts the last-good record for at least seven
  minutes, three passes.
- Everything else is an error
  (`reconcile: ERROR: membership <name> not reconciled: <why>`): one of
  those two with a marker eight minutes old or one it cannot trust
  (missing, malformed, too far ahead of the clock, unreadable, or for
  another set), an A record not written after its retries, no instance left
  to publish, the phase's deadline, any failure on a strict pass (below),
  and any on a dry run. The canonical record is still reconciled (unless
  the canonical phase's own deadline cuts it short, or a drain that changed
  stops the pass), and the pass ends with the line
  `[FAIL] the gateway membership records were not all reconciled ...`, at
  the start of a stderr line as every fatal guard's is, and exits 4
  (`MEMBERSHIP_FAILED_STATUS`) when nothing else failed. With passes two
  minutes apart, a read failure that lasts pages on the first pass that sees
  the marker eight minutes old: under ten minutes after the record was last
  verified, and at least five before the collector refuses it. One that the
  next pass heals pages never.
- What pages on that line is quill-router's
  `infra/dns_reconciler_alerts.tf` (quill-router#3203): the log metric
  `dns_reconciler_fatal` (`textPayload=~"^\[FAIL\] "` on the job's log) and
  the policy "TR Gateway: the DNS reconciler stopped a pass on a [FAIL]
  guard". A pass that ends with 4 still releases the lease as a pass that
  succeeded, so the same file's stall policy ("no DNS reconciler pass has
  finished in ten minutes") does not fire on it. The order is: #3203 merged
  and applied, then this change live, then the collector
  (Lore-Hex/quill-router#3214), so that nothing reads the record before it
  is written and nothing fails on it before something pages.
- That alert's own text describes the guards that stop a pass before the
  canonical names. When it fires on this line instead, the
  `reconcile: ERROR: membership` lines above it say what failed, and the
  collector refuses the record once its marker is 15 minutes old, or at once
  if the record was changed without its marker. The canonical names were
  reconciled if the line ends "and were reconciled as usual"; without that,
  the canonical phase was cut short or the pass stopped before it, and the
  lines around it say which. The same alert fires on the two lines of the
  job's own deadlines (above): for the derived names, the NYTE, confidential
  and Trusted names that were not reconciled keep their last-good records;
  for the canonical phase, the canonical, mirror and regional names do.
- A dry run reads each marker and says what it would write
  (`reconcile: DRY-RUN membership marker <name> -> <value>`) or that it is
  current; a marker it cannot read is an error.
- A membership failure never stops or fails a rollout or a recovery. Every
  step and script that runs a pass goes through
  `tools/enclave-rollout-drain-lib.sh` (`reconcile_dns_pass`, or
  `reconcile_and_copy_backup_dns` before the Route 53 copy), which logs
  status 4 as a warning and goes on as after a pass that succeeded: the
  primary region's rollout steps, a recovery (`tools/recover-gcp-region.sh`,
  which restores the template and the drain state over it), the drain
  cleanup that ends a rollout, the five-minute workflow (so its later checks
  still run), the stockout drain, and the mode workflow. Every other failed
  pass, and every failed copy, still fails them; a copy that found nothing
  current handed over exits 5, its own status, never 4 ("The setting",
  above). A secondary roll goes on after it, as after any failed pass. The one exception is the mode workflow
  entering `only` (`--fail-on-membership`): its pass is strict
  (`--strict-membership`), so any membership record it could not reconcile
  fails it whatever the record's marker's age, and it runs the full copy and
  then fails with 4, since under `only` the collector has nothing but this
  record. The scheduled reconciler's `[FAIL]` line is what pages. A drain or
  setting that changed meanwhile stops the pass like any other write.
- No client connects to it and no certificate names it.

Rolling back. A reconciler from before this record does not write it, and
quill-router's receipt-key collector reads it in every setting. So before
rolling the reconciler back:

1. Leave `only` (**Set gateway balancer mode** with `mixed` or `off`).
2. Revert the collector change in quill-router (Lore-Hex/quill-router#3214)
   and deploy it. Otherwise collection stops succeeding within 15 minutes of
   the rollback, when the markers age out.
3. Roll back both writers: the workflows that run the reconciler from `main`
   (the five-minute workflow `.github/workflows/reconcile-enclave-dns.yml`,
   the rollouts and the recovery), by reverting this change on `main`, and
   the scheduled reconciler job, by **Deploy enclave DNS reconciler** from
   the reverted `main`. Then wait: for that deploy run to finish, and for
   every run of the five-minute workflow, a rollout or a recovery that
   started from a commit before the revert to finish or be cancelled. Any of
   them writes the record again on its next pass.
4. Then wait for, or cancel, every execution of the scheduled job that is
   still running the image from before the revert. The deploy changes the
   image of the executions that start after it, not of one already
   running, and its own check can finish while one is: the execution it
   starts finds the lease held and exits at once, as it should. The image
   the deploy set, and the executions that have not finished, with theirs:

   ```bash
   gcloud run jobs describe enclave-dns-reconciler --region=us-east4 --project=quill-cloud-proxy --format='value(spec.template.spec.template.spec.containers[0].image)'
   gcloud run jobs executions list --job=enclave-dns-reconciler --region=us-east4 --project=quill-cloud-proxy --filter='NOT status.completionTime:*' --format='table(metadata.name,status.startTime,spec.template.spec.containers[0].image)'
   ```

   An execution with any other image may still write the record. Wait
   until none is listed, or cancel each:

   ```bash
   gcloud run jobs executions cancel <execution> --region=us-east4 --project=quill-cloud-proxy
   ```

5. Only then delete the record and its marker at both names:

```bash
gcloud dns record-sets delete _gateway-vms.api.trustedrouter.com. --type=A --zone=trustedrouter-com --project=quill-cloud-proxy
gcloud dns record-sets delete _gateway-vms.api.trustedrouter.com. --type=TXT --zone=trustedrouter-com --project=quill-cloud-proxy
gcloud dns record-sets delete _gateway-vms.api.quillrouter.com. --type=A --zone=quillrouter-com --project=quill-cloud-proxy
gcloud dns record-sets delete _gateway-vms.api.quillrouter.com. --type=TXT --zone=quillrouter-com --project=quill-cloud-proxy
```

Rolling forward puts them back on the first pass.

Read it:

```bash
dig +short _gateway-vms.api.trustedrouter.com A | wc -l   # the instance count
dig +short _gateway-vms.api.trustedrouter.com TXT         # "v2 at=<unix seconds> set=<digest>"
```

Count the A answers; there is no need to paste them. Compare the marker's
time with `date +%s`, and its digest with the one computed above.

## Open interleavings

Two orders of events can leave a region marked drained while its backend is
at capacity 1. This change does not close either. Every pass with the setting
on finds that state and fails (`... must get no canonical traffic (drained,
pending or excluded) but its backend is at capacity 1`, the balancer
withdrawn, exit 1), and the deploy script refuses to roll the region. The
remedy for both is to run `--set-drain-region <region>` again: it takes the
backend to 0, waits, and records the drain from the record as it is then.

- **A drain lands between a clear's second read and its capacity write.** A
  clear reads the record again after it has attested the region and then
  restores capacity. If `--set-drain-region` for the same region runs in
  between, it finds the backend still at 0, so it writes nothing, skips the
  settle wait and records the drain; with nothing written meanwhile, the
  clear's write is not refused as stale, and it puts the backend at 1. The
  window is the clear's own capacity write, which can take most of a minute
  (38 s for the measured drain).
- **A mode-workflow re-dispatch during a hand-run drain's settle.** A drain
  run by hand does not take the deploy's concurrency group. While it waits
  out its settle time with the backend at 0 and the drain not yet recorded,
  a run of **Set gateway balancer mode** with `mixed` reads a record without
  that drain and brings every backend in line with it: that backend back to
  1. The drain is then recorded after its wait (or, if it is recorded before
  the workflow's last re-read, the workflow refuses, but the capacity it set
  stays). Do not dispatch the mode workflow while a drain run by hand is
  waiting.

## B7: the balancer took a caller's PROXY line

The gateway believes the PROXY line on a connection from the balancer, because
the balancer writes its own line first. The probe sends a line of its own and
then a TLS handshake. If that handshake completes, the balancer is not writing
its line: a caller could name any address to the failed sign-in limiter.

It runs in every reconcile pass while the setting is on (page from the
reconciler job's log line), and in every setting from the five-minute DNS
workflow, whose step then fails with a generic message.

1. Check that the balancer is withdrawn; the alarm does not say so. With the
   setting on, a pass that finds B7 takes the balancer's address out of the
   three names that can hold it: the canonical name, its mirror and the plain
   NYTE name. One that is stopped, or cut short by its deadline, before the
   rest of its check is in logs the alarm, exits 1 and leaves them as they
   were, and `--balancer-status` logs the alarm and changes nothing. So look in
   the scheduled job's log (newest line first) for a pass that logged
   `reconcile: BALANCER WITHDRAWN` and, after it, `APPLIED` or `already correct`
   for `canonical`, `compatibility mirror` and `NYTE API api.nytokenexchange.com.`:

   ```bash
   gcloud logging read 'resource.type="cloud_run_job" AND resource.labels.job_name="enclave-dns-reconciler"' \
     --project=quill-cloud-proxy --limit=1000 --freshness=10m --format='value(timestamp,textPayload)' \
     | grep -E 'B7|BALANCER WITHDRAWN|canonical|compatibility mirror|NYTE API'
   ```

   - If the pass that logged the alarm, or a later one, has, leave the setting;
     do not turn it back on by hand.
   - If neither of the next two passes (two minutes apart) has, set `off`
     ("The way back", above). It is never refused, and a pass under it runs no
     check of the balancer, so it logs no `BALANCER WITHDRAWN`: look for the
     other three lines. Below the floor, see "Below the floor" (above) for what
     `off` takes out there, and for what is left to do by hand.
   - If the setting was `off` already (`--balancer-mode`, above), look for
     those three lines alone.
2. Read the proxy: `gcloud compute target-tcp-proxies describe
   tr-gateway-tcp-proxy --global --format='value(proxyHeader)'` must print
   `PROXY_V1`. If it does not, find what changed it (audit log) and re-apply
   quill-router's infra root.
3. Never "fix" this by making gateways accept connections without a line.
4. While it stands, with the setting on, no gateway rollout starts: the
   deploy's own preflight and every reconcile step refuse.

## Drains

With the setting `off`, a drain is what it was: the region leaves the
canonical records. Until no canonical record holds the balancer's address
("The way back", above), it also does what it does with the setting on,
below.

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

To take a region out of the canonical records and the balancer by hand: an
operator drain (`--set-drain-region <region>`). The command changes the
balancer, as above, and records the drain. The canonical records normally
follow with the next successful pass at or above the floor. Below it, old
addresses can remain, though with the setting `off` a pass can switch a record
to a single instance that attests ("Below the floor", above). So read the
records before you rely on a drain. The region's own name
(`api-<region>.quillrouter.com`) stays, and a pass at or above the floor goes on
publishing the region's attested instances under it. To put the region back:
`--clear-drain-region`.

**Nothing checks that another region still serves.** The command drains the
last one as readily as any other. The passes that follow are then below the
floor. A canonical record that is the balancer's address alone, as under `only`,
stays, while no backend of the balancer takes new connections any more; a record
of instance addresses can go on naming the drained ones. So first confirm that
another region is there to carry the traffic:

- it is not drained itself (`--list-drain-regions`), and the last pass did not
  list it under `reconcile: excluding from canonical`, which also covers pending
  and explicitly excluded regions;
- its instances attest (the last pass's log);
- if the balancer is published, its backend is at a capacity above 0
  (`gcloud compute backend-services describe tr-gateway-backend --global`), and
  the balancer reports those instances healthy (`get-health` in place of
  `describe`). A region that is not drained can still be at capacity 0 (above).
  At least two such instances have to remain for the balancer to stay
  publishable.

## Rollouts

A rollout's steps and gates are the same in every setting. With the setting on,
the drain at the start of a region's roll also takes it out of the balancer,
and the clear after its gates puts it back.

- `tools/deploy-gcp-mig.sh` refuses to roll a region whose backend is not at
  capacity 0 while the balancer is published, `off` included while the
  canonical record, its mirror or the plain NYTE name (`api.nytokenexchange.com.`)
  still holds its address: under the readiness check a
  new instance takes balancer traffic once it has served one attestation,
  which is before the rollout's gates. Drain first.
- A deploy run from before this tooling cannot roll while the setting is on:
  its reconciler refuses the `v3` record, so it stops before its first drain.
  Do not re-run such a run. Cancel one that is queued before turning the
  setting on.
- The gates verify each instance by its own address. Nothing tests a region
  through the balancer's path before its clear restores its capacity, so the
  first region restored after a release is the canary for it ("Before a
  clear", above, which also says which designs for such a test do not work).

### Rollback

A rollback is a release
([gcp-enclave-emergency-rollout.md](./gcp-enclave-emergency-rollout.md)).
If the image you rolled back to is from before the floor, the clear
leaves the region out of the balancer, which is right: such an image closes
every connection from the balancer. Being from before readiness as well, it
answers `/ready` with `ok`, so the balancer's check also reports it
unhealthy.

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
  existing group that lacks it (keeping its other ports, which may share a
  name), and refuses to roll a group whose `tls` is another port or names
  more than one.
- A new region's group does not become a backend by itself. quill-router's
  Terraform ignores the backend set, so adding one is an operator's
  `gcloud compute backend-services add-backend` (at capacity 0, with the
  balancing mode the others have), followed by the edit of
  `local.gateway_groups` there. With the setting on, the clear at the end of
  the region's next rollout restores its capacity; turning the setting on
  brings every backend's capacity in line with the drain set.
- No group has an autoscaler today. `tools/gcp-mig-autoscaler.sh` suspends one
  before a region is drained and resumes it after the region is promoted,
  recovered or cleaned up, always to `ONLY_SCALE_OUT`, whatever the setting
  (it does not read it); the deploy script never resizes an autoscaled
  group; the stockout workflow detaches it first.
