# Enclave deploy debugging

When the GHA workflow `deploy-enclave-gcp.yml` fails or rolls back,
walk through these checks before guessing.

For any active deploy, keep
[enclave-deploy-monitoring-checklist.md](./enclave-deploy-monitoring-checklist.md)
open beside this runbook. Debugging starts with what the public API
and direct backend IPs are actually serving, not with the workflow's
current step name.

Section 11, "Removing or replacing a gateway machine", takes precedence
over any checklist advice to replace a gateway by hand, roll back or
follow an emergency procedure, including procedures it links to.

## Quick triage

```bash
gh run list --workflow=deploy-enclave-gcp.yml --limit=3
gh run view <run-id> --log-failed | tail -50
```

Find the FIRST step that errored — later steps' errors are usually
cascades.

## Failure modes (catalog)

These are real failures we've hit. Sorted by frequency. Each entry:
**symptom → root cause → fix.**

### 1. Build step: `exec format error`

```
Step #0: exec /bin/sh: exec format error
```

The Dockerfile pins a base image to a single-arch (arm64) digest.
Cloud Build runs amd64. Without QEMU, docker can't run an arm64
builder. **Fix:** the workflow's build step already installs QEMU via
`tonistiigi/binfmt --install arm64,amd64` and uses `docker buildx`.
If this regresses, restore those lines in
`.github/workflows/deploy-enclave-gcp.yml` → `Build enclave image via
Cloud Build` step.

### 2. Build step: `gcloud.builds.submit` exit 1 with "Viewer/Owner"

```
The build is running, and logs are being written to the default logs bucket.
This tool can only stream logs if you are Viewer/Owner of the project
```

Cloud Build itself succeeded (`gcloud builds describe <id>` will show
SUCCESS). The CLI exited because it can't *stream* logs without
project Viewer. **Fix already in place:** the workflow uses
`--async` + a status poll loop. If you see this re-emerge, ensure
the build invocation has `--async --format='value(id)'`.

### 3. Build step: `--tag and --config are mutually exclusive`

The first `gcloud builds submit` revision tried `--tag` AND
`--config=-` together. **Fix:** the workflow uses only `--config=`
with a heredoc cloudbuild.yaml. Tag is set inside the config via
substitutions.

### 4. Rollout: `usage: tools/deploy-gcp-mig.sh <region>`

Script needs the region as a positional arg. **Fix:** the workflow
rolls all four GCP regions explicitly — `us-central1`, `europe-west4`,
`us-east4`, and `us-west1`, in that order — each as its own staged step
(`southamerica-east1` is retired). A new region needs more than a rollout step:
the reconciler ignores a region that neither inventory lists, a region whose MIG
does not exist yet starts in `tools/gcp-enclave-migs-pending.txt` (regional
hostname only), and it gets canonical traffic only once it is in
`tools/gcp-enclave-migs.txt`. Follow README → "Adding a gateway region".

### 4b. Build job: `configured GCP enclave MIG inventory does not match production`

`tools/gcp_enclave_inventory.py check` compares production's
`quill-enclave-mig-*` MIGs with the two inventory files before anything is
built, and prints which rule broke:

- **`production MIG <region>:<mig> is in neither inventory`** — someone created
  a MIG by hand, or a retired one was never deleted. If it is meant to exist,
  list it (pending if it is being bootstrapped). Do not delete it directly:
  its instances may run an image that the custody list names and hold a key
  that no check sees. It is removed only as section 11 says under
  "Removing or replacing a gateway machine": by the guarded removal by
  name. While that procedure is not available, defer the removal: the
  group stays, and so does this refusal.
- **`main inventory MIG <region>:<mig> does not exist in production`** — a
  serving region's MIG is gone, or a region was added to
  `tools/gcp-enclave-migs.txt` before its first deploy. Only
  `tools/gcp-enclave-migs-pending.txt` may name a MIG that does not exist yet.

The rollout job repeats the listing in "Capture pre-rollout templates" and
refuses to roll on the same mismatch.

### 5. Rollout: `set API_HOST=...`

```
tools/deploy-gcp-mig.sh: line 64: API_HOST: set API_HOST=api.quillrouter.com
```

Each region needs `API_HOST` exported (the comma-separated SNIs the enclave's
`autocert` HostWhitelist accepts). **Every region must include the canonical
names**, not just its regional one — the reconciler attests over
`api.quillrouter.com`/`api.trustedrouter.com`, so a regional-only `API_HOST`
makes the enclave reject the canonical SNI (TLS internal error) and the region
drops out of DNS. The workflow sets, per region,
`api.quillrouter.com,api-<region>.quillrouter.com,api.trustedrouter.com`
(e.g. `api.quillrouter.com,api-europe-west4.quillrouter.com,api.trustedrouter.com`
for eu).

### 6. Rollout: new instances never appear in DNS

Symptom: the MIG rolled new instances but `api.trustedrouter.com` still resolves
to the old IPs; new instances aren't being picked up.

No API name resolves to a load balancer (see README → Current architecture: one
exists, unpublished, and the reconciler's balancer setting is `off`). DNS
membership is owned by the `enclave-dns-reconciler` job: it attests each
instance by IP and publishes only the ones that pass. So
"new instance not in DNS" means **the reconciler hasn't attested it healthy** —
either it's still booting, or it fails attestation. (One exception is by design:
a region listed only in `tools/gcp-enclave-migs-pending.txt` is published under
`api-<region>.quillrouter.com` and never in `api.trustedrouter.com`; the
reconciler logs `pending regions get regional DNS only, never canonical`.)
Check both directly:

```bash
# A) Does the reconciler see + accept it? (its log lists each instance ok/FAIL)
gcloud run jobs execute enclave-dns-reconciler --region=us-east4 --project=quill-cloud-proxy --wait
gcloud logging read 'resource.type="cloud_run_job" AND resource.labels.job_name="enclave-dns-reconciler"' \
  --project=quill-cloud-proxy --limit=20 --freshness=10m --format='value(textPayload)'

# B) Probe the new instance's /attestation directly over the canonical SNI
for ip in <new-instance-ip-1> <new-instance-ip-2>; do
  curl -sS -o /dev/null -w 'attestation %{http_code} %{time_total}\n' \
    --resolve api.trustedrouter.com:443:${ip} \
    --max-time 12 "https://api.trustedrouter.com/attestation?nonce=$(openssl rand -hex 16)" || true
done
```

If `/attestation` is **connection-refused** the enclave isn't serving yet (still
booting — wait). A **`TLSV1_ALERT_INTERNAL_ERROR`** means `autocert` rejected the
canonical SNI — the instance's `API_HOST` is missing the canonical names (see
#5). A **500** means the Confidential Space teeserver couldn't mint the
attestation token (usually a wedged launcher). Do not recreate the VM by hand:
it is replaced only as section 11 says under "Removing or replacing a gateway
machine" (see also #7). The
common boot-failure substrings to look for in the workload's output: same list
as below. A **503 "Attestation issuer temporarily unavailable"** means a token
mint waited past the enclave's token queue budget; look for
`attestation.gcp_issuer outcome=` lines (below) and check whether the issuer
itself was slow.

For the [measured GCP multi profile](gcp-measured-launch-profile.md), workload
stdout/stderr do not leave the VM. Do not enable serial redirection to debug
it. Inspect the launcher's own errors, per-origin TLS/attestation probes and
control-plane counters. The older `jsonPayload.message` diagnostic examples
apply only to historical images that exported workload output. The absence of
workload logs is not evidence that a gate passed.

Rerank is enabled in the measured GCP multi image. Changing it requires a
new measured release. Other clouds and GCP image variants are unchanged.

Common substring → cause:

- **`env var ... is not allowed to be overridden on this image`** —
  Confidential Space launch policy `tee.launch_policy.allow_env_override`
  rejected the template. For the production multi image, correct the request or
  update the measured profile through a reviewed release; do not widen the label.
- **`bootstrap/gcp: ... key: secret fetch http 403`** — the workload
  SA (`quill-workload@…`) doesn't have access to the named secret.
  Common when adding a new provider:
  ```bash
  gcloud secrets add-iam-policy-binding trustedrouter-<provider>-api-key \
    --member="serviceAccount:quill-workload@quill-cloud-proxy.iam.gserviceaccount.com" \
    --role=roles/secretmanager.secretAccessor
  ```
- **`workload finished with a non-zero return code`** without a
  preceding error — pull more lines, the actual error is usually
  10–20 lines before this.

### 6b. Public attestation fails while health passes

Symptom: `/health` returns `200` from the storage-free enclave liveness path, but
`/attestation` returns non-200 or the verifier fails.

This is a trust-critical failure. Do not rely on provider smoke alone.
Run:

```bash
DIGEST="$(cat trust-page/image-digest-gcp.txt)"

uv run --script tools/verify-attestation.py \
  --api-host api.trustedrouter.com \
  --expect-digest "${DIGEST}" \
  --samples 4
```

Common cause:

- **Wrong or missing TLS cert binding** — `/attestation` must bind the
  cert selected on the same TLS connection. A process-global cert
  cache is not acceptable when serving multiple SNI hostnames.
- **Debug Confidential Space image** — verifier must reject
  `dbgstat=enabled`. Production deploys must use
  `CSP_IMAGE_FAMILY=confidential-space`, not
  `confidential-space-debug`.

### 7. Rollout: MIG rolling but no instances replaced

Symptom: `gcloud compute instance-groups managed describe` shows
`isStable: false, versionTarget.isReached: false` and stays there.

The MIGs have **no autohealing** (the reconciler is the health authority), so
this is *not* a health-check kill-loop. A genuinely stuck roll is almost always
**Confidential VM capacity**: the surge instance can't be created
(`c3`/TDX can stock out independently in each of the four regions, and zone by
zone) — check
`list-errors` for a stockout. If instead the new VMs came up but won't attest,
fix that first (see #6).

Neither a stockout nor a wedged launcher is a reason to remove or replace
gateways by hand: `recreate-instances` replaces the VMs it is given and
asks nobody which epochs' keys they hold. Wait until the cause is gone and
the zone has capacity again, and release again. Or let the workflow
"Relieve enclave MIG zone stockout" take the gateways out of the zone: first
see section 11, "Removing or replacing a gateway machine".

### 8. Smoke test: `provider error` HTTP 502

The MIG rolled, instances are HEALTHY, but inference returns 502.
Means the enclave's provider client is failing. Common when adding a
new provider:

- **Together / open-weight provider**: `Unable to access model X` →
  TR sent the OpenRouter-canonical model id to a provider that uses
  its own naming. Add a translation in
  `enclave-go/internal/llm/byok.go` `togetherModelMap` (or the
  per-provider equivalent).
- **All providers failing 502**: TR control plane authorized a route
  but the enclave doesn't have that provider compiled in. Check
  `enclave-go/internal/llm/multi.go` switch has a case for the
  provider slug. The error message names which compiled providers
  were available — scan for that.

### 9. Trust page commit succeeds but Pages publish fails

Symptom: `publish-trust-page` job fails after `rollout` succeeded.

- **Pages not enabled**: repo Settings → Pages → Source: GitHub
  Actions. One-time per repo.
- **DNS not resolving** for `trust.trustedrouter.com`: ok, the page
  is still served at `<owner>.github.io/<repo>/`. Custom domain just
  hasn't propagated yet.
- **`actions/configure-pages@v5` errors**: usually a workflow
  permissions issue. The workflow needs `pages: write` and
  `id-token: write` at the workflow level (already set).

### 10. Rollout: the check before the last wave did not pass

In the blocking stage, the `Roll Europe and US East GCP MIGs in parallel`
step stops if it cannot record its start time or prove continuity. Look
for `release continuity refused (<reason>)` or a line that starts with
`last-wave check:`.

The step ends with a read-only check
(`tools/last-wave-continuity.sh`, design: `docs/design/sealed-batches-first-launch.md`,
"The release interlock"). Europe and US East are promoted by then, and
nothing in US West is replaced yet. Every epoch that was live at the
release's entry and has not expired, and every epoch a US West instance
holds, has to be proven by two instances outside US West that nothing is
replacing. A failed start mark stops the step before either region
rolls. A failed check leaves the promoted regions in place. Both stop
the rollout before US West. The shared reservation stays held pending
verified recovery, and trust stays transitional. Recovery within a wave
continues to use its own procedure.

- **`insufficient_outside_holders`**: fewer than two settled instances
  outside US West prove some epoch. That can be an epoch of the release's
  entry that no US West instance holds any more. Read who holds what with
  `tools/sealing_key_check.py monitor` (read-only). An instance that is
  being created or recreated, that is not on its group's template, or that
  is draining does not count.
- **`proof_incomplete`**: a US West instance gave no complete signed answer
  within five minutes; or the signed answers did not agree about one epoch.
  Within one round that is its possession key or the end of its open
  window. From one round to the next, and against the release's entry, it
  is the end of its open window alone: a possession key is not compared
  across rounds. A disagreement ends the check at once and is not asked
  again.
- **`invalid_fleet`**, **`fleet_changed`**: the US West group was not
  settled, the inventory could not be read whole (a gateway machine in no
  group, a group with two versions), or it moved under every round of the
  check.
- **`list_unavailable`**, **`list_mismatch`**, **`list_expired`**: the two
  trust hosts did not serve the release's custody list.
- `no cosign with the pinned checksum`, `the verifier's runtime could not
  be prepared`: the check's own tools could not be fetched. Nothing was
  asked of the fleet.
- `its step left it no time`: the check ends at the wave's forward
  deadline and four minutes after it, and after ten minutes at most. It
  takes none of the job's hold budget: a wave that held, and ran past its
  forward deadline into that time, leaves it less time or none.
- `the start of its step is not known`, `the forward deadline of its step
  is not known`: the step did not hand the check what it counts with.
  That is a fault of the workflow, not of the fleet.

### 11. Release entry or exit: `continuity-before` or `continuity-after` refused

Symptom: one of the two jobs fails with
`release continuity refused (<reason>)`. They are the entry and the exit
of the release interlock (`tools/release_continuity.py`, design:
`docs/design/sealed-batches-first-launch.md`, "The release interlock").
Each asks in rounds until one round passes or its time is over, and
prints the reason of its last round.

**Entry, `continuity-before`.** Nothing of the fleet was replaced. The
cloud is admitted by then, so the reservation is retained as after any
failed rollout. The job asks every instance for a fresh signed answer
and reads the custody list on both trust hosts, for at most twenty-five
minutes.

- **`list_single_image`**: the list names one image only. That is a
  release of the image that is already the only one listed, and it is
  refused at once: under such a list nothing keeps an instance from
  making an epoch during the rollout. Release a new image instead.
- **`list_not_own`**: the list on the trust hosts was issued from another
  policy than this release's transitional one. The check waits for the
  release's own list. When it never came, read the run that issues the
  list.
- **`list_not_adopted`**: an instance's attested document does not name
  the release's list yet. Instances fetch the list on their own
  schedule; one that never adopts it is the fault to look for.
- **`insufficient_holders`**: fewer than two instances prove some epoch.
- **`insufficient_last_wave_holders`**: fewer than two instances of US
  West prove some epoch.
- **`proof_incomplete`**: an instance gave no complete signed answer, or
  one is draining. Or two answers described one epoch differently, or
  the end of an epoch's open window changed from one round to the next:
  either ends the check at once.
- **`invalid_fleet`**: a group was not settled, or the inventory could
  not be read whole.
- **`fleet_changed`**: the inventory at the end of a round could not be
  read, or was not the one of its start.
- **`list_unavailable`**, **`list_expired`**: the two trust hosts did not
  serve one valid list, or the policy it was issued from could not be
  read.
- **`list_mismatch`**: the two hosts serve different lists, or lists
  signed at different commits; or the list lacks the release's image or
  the image of a running instance.
- **`deadline_exceeded`**: the time ended inside a read. The reason of
  the round before it is not printed, and the check logs nothing of its
  single reads.

`list_not_adopted` and the two `insufficient_` reasons are judged only
while an epoch is live. Any other reason (`invalid_arguments`,
`clock_error`, `nonce_reused`, `envelope_too_large`, `internal_error`)
is a fault of the job or its runner, not of the fleet.

**Machines outside the inventory.** In the blocking stage, entry checks
the project's machines once both inventories agree and the round's
other checks have passed. The signed list must still be fresh after
those reads. An incomplete listing or a listed machine outside the
inventory fails the round, even when no epoch is live. If no round
passes, entry issues no baseline and the reservation stays held.

For `outside_inventory`, a machine outside the inventoried groups has
a workload image reference. Check which of these conditions holds.

- its image is one the list names: by its digest, or by a release's
  own tag that the registry resolves to a listed image;
- its image is named by a reference of neither form below, so it
  cannot be told;
- the registry did not resolve its release tag, or not in the thirty
  seconds one judgement has;
- more than four release tags outside the inventory would have had to
  be resolved.

In each case the rule counts the image as listed, because such a
machine could hold a key that no check sees. The rule knows the two
forms of reference that the release's own templates have:

- a reference pinned by digest: a name of at most 384 characters of
  letters, digits and `._/:-`, then `@sha256:` and 64 lower-case hex
  digits. It is judged by that digest alone, whatever the name.
- a release's own tag:
  `us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi:gcp-release-`
  and 7 to 40 lower-case hex digits. The registry resolves it.

A reference of any other form cannot be told, even one that a registry
would take, such as a registry written as a bracketed address with a
port, or a longer name before the digest: it counts as listed, so the
rule refuses it. List machines with a workload image using the same
settings as entry. If a zone cannot be reached, the listing fails.
For this command, gcloud keeps no log file of what it read and sends
no usage report.

```
CLOUDSDK_COMPUTE_ALLOW_PARTIAL_ERROR=false CLOUDSDK_CORE_DISABLE_FILE_LOGGING=true \
  CLOUDSDK_CORE_DISABLE_USAGE_REPORTING=true \
  gcloud compute instances list --project=quill-cloud-proxy --quiet \
  --flatten='metadata.items[]' \
  --filter='metadata.items.key~^tee-image-reference$' \
  --format='table(zone.basename(),id,metadata.items.value)'
```

It prints each machine's zone, number and image reference, and nothing
else of it. A listing that failed, or ended with an error such as
`Some requests did not succeed`, concludes nothing, even when it
printed rows first: they are a part of the project only. Read again.
The check reads the same listing with two checks more, and entry
reports `(invalid_fleet)` for a listing that fails either. It takes at
most 257 rows (`--limit=257`): more than 256 means that more pages
follow than it reads, so a listing by hand of more than 256 rows is one
the check could not have read whole. And it reads the rows as
JSON (`--format=json(zone,id,metadata.items.key,metadata.items.value)`)
that must parse, with exactly a zone, a number and one item whose key
is `tee-image-reference` and whose value is a string, in every row.
Then compare the zone and number of each row with the instances of the
groups that the check counts: each region's group in
`tools/gcp-enclave-migs.txt` and in `tools/gcp-enclave-migs-pending.txt`.
A pending region's group is created by its first rollout and may not
exist yet; until it does, it has no instances. For each group:

```
gcloud compute instance-groups managed list-instances <group> --region=<region> \
  --project=quill-cloud-proxy --format='table(instance.scope(zones).segment(0):label=ZONE,id)'
```

A row of the listing that is no instance of these groups is a machine
outside the inventory.

That the rule lists a machine is no reason to remove it. It is removed
only as "Removing or replacing a gateway machine" below says. A group
that has to stay cannot simply be written into the inventory either:
the inventory takes one group for a region and only names of the
gateway's form (`tools/gcp_enclave_inventory.py`), so taking a second
group in is a planned change of the inventory and of everything that
reads it.

An `invalid_fleet` refusal can also mean that a zone was not reached,
the listing failed or ran out of time, it did not show every machine of
the inventory, or a row of another key came through its filter. A
`deadline_exceeded` result alone gives no evidence that the listing
finished.

Each machine listing or digest read gives gcloud a process group of
its own. Each command has at most twenty seconds, including startup and
validation. The judgement ends thirty seconds after it starts or when
the caller's time ends, whichever comes first. Late answers are refused.

On completion, failure or timeout the reader signals the whole group.
If that fails, it signals the leader and retries the group before
reaping the leader. It waits at most two seconds for reaping and
refuses the read if cleanup remains unconfirmed. A process start that
takes longer than the remaining time can delay cleanup until it returns.
The runner must clear any survivors at the end of the job, including
processes that could not be signalled, processes that left the group
in the same session or another, and reads interrupted by a forced
step timeout or job cancellation. The observer settings disable
gcloud's separate usage report.

**Removing or replacing a gateway machine.** A gateway machine may hold
the key of an epoch. So none is removed or replaced by hand, and this
runbook has no command for it. A gateway of an inventoried group is
replaced by a release that passes the interlock: its rollout replaces the
group under the checks at entry, before the last wave and at the exit.
Outside a release, one thing removes such a gateway: the workflow "Relieve
enclave MIG zone stockout", the guarded removal by name of the design
(`docs/design/sealed-batches-first-launch.md`, "Removals outside a
release"). The same workflow shuts down the US Central standby, which is
in no inventory. For any other machine outside the inventory there is no
such procedure yet, and its removal waits. This is the one rule for every
route of this runbook that removes or replaces a gateway: a machine
outside the inventory (above), a MIG in neither inventory (4b), a wedged
launcher (6, 7), a zone without capacity (7) and a rollback (Recovery,
below). No other way is safe.

**Before you start that workflow** for a gateway of the inventory, see that
the other regions can serve without this one, because it drains the region
before it asks about the keys. At least two instances of other regions have
to attest, not counting a region that is drained or an instance that its
group is deleting or abandoning. While a client can still have the
balancer's address, at least two of these have to be `HEALTHY` behind
backends with capacity above 0
([gateway-balancer.md](./gateway-balancer.md)). Otherwise repair that first.

The workflow waits until no release of this repository runs. Before it
deletes a gateway, it asks every gateway of the inventory that it can reach
for a fresh proof of the keys it holds. Every key that one of them proved,
and that has not expired, must be held by two gateways that stay.

- **`relieve`** empties one zone. It adds as many gateways as the group has
  in that zone, and deletes those of the zone once all others attest. It is
  made for a stable group whose VMs all run. For a group whose rollout is
  stuck, or that has failures in two zones, there is no guarded way yet.
- **`remove-vm`** deletes one named VM of a group that is larger than
  `target_size`, if `target_size` others attest. It also takes back a slot
  that never got a VM, which holds no key.
- **`remove-standby`** shuts down the US Central standby
  ([us-central1-two-zone-standby.md](./us-central1-two-zone-standby.md),
  "Removing it"). It drains no region, and of the inputs it heeds only
  `silent`.

A run of the first two modes that fails before it deletes can leave the
group enlarged, which is safe. The same run again goes on from there. It
refuses because of the size when an added VM is in the full zone as well.
Then take back each VM that was added, by its name with `remove-vm`, until
the group has `target_size` again, and start anew. At its end the workflow
tries to put the region back, also after a refusal: read in the log of that
step whether the region and its backend in the balancer are back.

**A gateway that gives no signed answer**, or that cannot be asked for one.
No release gets past entry while the inventory has one, and the workflow does
not delete it, because it cannot be told which keys it holds. If it cannot be
repaired, a person can decide to let it go, with the input `silent`, which
counts for every gateway that the run deletes. It then goes after five looks
in which it gave no answer that verifies and two gateways that stay did, if
the rule above holds for every key that the others proved.

A key that nobody else holds is lost with it, and so is every unfinished
batch that was sealed to that key. A gateway first offers a key to clients
when it knows of a holder in every region it hears from. But such a holder
can have lost its copy since it signed, even before that first offer, or it
goes in the same run, or the gateway was cut off from the other regions.
Nothing here proves that this has not happened. A run knows nothing of the
runs before it either: if one was refused, or failed, because too few of the
gateways that stay hold a key, `silent` could lose that key. So wait until it
has expired (the log says when), or decide that it may be lost.

**A gateway that carries an old drain.** A release writes the metadata value
`tr-sealing-drain` to the gateways that it replaces, and clears what is left
when it ends. A value that is left all the same makes entry refuse
(`invalid_fleet`), and the job that would clear it runs only after entry.
That needs no removal. Let nobody start or re-run a release until this is
done (a merge to `main` can start one), and see that none is under way: this
has to list no run, and no error.

```
for status in requested queued waiting pending in_progress; do
  gh run list --workflow deploy-enclave-gcp.yml --status "$status"
done
```

Then, in a checkout of `main`, with an account that may set the metadata:

```
python3 tools/release_custody.py drain-cleanup --run-id <the release that wrote it>
```

It clears every value of the form `release:<number>`, not only that of the
run that is named, on VMs of a stable group that run the group's template
with no action pending. A value of another form is named and stays. The
command ends with status 0 in any case: read what it prints, and repeat it
when what kept it from a VM is over.

**Exit, `continuity-after`.** Every region is rolled. The job reads the
baseline that the entry wrote and waits at most four minutes. It can end
with `proof_incomplete`, `invalid_fleet`, `fleet_changed`,
`list_unavailable`, `list_mismatch`, `list_expired` and
`deadline_exceeded` as above, and with two reasons of its own:

- **`image_mismatch`**: an instance does not run the release's image.
- **`coverage_incomplete`**: an instance does not hold every epoch that
  counts. Those are the epochs that were live at the release's entry
  and every epoch that any instance proved to the exit itself, each
  until its open window ends. An epoch that appeared during the release
  counts too, also when the entry found none.

`invalid_binding` or `binding_mismatch` at the exit means the baseline
handed to the job is not the one its entry wrote: a fault of the
workflow.

Read who holds what with `tools/sealing_key_check.py monitor`
(read-only). Do not re-run the failed run. Once the cause is gone and
the reservation is recovered, dispatch a new release.

## Recovery: rollback without GHA

Do not roll a MIG by hand. `tools/deploy-gcp-mig.sh` run outside the
release workflow replaces every gateway of a group without the
interlock: nothing is checked at entry, before the last wave or at the
exit, so the key of an epoch that only the replaced machines held can
be lost. A rollback is a release of the image to go back to, dispatched
once GHA can deploy again, and it passes the interlock like any other.
Until then the rollback waits (section 11, "Removing or replacing a
gateway machine").

## After fixing

If the failure mode wasn't already in this runbook, **add it**.
Failure-mode coverage compounds — every captured one is 30 min the
next person doesn't have to spend re-discovering.
