# Settle outbox (enclave side)

The enclave parks a settle or refund it could not deliver as a GCS object
under `trustedrouter-settle-outbox/v1/pending/` (quill-router
`docs/design/durable-settle-outbox.md` §9.2; code
`enclave-go/internal/settleoutbox`). A sweeper in a sibling enclave replays
them. Infra: `infra/gcp/settle-outbox/main.tf`.

The sweeper lists one page of 100 objects a minute. It skips an object until
the store's own creation time (`timeCreated`, not the writing gateway's clock
or the object's `written_at`) is at least two minutes old
(`settleoutbox.DefaultMinAge`), without taking a lease or counting a failure.
That is longer than an original request the gateway gave up on normally runs,
and than a first retry that starts on time. It is no guarantee: an original
can wait for a worker thread at the router, which nothing bounds, and a retry
can wait behind others. Either can then meet a replay, and the router keeps
the first writer of the two. An object listed with no creation time, or one
that does not parse, does not wait.

## Copies of settles still being retried

An object is parked when the retry queue lets go of a job. Its reason says why:
`retry_exhausted`, `evicted`, `queue_full`, `queue_disabled` (the queue's size
is 0) or `shutdown`, which is also the reason for a request-path settle that was
still under way when the gateway stopped. Those are parked last: once the
outbox is done with everything the queue parked (stored, or given up on after
three tries), in what is left of its five seconds.

Until then, or until a retry gets an answer, only the gateway's memory has the
job. So a settle or refund that enters the queue is also copied to
`v1/copies/`, with the reason `first_failure`, in case the gateway dies. The
write is asked for before the first retry, which does not wait for it. When the
job has its answer, or its object is in `v1/pending/`, the gateway deletes the
copy. What is left there for long is therefore one of:

- the charge of a gateway that died;
- a copy whose deletion failed (`settle_outbox.copy_left`) or was cut short by a
  stop;
- the only copy of a job that the queue let go of, whose own object the writer
  refused (`settle_outbox.drop`) or could not store (`settle_outbox.lost` with
  the job's reason, not `first_failure`). The sweeper replays it, so the charge
  is not lost.

A job still being retried after two minutes has its copy replayed while it goes
on. The router keeps whichever comes first and answers the other as settled.

At most 1,024 copies wait or are written at once. Past that, a job gets no copy,
as before copies, and `settle_outbox.copy_skipped` is logged with the reason
`copies_full`. Its job goes on, and is parked when let go of, as before.

Each gateway runs a second sweeper for the copies. It works as the first one
does, with leases under `v1/copy-lease/` and up to 1,000 objects a minute, most
of which it skips as too young. It files what it replays in the same
`v1/done/`, `v1/dead/` and `v1/quarantine/`, and its log lines have an `owner`
that starts with `copy_sweeper_`. The router answers the copy of a charge it has
already with that charge.

Copies take nothing that parked objects need: no flush waits for one, and they
have connections of their own. They use the Cloud Storage token that the Batch
worker in the same gateway has at hand, and never ask for one. That worker looks
at its bucket every five seconds while it is idle, and less often while it runs
jobs, so now and then there is no token for some seconds. A copy is tried three
times within a second of its turn, or 16 seconds if the store does not answer,
and then logged as `settle_outbox.lost` with the reason `first_failure`. The job
goes on as before copies, and is parked when it is let go of: its charge is lost
only if that object is lost too, or if the gateway dies before it parks the
job, as before copies. A sweep without a token is logged as
`settle_outbox.sweep_failed`, and the next one comes a minute later.

There are no copies in a gateway without a Batch worker (`copies=false` in its
`enclave.settle_outbox_started` and `enclave.settle_outbox_sweeper_started`
lines), nor of a Batch item that fails while the gateway is still starting,
before the outbox is ready.

**Rolling back** to a release without copies leaves what is in `v1/copies/`
there: nothing lists it any more. Wait until no gateway writes copies, then move
what is left to `v1/pending/` under the same names, where the older sweeper
replays it.

## Flags

- `QUILL_SETTLE_OUTBOX_BUCKET=<bucket>`: the store. Enclaves park; nothing
  replays.
- `QUILL_SETTLE_OUTBOX_SWEEP=on`: the sweeper, in addition to the bucket.

**Hard rule: never set `QUILL_SETTLE_OUTBOX_SWEEP=on` before quill-router's
R3 (X-TR-Boot-Auth verified on `/internal/gateway/settle` and `/refund` when
present) is deployed on the plane the sweeper replays to.** Until then the
router accepts any shaped header under the sweeper's own internal token, so
an object created by any pool-admitted workload would settle as trusted. The
sweeper refuses unsigned objects itself; only the router can refuse a forged
signature. R3 is quill-router PR #2048 (`e4/r3-terminal-boot-auth`): its
refusal is HTTP 401, `error.type` `unauthorized`, `error.reason`
`boot_not_accepted` (`settleoutbox.BootAuthRefusedReason`); confirm the
deployed router answers that before enabling.

## Enabling

The store is on for the GCP fleet: `tools/deploy-gcp-mig.sh` defaults
`QUILL_SETTLE_OUTBOX_BUCKET` to `quill-cloud-proxy-settle-outbox` (the
`bucket_name` default in `infra/gcp/settle-outbox/main.tf`) and puts
`tee-env-QUILL_SETTLE_OUTBOX_BUCKET=<bucket>` on every instance template
(PR #599). Order of operations, which that PR did not change:

1. Apply `infra/gcp/settle-outbox` (bucket, `objectCreator` for the pool,
   the sweeper role, the alert) before a template carries the entry. An
   enclave that parks into a bucket it cannot write to logs
   `settle_outbox.write_failed` and then `settle_outbox.lost`, while its
   boot registration already declared `capabilities.settle_outbox=true`.
2. Merging the PR rolls the fleet. Evidence per boot in
   `tools/dx/enclave-logs.sh`: `enclave.settle_outbox_started
   bucket="quill-cloud-proxy-settle-outbox" boot_signed=true copies=true`.
   `capabilities.settle_outbox=true` is a field of the boot registration the
   enclave sends to the control plane; read it there. It is not a line that
   `enclave-logs.sh` prints.
3. Confidential Space refuses a template that supplies a tee-env name the
   image's `tee.launch_policy.allow_env_override` label does not list. So do
   not pin a pre-label image (for example `gcp-release-72be94e6`) while the
   bucket tee-env is set: the launch would be refused. To roll back to an
   image older than the label that admits the variable, export
   `QUILL_SETTLE_OUTBOX_BUCKET=` (empty); the script then leaves the entry
   out.

## Enabling the sweeper (last step)

For the measured GCP multi image, the bucket and sweep switch are pinned in
the image. Use the [measured-profile runbook](gcp-measured-launch-profile.md)
for paging, promotion and rollback. The tee-env procedure below records the
original E4 rollout and is not an override for that image.

`tools/deploy-gcp-mig.sh` defaults `QUILL_SETTLE_OUTBOX_SWEEP` to `on` (the
no-colon form, like the bucket) and appends
`|tee-env-QUILL_SETTLE_OUTBOX_SWEEP=on` right after the bucket entry on every
instance template. This is the last E4 step. Do not merge it until all of
these hold:

1. `infra/gcp/settle-outbox` is applied: bucket, both roles (writer and
   sweeper), and the metric and alert with a notification channel.
2. The store PR (#599) is merged and its rollout is complete: every boot logs
   `enclave.settle_outbox_started`.
3. The label PR (#600) is merged and the SERVING image carries
   `QUILL_SETTLE_OUTBOX_SWEEP` in `allow_env_override`
   (`Dockerfile.enclave.gcp.multi` and `Dockerfile.enclave.gcp.anthropic`).
   Confidential Space refuses a launch whose tee-env name the label omits.
4. Router R3 (quill-router #2048, a75ed9ffa) is deployed on the plane the
   enclaves settle against (hard rule above). GCP: done 2026-10-25 01:03Z.
5. A reviewer has re-checked the change.

Merging rolls the fleet. Evidence per boot (`tools/dx/enclave-logs.sh`):
`settle_outbox.sweep ...` counter lines, no
`enclave.settle_outbox_sweeper_disabled`, and `dead=` and `quarantined=` at 0.

Rollback: export `QUILL_SETTLE_OUTBOX_SWEEP=` (empty) and redeploy; the script
then leaves the entry out. Clearing the bucket alone is not enough to stay
launchable on a pre-label image: clear both variables.

## What to expect in the logs while the sweeper is off (sweep unset)

With no bucket, each boot logs `enclave.settle_outbox_disabled reason=no_bucket`
(or `reason=<error> bucket=<name>` if the store could not be built). With the
bucket set and the sweep unset, each boot logs
`enclave.settle_outbox_sweeper_disabled reason=sweep_off`. Other disabled
reasons are `no_outbox` (sweep set, no bucket) and `no_control_plane`. These
negative lines are the signal that the feature is off; the absence of
`settle_outbox.` counter lines is expected.

## When the alert fires

The alert (`google_monitoring_alert_policy.settle_outbox_attention`) pages on
a sweep counter line with `dead=` or `quarantined=` above zero, or on
`settle_outbox.sweep_sender_refused`. Read the lines with
`tools/dx/enclave-logs.sh` and grep `settle_outbox.`.

- `v1/dead/`: the router refused the authorization (404: never seen or past
  retention; 409: a retired settlement kind). The object holds the exact
  terminal bytes; decide with billing whether a manual charge is due. Never
  auto-deleted.
- `v1/quarantine/`: unsigned or malformed envelope, a `boot_kid` that
  disagrees with the header, or the router refused the boot auth. Do not
  replay it as trusted. Never auto-deleted.
- `settle_outbox.sweep_sender_refused`: the router refused the sweeper's
  internal token (not the object), or answered a 401/403 that is neither
  that nor R3's boot-auth refusal (`type=` and `reason=` in the line say
  which). The sweeper stops the page, releases the lease and pauses for one
  lease (2 min). Fix the token or read the router's answer; the backlog
  stays pending and is replayed afterwards.
- To re-park an object by hand, copy it back under `v1/pending/` with the
  same name. Objects are immutable bytes; never edit one.
