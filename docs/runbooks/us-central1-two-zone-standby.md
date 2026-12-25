# US Central capacity recovery

The original regional gateway group includes zone `f`. Its zone list cannot
be edited. Do not detach its autoscaler, resize it to four to make a release
look green, or run the stable-group stockout tool against a recovering group.

**Isolated qualification.** Dispatch `stage-central-bc.yml` on main with the
old group's verified instance template and its published image digest. Run once
without `apply` first. The applying job uses the shared GCP release lease. It
clones the template into an immutable dark template: the only changes are
the template name and the network tag. Never print or upload template metadata.
The new `tr-central-bc-standby` group has the original target size, uses only
`us-central1-b,c`, and has the production autoscaling policy suspended for
qualification. A re-run refuses conflicting resources rather than adopting
them. The original group, its autoscaler, the release measurements, TLS
permissions, DNS and balancer membership are untouched.

The candidate tag is not the DNS discovery tag. The standby is not attached
to a backend service. Only the qualifying runner's IPv4 /32 gets temporary
external TLS access. The job removes its rule on exit. After a killed runner
check for a leftover `tr-central-bc-gate-RUN-ATTEMPT` rule and remove just
that rule. Check for billable standby instances even on failure; they are not
automatically deleted. The receipt must cover both zones, the exact same
instances before and after the gate, direct TLS-bound attestation, a terminal
stream and its settlement. Qualification is not promotion.

**The standby can work on customers' batches.** Off the balancer and off DNS
does not mean idle. A gateway takes jobs from the shared batch store when its
batch service runs and its image has access to that store. A release gives
this access to the image that it rolls out and takes it from no older one:
that is a separate cleanup (`docs/design/batch-api.md`, "Deployment
invariants", step 6), which has to count the standby among the instances that
still need their image's access. So treat the standby as a live worker from
its start. Even before it is qualified it can take customers' batches and
eligible Pool orders. To claim a sealed job, it must hold that job's epoch key
and have current permission to use it. While it is outside the inventory, no
release replaces it, and it goes on with the image that it was staged with.

**What a release sees of it.** At entry a release looks up the image of each
machine outside the inventory and compares its digest with the signed custody
list. A digest that is listed, or an image that cannot be resolved, fails that
round with `outside_inventory`, and without a round that passes the rollout
does not start. Expect this while the original group runs the same digest: then
the standby has to be removed, or taken into the inventory (below), before the
next release. A resolved digest that is not listed gets no refusal and no
warning of its own, and that says nothing about its access to the batch store.
After the qualification, also after one that failed, list the standby's
machines and tell the release maintainers before the next rollout.

**Removing it.** The standby may hold an epoch's key and have batch requests in
work, so the rule of "Removing or replacing a gateway machine" in
[enclave-deploy-debugging.md](./enclave-deploy-debugging.md) counts for it: it
is not scaled down or deleted by hand. Start the workflow "Relieve enclave MIG
zone stockout" on main in the mode `remove-standby`:

```
gh workflow run relieve-mig-stockout.yml --ref main -f region=us-central1 -f mode=remove-standby
```

It waits until no release runs, and the next release waits for it. Then
`tools/remove_standby.py`

1. refuses if the group serves anybody, or if two gateways that stay do not
   hold each sealing key. Nothing is changed until here;
2. takes away any mark that a VM already has, also one that a person has set,
   and wants to hear from every gateway of the standby that it is not draining;
3. marks these gateways as a release marks those that it replaces, wants to
   hear from each that it is draining, and then gives them fifteen minutes;
4. asks all of 1. again, wants to hear from each of them that it is still
   draining, deletes the VMs by name, and checks that the group is empty. A
   slot of the group that has no VM then goes with them.

If the check in 2., 3. or 4. finds other VMs in the group than the one in 1.
did, the run stops. If the first listing after the fifteen minutes shows no
VM, the run skips the proof and the look at whom the group serves, lists the
slots once more, and deletes them by name.

The fifteen minutes are for the batch work: "When a release replaces a
gateway" in `docs/design/batch-api.md` says what a gateway that has read its
mark leaves to others, and what it still does. The run does not see whether
that work is done. A request that is still in work at the deletion is broken
off, as in a release. And the signed answer says that the gateway has read the
mark, not that its batch workers heed it. Those of an image from before the
hand-over (quill-cloud-proxy#1358) do not: they take new requests until they
are deleted. So see first which release the standby runs.

The run takes about half an hour. It lets its runner in by a rule of its own,
as the qualification does: look for one that is left after a killed runner.
The empty group, its autoscaler and its template stay, and cost nothing. An
empty group holds no key. Delete it before the standby is staged again: the
staging refuses a group of another size.

When a run cannot empty the group, its log ends with "REFUSED, nothing was
changed" or with "FAILED". After a failure, or when a run was broken off, VMs
can be marked or gone: start it again, it begins anew. A mark that is left
keeps a gateway's batch workers from new work for two hours from their first
reading of it, and for another two after a restart, although the gateway's
answer goes on saying that it is draining.

A gateway of the standby that gives no signed answer does not go. That can be
one that is broken, or one whose image the custody list does not name: the
check takes no answer of such an image. Its silence keeps no release from
starting, only its image can do that ("What a release sees of it", above), so
it need not go for that. If it cannot be repaired and has to go, a person can
decide to let it go with `-f silent=true`. Read first what can be lost by
that, in the same section of the other runbook. Above all do not do it after a
run, refused or failed, that has found too few holders of a key, before that
key has expired: the next run knows nothing of it. Whether a silent gateway
has read its mark, or has started anew since, is not known either. `silent` is
for one that gives no answer in the whole run. One that answers at one time
and not at another, or whose answers show that it has started anew in between,
stops the run.

**Traffic handover.** Keep the old group until the replacement passes the
normal release gates. Before promotion explicitly reconcile both repositories:
the deploy inventory, primary MIG references, DNS discovery tag, backend
ownership and Terraform autoscaling ownership currently refer to the original
group. Do not simply attach a second backend or tag the candidate VMs as
serving; this would expose them before the verified membership handoff.
While the US Central region is drained, repeat the gate on the *release*
image, then use the normal membership/DNS, regional canary and autoscaler
resume gates. Preserve the old group as a rollback target. Never call a
successful standby smoke a production release or a production ASR receipt.
