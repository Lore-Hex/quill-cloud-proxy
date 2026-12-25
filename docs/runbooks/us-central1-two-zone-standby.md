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
release replaces it or marks it before a stop, and it goes on with the image
that it was staged with.

**What a release sees of it.** At entry a release looks up the image of each
machine outside the inventory and compares its digest with the signed custody
list. A digest that is listed, or an image that cannot be resolved, fails that
round with `outside_inventory`, and without a round that passes the rollout
does not start. Expect this while the original group runs the same digest. A
resolved digest that is not listed gets no refusal and no warning of its own,
and that says nothing about its access to the batch store.

**There is no procedure yet to remove it.** The standby may hold an epoch's
key, so the rule of "Removing or replacing a gateway machine" in
[enclave-deploy-debugging.md](./enclave-deploy-debugging.md) counts for it:
it is not scaled down or deleted by hand, and its removal waits for a
procedure of its own. So agree with the release maintainers on the handover
below before you apply. If there is no plan for it, stop after the run without
`apply`. After the qualification, also after one that failed, list the
standby's machines and tell the release maintainers before the next rollout.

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
