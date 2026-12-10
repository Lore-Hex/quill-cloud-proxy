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
