# Backup domain DNS

`allyrouter.com` and `uptimerouter.com` are independent operational aliases for
TrustedRouter. Their control-plane records live in Route53, and their API names
are direct A records to the attested enclave fleet. Neither backup domain uses a
CNAME to `trustedrouter.com` or `quillrouter.com`.

## Health authority

`tools/reconcile-enclave-dns.py` attests every gateway and publishes the healthy
set to `api.trustedrouter.com`. `tools/sync-route53-api-aliases.py` copies that
already-gated set into these Route53 records:

| Record | Hosted zone |
| --- | --- |
| `api.allyrouter.com` | `Z09662142UE0IQL51B13V` |
| `api.uptimerouter.com` | `Z00893363GIOMU7Z8647K` |

The copy runs after every deploy-time drain/re-add and every five-minute health
reconcile. It requires at least two public IPv4 addresses. On a discovery or
validation failure of a source it leaves that source's backup names
unchanged, preserving their last-good set, except that the balancer's address
leaves every backup name (below).

The copy copies only what the reconcile pass run just before it, in the
same job, handed over: from each source record, the addresses that pass
published there (or found there already) and that the record still holds,
under the drains it published them under. A record the pass did not publish
is not copied, and its backup names keep their last-good set: the canonical
record below the floor, or every record after a pass that failed before it
got to them. The pass hands this over, with the setting it ran under, in a
file (`QUILL_MEMBERSHIP_FILE`) that every caller makes new for each pass, in a private directory it
removes after the copy (`new_pass_handover` in
`tools/enclave-rollout-drain-lib.sh`), so a copy never reads what an earlier
pass wrote. The copy takes it only if it is a plain file of the runner's own
that no one else can write, not a link, at most 64 KiB and at most ten
minutes old. A copy run on its own, with no pass before it in the same call,
refuses every source and fails; by hand, run both through the library
([gateway-balancer.md](./gateway-balancer.md), "The way back").

The backup names never carry the gateway load balancer's address, in any
setting. The reconciler has a setting, `off` by default, that can publish it
under the canonical name, `mixed` beside the instances and `only` alone
([gateway-balancer.md](./gateway-balancer.md)). In every setting, `off`
included (a canonical record can still hold the address after the way back),
the copy reads the balancer's address by resource name, never prints it, and
leaves it out: a source that holds it beside instance addresses is copied
without it and must still hold two. A source that is the balancer's address
alone (`only`) is replaced by the attested membership the same pass handed
over with the setting on: the instances that attested in that pass, outside
drained, pending and excluded regions, that their own group lists as staying
(current action `NONE`, `VERIFYING` or `REFRESHING`), each confirmed by name,
and at least two of them. Otherwise that source is not copied, and its
backup names keep their last-good set. No older list of addresses stands in
(the per-region records can hold instances that no longer attest). So a
client of a backup domain reaches the attested instances without the
balancer, which is what the backup domains are for. Any other single address
is still refused. If the balancer's address cannot be read, the ordinary
source is refused, since any of its addresses could be the balancer's,
except after a pass that handed over the setting `off`: such a pass
published attested instances only, never the balancer's address, and the
copy takes nothing that pass did not publish, so it goes on and prints
every address list as a count. After an `off` pass the address is read
once, within 10 seconds; after any other, or with no handover, with
retries. No gcloud or aws command runs for more than 60 seconds.

Every copy carries the drains its source was published under: those the
pass pinned while it published that record (policy names included), or
computed the attested membership under, never drains read later. The copy
reads the drains again before every write and stops if they changed or
cannot be read, so a drain set after the pass is not undone by a copy of
what it published before it.

The copy reads every record by the rule the reconciler reads by (see "The
way back" in `gateway-balancer.md`): an empty answer from gcloud or the aws
CLI is a read that failed and is tried again, and an answer that is not of
the shape asked for, lists a record twice, names an entry with a blank
name or type, or gives it values that are not a list of strings, an empty
one included, is an error, never an absent record. So a backup name
that cannot be read is never reported free of the balancer's address, and
a policy name the copy cannot read is not skipped: the run fails.

Every source and every backup name is copied on its own: one that is
refused or fails does not keep the others from being copied, the policy
names above all.

A policy record's copy is empty, which deletes its backup names, only after
a pass that published nothing in it. If the pass published instances there
and the record holds none of them when the copy reads it (the scheduled
reconciler or a hand edit changed it since), that source is refused and its
backup names keep what they hold; the run fails. A deletion deletes only the
record set the copy decided from: a name changed in between is left, and
the run fails.

The balancer's address also leaves a backup name when nothing else is
copied. The full copy runs only after a reconcile pass that succeeds, and a
pass that fails because fewer than two instances attest can change the
canonical record first (gateway-balancer.md, "Below the floor") and then
fails. So after a pass that fails, each caller runs the script with
`--withdrawal-only`: it copies nothing and reads no source, and takes the
balancer's address out of every backup name that holds it, keeping the
name's other addresses. That change holds only if the name still holds what
it was read as (Route 53 applies the deletion of that record set and the
creation of the new one together or not at all), so a copy that writes the
name in between, a rollout's say, is never undone by it: the name is read
again, up to three times, and then left and the run fails. A name that is
the balancer's address alone gets the
attested membership on the same terms, or is left and the run fails; a
policy name (confidential, trusted) is never given it. The ordinary copy
does the same, for every backup name, when any source was not copied or any
name not updated, or it was cancelled part way. Every rollout step, recovery
and stockout step that copies after a pass does the same through one shared
library; a secondary roll goes on with the copy after a failed pass, as it
always has, and the copy follows the withdrawal itself. A copy whose only
sources not copied were ones the pass published nothing current in, or no
membership for, with every other source copied, the withdrawal through
every backup name and no certificate delegation failed, exits 5 (never 4,
the reconciler's status for its gateway membership records): a
secondary roll warns and goes on, except right after it drains its region,
where it stops before the region is touched, and every other caller fails
as for any failed copy. See [gateway-balancer.md](./gateway-balancer.md),
"Below the floor".

Each GCP enclave has both API aliases in `QUILL_API_HOST`, so ACME certificates
are issued and private keys remain inside Confidential Space.

## OAuth isolation

Each backup domain has separate Google and GitHub OAuth clients with same-origin
callbacks. Login state and sessions use host-only cookies. A callback for one
domain cannot complete on another domain, and no backup-domain login redirects
through a canonical TrustedRouter or QuillRouter hostname.
