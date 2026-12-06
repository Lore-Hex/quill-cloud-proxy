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
reconcile. It requires at least two public IPv4 addresses. On any discovery or
validation failure it leaves Route53 unchanged, preserving the last-good set,
except that the balancer's address leaves every backup name (below).

The backup names never carry the gateway load balancer's address, in any
setting. The reconciler has a setting, `off` by default, that can publish it
under the canonical name, `mixed` beside the instances and `only` alone
([gateway-balancer.md](./gateway-balancer.md)). In every setting, `off`
included (a canonical record can still hold the address after the way back),
the copy reads the balancer's address by resource name, never prints it, and
leaves it out: a source that holds it beside instance addresses is copied
without it and must still hold two. A source that is the balancer's address
alone (`only`) is replaced by the attested membership that the reconcile
pass run just before the copy, in the same job, handed over: the instances
that attested in that pass, less drained, pending and excluded regions and
instances their group is removing. A pass writes it only with the setting
on, once it has published the canonical record above the floor and has
confirmed that no instance in it is being removed (every group read, every
instance in a group of the inventory), to
`QUILL_MEMBERSHIP_FILE` or, in a workflow job, `$RUNNER_TEMP`; it removes it
first thing, so a pass that fails or stops below the floor hands over
nothing. The copy takes it only if it is a plain file of the runner's own
that no one else can write, not a link and at most 64 KiB, at most ten
minutes old, holding at least two
addresses, and computed under the drains that are still the drains.
Otherwise the source is refused: the backup names keep their
last-good set and the run fails. No older list of addresses stands in (the
per-region records can hold instances that no longer attest). So a client of
a backup domain reaches the attested instances without the balancer, which
is what the backup domains are for. Any other single address is still
refused. If the balancer's address cannot be read, the ordinary source is
refused, since any of its addresses could be the balancer's. To run the
copy by hand under `only`, run a pass first with the same
`QUILL_MEMBERSHIP_FILE=<a file of your own>` in front of both.

Every copy carries the drains it was made under: for the attested
membership, those the pass computed it under; for a source record, policy
names included, those read right before it. The copy reads the drains again
before every write and stops if they changed or cannot be read, so a drain
set while it runs is not undone by a copy made before it.

The balancer's address also leaves a backup name when nothing else is
copied. The full copy runs only after a reconcile pass that succeeds, and a
pass that fails because fewer than two instances attest can change the
canonical record first (gateway-balancer.md, "Below the floor") and then
fails. So after a pass that fails, each caller runs the script with
`--withdrawal-only`: it copies nothing and reads no source, and takes the
balancer's address out of every backup name that holds it, keeping the
name's other addresses. A name that is the balancer's address alone gets the
attested membership on the same terms, or is left and the run fails; a
policy name (confidential, trusted) is never given it. The ordinary copy
does the same, for every backup name, when it refuses any source or stops
part way. Every rollout step, recovery and stockout step that copies after a
pass does the same through one shared library; a secondary roll goes on with
the copy after a failed pass, as it always has, and the copy follows the
withdrawal itself. A copy that stopped only because no current attested
membership could take the balancer's place, after the withdrawal reached
every backup name, exits 4: a secondary roll warns and goes on, and every
other caller fails as for any failed copy. See [gateway-balancer.md](./gateway-balancer.md), "Below
the floor".

Each GCP enclave has both API aliases in `QUILL_API_HOST`, so ACME certificates
are issued and private keys remain inside Confidential Space.

## OAuth isolation

Each backup domain has separate Google and GitHub OAuth clients with same-origin
callbacks. Login state and sessions use host-only cookies. A callback for one
domain cannot complete on another domain, and no backup-domain login redirects
through a canonical TrustedRouter or QuillRouter hostname.
