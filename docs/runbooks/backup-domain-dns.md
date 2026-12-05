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
([gateway-balancer.md](./gateway-balancer.md)). With the setting on, the copy
reads the balancer's address by resource name, never prints it, and leaves
it out: a source that holds it beside instance addresses is copied without it
and must still hold two, and a source that is the balancer's address alone
(`only`) is replaced by the union of the per-region records
(`api-<region>.quillrouter.com`, which keep instance addresses in every
setting) of the serving regions not drained, if they hold at least two
addresses between them, and refused otherwise. So a client of a backup domain
reaches the attested instances without the balancer, which is what the backup
domains are for. Any other single address is still refused. A backup name
that still holds the balancer's address alone, from a copy made under `only`
before the copy left it out, gets the per-region records at the next copy or
withdrawal.

The balancer's address also leaves a backup name when nothing else is
copied. The full copy runs only after a reconcile pass that succeeds, and a
pass that fails because fewer than two instances attest can change the
canonical record first (gateway-balancer.md, "Below the floor") and then
fails. So after a pass that fails, each caller runs the script with
`--withdrawal-only`: it copies nothing and reads no source, and takes the
balancer's address out of every backup name that holds it, keeping the
name's other addresses. A name that is the balancer's address alone gets the
per-region records, or is left and the run fails; a policy name (confidential,
trusted) is never given them. The ordinary copy does the same, for every
backup name, when it refuses any source or stops part way. Every rollout
step, recovery and stockout step that copies after a pass does the same
through one shared library; a secondary roll goes on with the copy after a
failed pass, as it always has, and the copy
follows the withdrawal itself. See
[gateway-balancer.md](./gateway-balancer.md), "Below the floor".

Each GCP enclave has both API aliases in `QUILL_API_HOST`, so ACME certificates
are issued and private keys remain inside Confidential Space.

## OAuth isolation

Each backup domain has separate Google and GitHub OAuth clients with same-origin
callbacks. Login state and sessions use host-only cookies. A callback for one
domain cannot complete on another domain, and no backup-domain login redirects
through a canonical TrustedRouter or QuillRouter hostname.
