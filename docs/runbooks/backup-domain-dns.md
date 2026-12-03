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
validation failure it leaves Route53 unchanged, preserving the last-good set.

The copy follows its source. The reconciler has a setting, `off` by default,
that can publish the gateway load balancer's address under the canonical name
([gateway-balancer.md](./gateway-balancer.md)); the backup names would then
carry it too. One address is accepted only when it is the balancer's, which
the script reads by resource name at that moment and never prints; any other
single address is still refused. Whether the backup domains should instead
stay on instance addresses once the canonical name is the balancer alone
(`only`, which cannot be set yet) is an open choice: that would keep a path
that does not depend on the balancer.

One gap is open and has to be closed before the setting is turned on. The copy
runs after a reconcile pass that succeeds. A pass that fails because fewer
than two instances attest takes the balancer's address out of the canonical
record itself, but the copy does not run after it, so the backup names keep
the address they had ([gateway-balancer.md](./gateway-balancer.md), "Below
the floor").

Each GCP enclave has both API aliases in `QUILL_API_HOST`, so ACME certificates
are issued and private keys remain inside Confidential Space.

## OAuth isolation

Each backup domain has separate Google and GitHub OAuth clients with same-origin
callbacks. Login state and sessions use host-only cookies. A callback for one
domain cannot complete on another domain, and no backup-domain login redirects
through a canonical TrustedRouter or QuillRouter hostname.
