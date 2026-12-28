# trustedrouter.com / quillrouter.com DNS — Terraform

The records of both domains that change rarely: the apex, the status, trust, www
and eu names, the name servers, and the aliases of regions without gateways.
Both domains are delegated to Google Cloud DNS alone. An operator applies this
module by hand; no pipeline does.

## Records that belong elsewhere

Do not add or import these here. Two owners of one record undo each other.

| Records | Owner |
|---|---|
| Every API name: `api`, `api.confidential`, `api.trusted`, and `api-<region>` of a region with gateways | `tools/reconcile-enclave-dns.py`, every few minutes, from the gateways that are healthy |
| `_gateway-vms` and `_rollout-drain` names | The reconciler and the gateway rollout |
| `_acme-challenge` names of the API | The reconciler writes the CNAMEs; the gateways write the TXT values while they renew certificates |
| Mail records of the subdomains | `ses-records.json` (see "SES authentication records" below), and `infra/ses_auth.tf` and `infra/ses_notices.tf` in quill-router |
| `_acme-challenge.trustedrouter.com` | `infra/control_lb_certificates.tf` in quill-router |

An earlier version of this module declared some API records, and applying it would
have pointed them at addresses we no longer hold. `tools/test_rollout_safety.py`
and `tests/records.tftest.hcl` keep them out.

While a new region is being added, do not apply this module between its first
rollout and the commit that lists it in `tools/gcp-enclave-migs.txt`. The module
would still want the region's CNAME, and Cloud DNS refuses that beside the
reconciler's A record.

## Setup

1. Install Terraform 1.7 or later (`brew install hashicorp/tap/terraform`).
2. Sign in with an account that has `roles/dns.admin` on project
   `quill-cloud-proxy`: `gcloud auth application-default login`. For a plan,
   `roles/dns.reader` is enough.
3. Go to `tools/dns`. If your copy has a `terraform.tfstate`, run
   `grep cloudflare_record terraform.tfstate`. If that finds anything, drop those
   entries before `terraform init`, which would otherwise fetch the Cloudflare
   provider for them. This changes no DNS record.

   ```bash
   terraform state rm cloudflare_record.quill_api_cold_alias \
     cloudflare_record.quill_api_eu_a cloudflare_record.quill_api_us_east4_a
   ```

4. Run `terraform init`.
5. Run `terraform plan`. It should report 0 to add, 0 to change, 0 to destroy.
   A record "to add" that already exists is missing from your state file: import it
   (last section) before you apply.
   An older state file also holds API records that Terraform "will no longer
   manage"; that is intended and leaves them alone. Anything else is drift: find
   out who changed the live record before you apply.

## Changing a record

1. Edit `main.tf`. The apex TXT record holds several values: add yours to
   `apex_txt` and to `tests/records.tftest.hcl`, and keep the others.
2. Run `terraform plan` and check that it shows your change and nothing else.
3. Run `terraform apply`.
4. Check with the commands in the `verification_commands` output.

### Adding a new control-plane HTTPS hostname

DNS only gets the hostname to the load balancer. The Google-managed
certificates on `trusted-router-control-https-proxy` must also cover the
new hostname, or browsers will reject TLS. Every independently hosted
hostname must have its own classic certificate. In particular, never combine
`trustedrouter.com` with `trust.trustedrouter.com` in one classic certificate:
the trust site is hosted on GitHub Pages, so GCP cannot renew a shared
load-balancer-authorized certificate. This rule does not apply to the
certificate map described below, whose DNS-authorized certificates renew
wherever a hostname is hosted. After adding a
record such as `eu.trustedrouter.com`, run:

```bash
GCLOUD_ACCOUNT=<account-with-compute-ssl-permissions> \
  tools/ensure-trustedrouter-control-host-cert.sh eu.trustedrouter.com
```

The account needs `compute.sslCertificates.create` and
`compute.targetHttpsProxies.update`. The deploy service account used for
DNS may not have those permissions.

When the proxy has a Certificate Manager certificate map (quill-router
`infra/control_lb_certificate_map.tf`), it serves the map's certificates and
ignores its classic ones. The map's `trustedrouter.com` and
`*.trustedrouter.com` entries use a DNS-authorized certificate, which renews
wherever the hostname is hosted. The script then creates and attaches no
certificate: it succeeds when the hostname has an `ACTIVE` map entry with an
`ACTIVE` certificate and fails otherwise. In that case the account needs
`compute.targetHttpsProxies.get`, `certificatemanager.certmapentries.list` and
`certificatemanager.certs.list` instead of the permissions above. A hostname the
map does not cover is added in quill-router's `infra/`, not with this script.

`eu.trustedrouter.com` uses the control-plane global load balancer and must be
included on the GCP HTTPS proxy certificate.

### SES authentication records

SES DKIM and custom MAIL FROM records are declared in `ses-records.json` and
reconciled by `tools/reconcile_ses_dns.py`. The scheduled enclave DNS workflow
applies that file so an SES identity cannot remain enabled with missing public
authentication records.

## Import the live records

For the records that your state file lacks: all of them if you have no state file.
`<name>./<type>` names a record:

```bash
zone=projects/quill-cloud-proxy/managedZones/trustedrouter-com/rrsets
terraform import 'google_dns_record_set.apex_a'          "$zone/trustedrouter.com./A"
terraform import 'google_dns_record_set.apex_txt_verify' "$zone/trustedrouter.com./TXT"
terraform import 'google_dns_record_set.apex_ns'         "$zone/trustedrouter.com./NS"
terraform import 'google_dns_record_set.trust_cname'     "$zone/trust.trustedrouter.com./CNAME"
terraform import 'google_dns_record_set.www_cname'       "$zone/www.trustedrouter.com./CNAME"
terraform import 'google_dns_record_set.eu_a'            "$zone/eu.trustedrouter.com./A"
terraform import 'google_dns_record_set.status_a'        "$zone/status.trustedrouter.com./A"

zone=projects/quill-cloud-proxy/managedZones/quillrouter-com/rrsets
terraform import 'google_dns_record_set.quill_apex_ns' "$zone/quillrouter.com./NS"
for region in asia-northeast1 asia-southeast1 australia-southeast1 europe-west2 northamerica-northeast1; do
  terraform import "google_dns_record_set.quill_api_cold_alias[\"$region\"]" "$zone/api-$region.quillrouter.com./CNAME"
done
```

Leave out a region that has gateways by now.

## Don'ts

- **Don't change these records in the web console.** The next apply would undo it.
- **Don't run `terraform destroy` here.** It deletes the live records.
- **Don't run `tools/fix-trustedrouter-dns.sh` or `tools/fix-quillrouter-dns.sh`.**
  They repaired the zones once, in May 2026, and carry the addresses of then.

## Later

- The state is a local file. To share it, use the bucket that
  `infra/gcp/settle-outbox/main.tf` uses, `quill-cloud-proxy-tfstate`, with a
  prefix of its own.
- `check-dns.yml` alerts when the registrar's name servers differ from the
  expected ones. This module does not watch them.
