# GCP gateway TLS cache cutover

Do not merge an image that selects an empty cache into the ordinary release
train until the operations below have been qualified. Creating a bucket and a
KMS key is not a cutover. This runbook does not change AWS or Azure.

### Production IAM gate

The destination is `us-central1/keyRings/trusted-router-tls`. Do not use the
similarly named key in the shared `trusted-router` ring or tag that ring.
The [deny policy](../../infra/gcp/tls-cache/deny-direct-decrypt.json) is
attached to project 44325983244 and matches a tag by its permanent key and
value IDs. Verify the tag is assigned directly to the TLS ring and is absent
from every other ring (including inherited tags). Do not reuse this tag.
The exception for the attestation pool is **not a grant**. Verify the pool's
providers and each effective allow binding separately; grant only reviewed
image digests. Never exempt a human or a blanket service-account group.

Require both `useToEncrypt` and `useToDecrypt` to be denied to other principals.
The encrypted format provides no separate proof of who wrapped the data key.
Use a fresh `acme-workload-wrap-v2` created only after both denials are
effective. Never use the prior `acme-workload-wrap`, import an earlier
envelope, or accept ciphertext encrypted for another KMS key.

Use an existing authorized administrator in the project's parent organization
(currently `256036015125`). The predefined
[`roles/iam.denyAdmin`](https://docs.cloud.google.com/iam/docs/roles-permissions/iam#iam.denyAdmin)
can be granted only on an organization, even though **the policy below
attaches only to this project**. Do not grant organization-wide permissions
or move the attachment point to the organization for this cutover.
Preflight create/get/update/delete rights on the target project and
record baseline permissions on existing keys. Validate scope and rollback
before creation. From the repository root:

```sh
gcloud iam policies create tr-tls-ring-direct-decrypt \
  --kind=denypolicies --project=quill-cloud-proxy \
  --attachment-point=cloudresourcemanager.googleapis.com/projects/44325983244 \
  --policy-file=infra/gcp/tls-cache/deny-direct-decrypt.json
```

If the decrypt-only policy is already installed, do not create a duplicate.
Read its exact rules, UID and etag. Update that policy in place with the
reviewed file and the observed etag; preserve the original rule for rollback.
Read the installed policy back, compare the actual rule, and wait for IAM
propagation. Before admitting a workload, verify both denials for a human
using synthetic inputs, unchanged permissions on existing keys, and
approved-enclave success using synthetic data. Do not inspect or
reuse production TLS key material. A tag binding with no deny policy does
not restrict access.

### Gateway cutover

1. Inventory public hostnames, aliases, current public leaf serials, SPKI
   fingerprints, expiration and every serving fleet. Use the public TLS
   handshakes, release manifests and inventory, not the old cache objects.
2. Verify the measured resource names and the actual workload identity pool:
   one intended issuer/provider, stable production Confidential Space,
   debug disabled, correct project and workload account, digest mapped from
   the signed container measurement. Review effective KMS permissions including
   inherited grants. An empty key-level IAM policy does not imply no human can
   decrypt. Test both the deny and the approved digest on synthetic data.
   A principal that can change policy remains an administrator; do not market
   this as protection against that principal changing the rules.
3. Use the reference digest from the normal independently reproduced build.
   The release operator (human or automation acting on the administrator's
   behalf) performs the checks and follows the rollout. The requester does
   not need to inspect the image, run the canary, or repeat the verification.
   Record the selected workflow run/attempt, full source SHA, both successful
   build jobs and their comparison, and the published registry digest. Read
   the manifest and config by digest, not by tag. A build match is not proof
   of runtime custody or a successful customer request.
   For routine GCP gateway releases the operator may act under the
   [standing authorization](#standing-authorization) below. Record a new
   admission decision for **each exact digest**; never copy the evidence or
   decision from a previous release. No repeat approval from the requester
   or second human sign-off is required within that scope.
   Authorize only that measured identity on the separate ciphertext bucket and
   wrapping key. Do not grant the whole pool, the VM account, object-storage
   service agents, or an older image just to get a deployment through startup.
   Launch the same production-mode Confidential Space image by its approved
   digest in an isolated instance with `tee-env-QUILL_GCP_ACME_TASK=gcp-acme-custody-check`.
   Before granting access, inspect the published linux/amd64 image config by
   digest. Its `tee.launch_policy.allow_env_override` must include
   `QUILL_GCP_ACME_TASK` and must **not** include `QUILL_TLS_MODE`. Do not use
   an older image without this selector, a debug image, or an alternate entrypoint.
   This branch exits before normal bootstrap or opening any listener. It
   writes, reads, compares and deletes a fresh synthetic object using the
   actual serving cache and WIF identity. Require independent verification of
   the instance, release digest, non-debug measurement and the corresponding
   workload identity and KMS data-access evidence. A local pass, a host
   service-account operation, or a standalone log line is not that proof.
   Before taking the GCP rollout lease, the release runs
   `python3 tools/check_gcp_tls_admission.py <image-digest>`. This only reads
   the two resource policies; it does not prove effective IAM, custody or
   attestation. A miss stops before drain; it is not a request
   to authorize a superseded image. After qualifying custody and confirming
   the selected digest is still current, apply only its authorized bindings
   and read them back. If admission failed before rollout, the operator retries
   the failed jobs on that same run through the normal gates, then follows
   regional rollout, final trust publication and closure. Do not dispatch a
   fresh workflow to bypass CI. If the selected image changes, start its
   verification separately. For a paid route, verify delivery and settlement
   with an authorized end-to-end purchase before announcing availability.
4. In an isolated rehearsal, prove DNS-01 issuance into an empty cache, cold
   restart, a second replica reading the issued certificate, and renewal.
   Include the primary hostname as well as shared aliases. Legacy replicas
   cannot answer a new cache's TLS-ALPN challenges. Use a single issuer,
   qualified DNS validation and an explicit CA order budget; do not start
   parallel empty-cache replicas as a bootstrap strategy. Never import the
   old certificates or ACME private keys.
5. Pre-issue new production keys and certificates inside the authorized
   workload before admitting traffic. Independently compare *public* SPKIs
   against the old inventory. Verify every SNI's chain, expiry, same-socket
   attestation, image, regional health, billing and standard cloud holdbacks.
   Prove the candidate can restart without the legacy bucket or credentials.
   If a gate fails, stop; do not repopulate from the legacy bucket.
6. Retire superseded certificates and ACME authorizations only after all
   consumers, including other clouds sharing hostnames, have moved. Remove
   obsolete grants and handle old versions, retention, soft-deletes, backups
   and existing copies under the incident retention policy. Preserve access
   audit evidence separately. Do not describe deletion or revocation as
   undoing any past access.

Ordinary browsers still rely on the site's JavaScript, Web PKI and DNS.
Changing server key custody does not turn a separate attestation request
into proof about the connection carrying a prompt.

### Standing authorization

The TLS administrator delegates routine verification, exact-image admission
and gated rollout to the release operator for this GCP gateway only. This is
an operating instruction, not a new IAM role. It applies only to a selected
protected-main release from the normal workflow with passing CI, matching
independent builds and the unchanged custody design above.

For each selected digest:

1. Use one private, non-debug, auto-deleting custody VM with no inbound
   traffic. Limit temporary access to the measured identity, synthetic object
   prefix and existing wrapping key. If KMS data-read logging is needed,
   preserve existing settings, enable only the missing KMS logging for at
   most ten minutes, and arm rollback before changing it.
2. Require the direct human encrypt/decrypt denials, a successful custody
   task and independent KMS Encrypt **and** Decrypt records for the exact
   instance subject and key. Verify VM and temporary-grant cleanup and audit
   restoration. Recheck the selected source and digest before serving access.
3. Only then bind that digest to the existing sealed cache and wrapping key.
   Read back both policies, run the admission preflight, and continue the
   normal rollout. Keep the decision and evidence with the release record.

Stop rather than widening access if any check fails or the release is
superseded. A change of issuer, pool, project, resources, launch or custody
policy, broader IAM, or a second canary after failure needs separate
authorization. This delegation does not authorize paid tests, certificate
orders, or changes to another cloud.

### Single issuer before serving

Run one isolated workload at a time, with no restart, no inbound traffic and
no other issuer. Before granting access, inventory every SNI from the actual
serving templates. Verify the authoritative challenge records and the issuer's
record-specific TXT permissions. QuillRouter base and regional names use
`quillrouter-com`; the other delegated names use `trustedrouter-com`.
The plain AllyRouter and UptimeRouter names require their own explicit
`_acme-challenge.api` CNAME delegations. A working traffic record or an
existing certificate is not proof of either delegation.

Set the existing measured launch override `QUILL_API_HOST` to one exact
gateway hostname, not the comma-separated serving list. The following
`QUILL_GCP_ACME_TASK` values exit before opening a listener or loading provider
credentials. Each invocation can submit at most one order, to one fixed CA.

| Mode | Cache | Action |
|---|---|---|
| `gcp-acme-rehearse` | Dedicated rehearsal bucket | Issue using Let's Encrypt staging; verify the cached hostname and key pair. |
| `gcp-acme-rehearse-read` | Dedicated rehearsal bucket | Compare the public SPKI on a cold start and second replica, without DNS, orders or writes. Grant only read and unwrap. |
| `gcp-acme-rehearse-renew` | Dedicated rehearsal bucket | Replace an existing staging leaf, once. |
| `gcp-acme-preissue` | Sealed serving bucket | Issue using Let's Encrypt production only on a confirmed miss. An invalid entry stops the task; a valid existing entry spends no order. |

The rehearsal bucket is `quill-cloud-proxy-acme-rehearsal-v1`, not a prefix
in the serving bucket. Bind the staging subject only to that bucket, using
the same private-access and retention controls; do not grant a rehearsal VM
access to the serving bucket. Use separate, bounded VM authorizations and
order budgets for staging and production. The serving cache rejects staging
directory overrides. A PASS marker is not proof of public trust or of a live
rollout. Check the public chain and SPKI independently, exercise cold replica
recovery, and verify the exact measured release before shifting traffic.

### DNS visibility before acceptance

Check a direct validation name for conflicts at the authoritative zone; do
not ask a public recursive resolver for an absent name immediately before
publishing its TXT. For a mirror, confirm its existing CNAME as well. Check
the zones' negative-cache TTLs; stop if they exceed the issuer's five-minute
window. The first production attempt received NXDOMAIN even though the zone
accepted the TXT change. Which cache the CA used was not observed.

For a pending challenge the single issuer keeps the TXT published through
that window and checks both Google Public DNS and Cloudflare (DNS over HTTPS
on port 443). Both must answer the CA-facing name with the expected TXT,
following the configured CNAME for a mirror. A mismatch, truncation, or
resolver outage cannot authorize an early challenge submission. The existing
eight-minute order deadline remains in force; a timed-out attempt must not
be replayed automatically. A CA-reused, already-valid authorization has no
pending challenge to submit. These checks reduce propagation races; they
do not prove what every CA validation location can see.
