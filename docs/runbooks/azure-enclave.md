# Runbook — Azure confidential enclaves (SEV-SNP / MAA)

The single source of truth for standing up, deploying and verifying an Azure
enclave region. Everything here is current and working; commands are meant to be
run as written.

Azure differs from AWS in one way that shapes the whole procedure: the workload
is measured by the **CCE policy hash**, carried in SEV-SNP `HOST_DATA` and
attested through **MAA**. Key Vault releases the secret bundle only to a
workload whose `HOST_DATA` matches the wrapping key's release policy. So the
release policy and the deployed container must be changed **together**, in a
fixed order — that is what `deploy-azure-aci.sh`'s phases enforce.

The SKR sidecar is pinned to the Microsoft Container Registry manifest
digest for the reviewed Linux/amd64 image, not the movable `2.7` tag.
Updating it requires a source change and a new policy rehearsal. An old
saved template that names a tag must be regenerated before policy generation,
key binding or deployment. This does not change running regions in place.

---

## 1. What exists

| | |
|---|---|
| regions | `uaenorth` (rg `TR-TEE-DUBAI`), `australiaeast` (rg `tr-tee-sydney`) |
| API hosts | `api-azure.trustedrouter.com`, `api-azure-syd.trustedrouter.com` |
| observer/status | Container App `tr-azure-vnet` → `azure.trustedrouter.com` |
| vault (shared) | `trquillkv` in `TR-TEE-DUBAI`, Premium |
| wrapping key (shared) | `tr-bootstrap-wrap` — one clause per region's MAA authority |
| bundle secret (shared) | `tr-bootstrap-bundle` |
| registry (shared) | `trquillacr` |
| ACME cache (shared) | Azure Blob `trquillacmecache/acme-cache`, client-side encrypted |
| per region | resource group, MAA instance, managed identity `tr-skr-identity`, container group `quill-enclave-<region>` |

**Shared on purpose.** One wrapping key and one bundle means one secret set. Per
region keys would require per region re-sealing, and a bundle that drifts
between regions is a provider that 401s in one region only.

**The cost of sharing, stated honestly:** the vault is in UAE North, so a UAE
North *vault* outage blocks a **cold start** everywhere. It does not affect a
running enclave, which holds its unsealed secrets in memory.

---

## 2. Cloud-local secrets and certificates

**A deploy must READ its certificate from the shared cache, never mint one.**

Every Azure enclave uses the Azure Blob container `trquillacmecache/acme-cache`.
The enclave encrypts each `autocert` object with AES-256-GCM before the managed
identity writes it. The encryption key is inside the attestation-gated Key
Vault bundle. The storage identity can move ciphertext but cannot recover the
TLS private key.

Azure does not accept `GOOGLE_APPLICATION_CREDENTIALS`, a GCS cache, or GCP DNS
credentials. The executable rejects them at boot and the deploy preflight
rejects them before changing a live region. GCP and Azure hold independent
copies of provider secrets; neither cloud reads the other cloud at runtime.

Without it, every deploy mints a new certificate, and Let's Encrypt allows
**5 per exact set of identifiers per 168h** with no override and nothing to buy.
Exhaust it and the region serves nothing until the window rolls — the CA's rate
limit becomes your uptime ceiling.

Provision the storage and both regional grants once:

```bash
./tools/provision-azure-acme-cache.sh --apply
```

The one-time migration tool reads the old GCS cache as an operator, encrypts it
locally, writes Azure Blob, and verifies every object byte-for-byte after
decrypting it. This is a migration operation, not an enclave dependency:

```bash
python3 tools/migrate-acme-cache-gcs-to-azure.py --apply
```

After the read-back checks pass, the migration writes a non-secret completion
marker and source-object count to the Azure container. The deploy preflight
refuses an unmarked or empty cache.

Do not delete the GCS objects after migration. GCP continues to use its own GCS
copy while Azure uses its Azure copy.

### Current BYOK boundary

Existing BYOK envelopes are wrapped by GCP KMS. Azure does not call GCP to open
them. Azure therefore serves prepaid routes and fails BYOK routes closed until
the control plane can emit an Azure-local envelope. Do not describe Azure BYOK
as available before that second envelope format ships.

---

## 3. Standing up a region from scratch

### 3.1 Create the regional resources

```bash
az group create --name TR-TEE-<REGION> --location <region>
```

```bash
az attestation create --name trquill<short> --resource-group TR-TEE-<REGION> --location <region>
```

Note the `attestUri` — it is this region's MAA authority and every later command
needs it.

### 3.2 Grant the identity (one-time, human-run)

Creating identities and role assignments from a deploy script turns the deploy
pipeline into a subscription admin, so this is deliberately separate:

```bash
LOCATION=<region> RESOURCE_GROUP=TR-TEE-<REGION> ./tools/bootstrap-azure-region.sh --apply
```

Dry-runs by default and prints the exact grants first. It creates
`tr-skr-identity` and grants, on the shared vault, *Key Vault Crypto Service
Release User* + *Crypto Officer* + *Secrets User*, and `AcrPull` on the
registry. It does not return until it has **proven** the grants propagated — a
not-yet-propagated Key Vault 403 is byte-identical to a `HOST_DATA` mismatch,
and guessing wrong costs a deploy cycle in each direction.

Requires an operator with User Access Administrator; `tr-deploy` cannot create
service accounts or identities.

Grant the regional identity access to the Azure-local certificate cache:

```bash
./tools/provision-azure-acme-cache.sh --apply
```

### 3.3 Seal the bundle (only when the secret set changes)

The provider keys, device keys, private prompts, and Azure cache key are copied
from the operator's restricted local source into an Azure-only encrypted Key
Vault bundle. No cloud secret store is read to create another cloud's copy:

```bash
RESOURCE_GROUP=TR-TEE-DUBAI ./tools/azure-sync-secrets.sh --apply
```

It prints the new version. **Pin it** — the version is part of the container's
env and therefore part of the measurement. Shred the values file afterwards.

The Context.dev activation bundle is `8d45fbfbca0f456fb125360b5ce0d820`, sealed
on November 16, 2026. Its exact ciphertext was read back from that immutable
Key Vault version. The complete 85-entry local source set includes Context.dev
and preserves every logical name in the previous manifest. The prior serving
bundle `8df3ba4381d74315b2d1c696e63e839d` predates Context.dev; its later-edited
manifest was not evidence that it contained that credential.
Pin `QUILL_AZURE_BUNDLE_VERSION=8d45fbfbca0f456fb125360b5ce0d820` for this
rollout. Provisioning is complete, but measured deployment, signed publication
and regional production acceptance remain separate gates. Uploading a bundle
alone does not change any serving container.
Every provider key sealed in the bundle is named by a `deploy-azure-aci.sh`
default (Privatemode, Maple, Hixtube, Telluvian and both System1Models
included), so a plain deploy preserves the existing optional providers.
`azure-seal-bundle.py --check-deploy-manifest` fails CI if a sealed name is
left unnamed, except names listed with a reason in `SEALED_BUT_DARK_ON_AZURE`.
Context.dev is now named by default; an explicitly empty
`QUILL_CONTEXT_DEV_SECRET` still disables it. To take a sealed provider dark on
Azure permanently, change its default in the deploy script and add it to that list.
The generated
`tools/azure-bundle.manifest` records the exact names and immutable version.

### 3.4 Deploy

**Automated path.** For an existing region pair, dispatch
`rollout-azure-gateway.yml` on main with the full `release_sha`, a successful
`stage_run` for that source from `stage-qualified-oci.yml` (and
`bundle_version` only to change the sealed bundle). It acquires the Azure
reservation and, Dubai then Sydney, performs exactly §3.4 to §3.6: verify the
peer over the shared hostname, drain this region's Traffic Manager endpoint and
wait out both TTLs, `deploy-azure-aci.sh --apply preflight build template
policy bind deploy verify` from the release commit, publish the region's
measurement through a trust PR it merges on green, `--apply narrow` once the
record is public, then re-enable the endpoint and verify both regions. A failed
deploy restores the previous key release policy and leaves the region drained;
any failure leaves the reservation blocked. Since the region is out of service
until the trust PR merges, `ci.yml` runs only the checks that read the
published record on it, in its `trust-page-validation` job; the other workflows
(the secret and dependency scans) run as on any pull request, and the merge
waits for them too. Before any of it, the preflight
asks GitHub whether the trust token may open a pull request (opening none): a
region whose measurement cannot be published must not be replaced. Its identity
is the user-assigned
managed identity in `tools/azure-gateway-rollout-identity/` (GitHub environment
`azure-gateway-rollout`, main only).

Rehearse first when the workflow's steps have not run on a runner since they
last changed. A rehearsal proves what only a runner and the rollout identity
can prove (the registry build, the confidential-computing policy generation and
the key read) without a reservation or a drain:

~~~bash
gh workflow run rollout-azure-gateway.yml --repo Lore-Hex/quill-cloud-proxy --ref main -f release_sha=<full sha> -f stage_run=<verified stage run id> -f rehearse=true
~~~

It leaves one unused image tag and its build record in the registry. It also
ends red when the audit finds a bind window still open or a running workload
the key no longer authorizes; that is a finding about the region, not about the
rehearsal. Rehearsals and rollouts share one concurrency group: a run waits for
the one in progress, and a second waiting run replaces the first waiting one, so
do not queue a rehearsal behind a rollout that has not started.

Then the rollout:

~~~bash
gh workflow run rollout-azure-gateway.yml --repo Lore-Hex/quill-cloud-proxy --ref main -f release_sha=<full sha> -f stage_run=<same verified stage run id>
~~~

The manual steps below remain the fallback and the specification.


For an existing region, drain its Traffic Manager endpoint before replacing
the container. First verify the other region's health and attestation. Disable
only the target endpoint, leaving its peer enabled:

Before draining, also verify the healthy peer with the **shared**
`api-azure.trustedrouter.com` SNI, using `verify-attestation.py --connect-ip`
to select that peer's current origin IP and its independently derived expected
HOST_DATA and MAA issuer. A successful regional-hostname check alone is not
proof of failover: TCP health can remain green while the shared SNI is absent
from the enclave's TLS allowlist. Sydney's generated environment now always
includes the shared hostname; deployment rejects stale Sydney templates that
omit it. Keep `API_HOST` singular so regional DNS reconciliation is unchanged.

```bash
az network traffic-manager endpoint update --resource-group tr-azure --profile-name trquill-azure-gw --name <dubai-or-sydney> --type externalEndpoints --endpoint-status Disabled --output none
```

Wait for the Traffic Manager TTL and the origin address TTL to expire before
deleting the container. The current values are 30 seconds and 300 seconds;
allow at least 330 seconds and confirm the shared hostname reaches the healthy
peer. A stable ACI hostname does not make replacement instantaneous: recursive
resolvers can retain the deleted container's IP even when Traffic Manager's
TCP monitor reports Online. The September 29 rollout observed this explicitly.
The deploy script does not perform this drain automatically.

```bash
LOCATION=<region> RESOURCE_GROUP=TR-TEE-<REGION> MAA_ENDPOINT=<attest host> API_HOST=<api host> QUILL_AZURE_BUNDLE_VERSION=<version> TR_CONTROL_PLANE_BASE_URL="https://trustedrouter.com" ./tools/deploy-azure-aci.sh --apply all
```

`azure.trustedrouter.com` is the observer/status service, not a billing
authority. Do not put it in `TR_CONTROL_PLANE_BASE_URL`.

`all` runs `preflight → build → template → policy → bind → deploy → verify → narrow`. The
order is load-bearing:

* **bind before deploy** — an enclave that comes up against a stale binding
  attests correctly, is refused by Key Vault, and exits.
* **bind widens** the release policy to `{old, new}` rather than replacing, so a
  failed create can still be rolled back.
* **verify** fetches a real attestation and compares it to what the *key*
  requires, not to what the script believes it generated.
* **narrow** closes the window — and only runs after `verify` passes.

Dry run is the default; only `--apply` touches Azure.

After origin-specific verification and key-policy narrowing succeed, re-enable
that endpoint and verify its health plus the shared hostname again. On failure,
leave it drained and restore the saved container definition and previous key
policy; never drain or replace the healthy peer until recovery is verified.

```bash
az network traffic-manager endpoint update --resource-group tr-azure --profile-name trquill-azure-gw --name <dubai-or-sydney> --type externalEndpoints --endpoint-status Enabled --output none
```

### 3.5 Publish the region

Add the API host to Cloud DNS pointing at the container group's IP (the deploy
does this and then waits for propagation), and add the region to the control
plane's probe targets — see §5.

### 3.6 Publish the measurement

`--apply all` stops after `verify`, before `narrow`, whenever the region attests
a hostdata that is not yet in `trust-page/trust/accepted-hostdata-azure.txt`.
That is the design: a verified deploy nobody outside can check is not done. The
gate prints the exact command; it is Azure-only and names the build the
verified template deploys — image digest and bundle version read from
`template.json` itself, build commit from `template-build-commit.txt`, which
the template phase pinned — never HEAD and never a later build that was not
deployed. Only `--source-commit` is left for you to fill in:

```bash
python3 tools/capture-plane-measurements.py --plane azure --write --keep-accepted \
    --source-commit <oldest build still serving in any region> \
    --azure-region quill-enclave-<location>=<bundle version>,<build commit>,<image digest>
# commit trust-page/ (fires publish-trust-azure.yml), wait for the page, then,
# with the SAME region environment the deploy ran under (§3.4: LOCATION,
# RESOURCE_GROUP, MAA_ENDPOINT, API_HOST, and WORKDIR if you set one — the
# workdir holds this region's verified template):
LOCATION=<location> RESOURCE_GROUP=<rg> MAA_ENDPOINT=<attest host> API_HOST=<api host> \
  ./tools/deploy-azure-aci.sh --apply narrow
```

- `--plane azure` reads and writes only the Azure files. Never publish an Azure
  release with the default `--plane all`: it rewrites the AWS record with the
  same commit and, with `--keep-accepted`, can widen the AWS accepted set.
- Each region's block names its own build. A region whose hostdata did not
  change keeps its published provenance; only the region just deployed needs
  `--azure-region`.
- While the regions run different builds, `--source-commit` is the OLDER build
  (the capture refuses a newer one): quill-router's format-ordering gate reads
  it as what every enclave can read. After the second region, capture again
  without `--keep-accepted` and with the new build as `--source-commit`.

---

## 4. Routine operations

| task | command |
|---|---|
| deploy a new image | `./tools/deploy-azure-aci.sh --apply all` (env as §3.4) |
| re-verify a live region | `./tools/deploy-azure-aci.sh --apply verify` |
| **audit a region** | `./tools/deploy-azure-aci.sh audit` (read-only) |
| close a window left open | `./tools/deploy-azure-aci.sh --apply narrow-live` |
| container logs | `./tools/deploy-azure-aci.sh logs` |

### `audit` — run this before believing a green dashboard

Read-only, and it asks the two questions nothing else asks about a region that
is already up:

1. **Is the running workload still authorized?** It holds its unsealed secrets
   in memory, so it survives losing its key release and dies at its next **cold
   start** — at no time of your choosing.
2. **Is a bind window still open?** A deploy that dies at `verify` leaves it
   open by design so rollback stays possible. If nobody then runs `narrow`, a
   retired measurement keeps the right to unseal every current credential.

Both describe a fleet that is serving, green, and wrong about what happens next.

### `narrow-live`

`narrow` narrows to what the local workspace built, which is unavailable when a
deploy failed weeks ago on another machine. `narrow-live` narrows to what is
**running**, after proving it attests — narrowing to an unverified measurement
is worse than the open window it replaces.

---

## 5. Verification

Derive `HOST_DATA` **independently** of the token, or you are checking the token
against itself:

```bash
HD=$(az container show --name quill-enclave-<region> --resource-group TR-TEE-<REGION> --query confidentialComputeProperties.ccePolicy -o tsv | base64 -d | shasum -a 256 | cut -d' ' -f1)
```

```bash
python3 tools/verify-attestation.py --api-host <api host> --expected-maa-issuer https://<attest host> --expected-hostdata "$HD"
```

Negative control — a deliberately wrong measurement **must** fail, or the check
proves nothing:

```bash
python3 tools/verify-attestation.py --api-host <api host> --expected-maa-issuer https://<attest host> --expected-hostdata 00000000000000000000000000000000000000000000000000000000000000ff
```

### Control-plane probes

Region probe targets live in `scripts/deploy/azure_control_plane.sh`
(`GATEWAY_REGION_TARGETS`) in the **quill-router** repo, as
`name=connect_host[@public_host]`. The name binds the endpoint to its public
status component in `synthetic/components.py`.

The `@public_host` suffix is required wherever a region serves its own hostname
rather than the canonical one — without it the probe presents an SNI the region
has no certificate for and a healthy region publishes as **down**.

A region missing from these targets is not probed at all, and an unprobed
component renders blank, which reads as "no incidents" rather than "unknown".
Two structural tests enforce that the component list and this variable agree.

Deploy the control plane with `bash scripts/deploy/azure_control_plane.sh`.

---

## 6. Invariants, and what enforces them

| invariant | enforced by |
|---|---|
| release policy and container change together, in order | `deploy-azure-aci.sh` phases + `tools/test_deploy_azure_aci.py` |
| a deploy reuses the shared certificate | encrypted Azure Blob cache set in every region |
| a fault restarts instead of becoming permanent | `restartPolicy: OnFailure` (override `RESTART_POLICY` only to debug) |
| a crash-loop fails the deploy fast | rising-restart-count check in `verify` |
| DNS is a precondition, not an assumption | resolution gate before the `/attestation` wait |
| every region is probed, at a name it serves | `tests/test_per_enclave_probes.py` (quill-router) |
| GCP and Azure map the same logical provider secrets | `enclave-go/internal/bootstrap/provider_parity_test.go` |
| grants exist before a deploy needs them | `bootstrap-azure-region.sh` prerequisite check |
| Azure has no GCP runtime credential | Azure build-tag boundary tests + deploy `preflight` |

Run the tool tests directly:

```bash
python3 tools/test_deploy_azure_aci.py && python3 tools/test_bootstrap_azure_region.py
```

---

## 7. Known gaps

* **Azure BYOK is intentionally disabled.** Existing envelopes use GCP KMS.
  Add cloud-specific envelopes before enabling BYOK on Azure; do not restore a
  Google credential as a shortcut.
* **Traffic Manager is availability routing, not attestation routing.** The
  shared hostname fails over between UAE North and Australia East, but each backend
  still needs independent attestation probes before it remains eligible.
* **Attestation is probed by nonce only.** The full binding — cert fingerprint
  in the MAA document, exporter channel binding, same-socket follow-up — is
  checked by `verify-attestation.py`, not by the status page.
