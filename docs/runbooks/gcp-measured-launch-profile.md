# GCP production launch profile

The multi-provider image freezes the credential resource **names**, not their
contents. Rotate values in Secret Manager normally. Changing a provider
binding, settlement key, CA, or control-plane authority requires a measured
release. `gcp_serving_metadata.py` compares the full region request to the
image before creating a template. Do not silently discard a mismatch.

Only `QUILL_GCP_REGION` and `QUILL_USAGE_HEARTBEAT=on` are supplied to serving
instances. Startup accepts one of four known regions, derives the hostnames
and ACME email, and rejects an explicit host. Two additional launcher inputs
are for isolated one-shot certificate tasks: `QUILL_GCP_ACME_TASK` must name a
compiled action, and issuance validates `QUILL_API_HOST` as a single gateway
host. These tasks return before loading provider credentials or serving.
Rollback reuses the previous immutable regional template, not the new compiler.

## Before promoting the first image

1. With the normal Terraform identity, plan `infra/gcp/settle-outbox` using
   the existing project number and pager channels. Require additive changes
   only. Keep the legacy log alert and its recipients.
2. Verify GCS finalizations under the dead, quarantine and attention prefixes
   publish to the dedicated topic with payload NONE. This sends event metadata,
   not object contents. Coordinate a pager test: create a harmless synthetic
   marker **only under attention/**, confirm the topic metric increments and
   the existing on-call channel receives it, then remove the marker. Never
   fabricate a billing terminal or use the pending prefix. Check any additional
   operator-owned alarms that consume the launcher stream before promotion.
3. Run the protected build and independent rebuild. Obtain exact-digest
   custody approval for sealed TLS; do not reuse an older image grant. Test
   on a non-serving instance with no customer traffic. Workload stdout/stderr
   are unavailable by design. Preserve the signed storage/KMS custody proof
   and verify successful task termination independently. Do not restore
   serial or Cloud Logging redirects to manufacture a pass.
4. After each normal regional canary verify the signed digest, the two serving
   overrides, listener health, session binding, heartbeat and rollback gates.
   Launcher infrastructure logs and Cloud Audit Logs are not workload stdout.
   Do not claim this profile for AWS, Azure or a historical single-provider image.
