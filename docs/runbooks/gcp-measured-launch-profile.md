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
   The Axiom first-attempt funnel is a separate prerequisite. Deploy and
   verify the authenticated control-plane receiver and dual-source growth
   worker first. Keep the legacy sink predicates and checkpoint. Verify two
   scheduled cycles; do not reset the watermark. A 204 from the receiver
   is not evidence of a working export.
3. Run the protected build and independent rebuild. Obtain exact-digest
   custody approval for sealed TLS; do not reuse an older image grant. Test
   on a non-serving instance with no customer traffic. Workload stdout/stderr
   are unavailable by design. Preserve the signed storage/KMS custody proof
   and verify successful task termination independently. Do not restore
   serial or Cloud Logging redirects to manufacture a pass.
   Send synthetic positive and negative POSTs directly to this isolated
   candidate with no real customer's key. Record the returned x-request-id,
   status, route and VM's numeric instance ID. For each, compute
   SHA256("gateway-attempt:gcp:" + instance_id + ":" + x-request-id).
   Read only these IDs from the growth log view. Each must project to a
   start and an end, the actual HTTP status, the correct route and the
   same ownership fingerprints as the existing collector. A
   read-only check is available with `python3 tools/check_growth_attempt_canary.py MANIFEST`
   (operator Cloud Logging access required). Supply a JSON object with
   `instance_id` and 3-16 `attempts`. Each contains `request_id`, `route`,
   the actual `status`, and expected `workspace_fingerprint`,
   `marketing_workspace_fingerprint`, and `credential_fingerprint` (empty
   strings for the anonymous case). Include an anonymous 401, an owned
   validation 400 and an owned 2xx. Never put API keys in this file. An anonymous
   failure has no owner; do not invent one. Check the collector's normal
   dated checkpoint and compare the first-attempt result on an isolated
   synthetic cohort, not a production customer's journey. An HTTP 200 is
   not a settlement. Test a retry with the same frame identity and require
   one logical attempt. Fail the promotion on a missing pair or a stale
   delivery heartbeat, on increasing lost frames, or if observed events
   are not accounted for after drain. Keep the previous fleet serving until
   all of these checks pass; never enable launcher stdout to pass the gate.
4. After each normal regional canary verify the signed digest, the two serving
   overrides, listener health, session binding, heartbeat and rollback gates.
   Launcher infrastructure logs and Cloud Audit Logs are not workload stdout.
   Do not claim this profile for AWS, Azure or a historical single-provider image.
