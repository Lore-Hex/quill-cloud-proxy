# PrivateMode v1.67 deployment drift (December 11, 2026)

**Recovery identity approved, not evidence of a completed rollout.** See the
[December 11 operator decision](https://github.com/Lore-Hex/quill-cloud-proxy/pull/1155#issuecomment-7640738345)
for the exact fingerprint and manifest below. Retain the
reviewed v1.64.0 client with per-request credentials, strict OCSP, immutable
embedded manifest and pinned loopback TLS. Do not substitute plaintext.

## Deployment and evidence

The upstream deployment switched from continuum-18eefe to continuum-843cc9.
A v1.66 verifier cannot authorize a key exchange with v1.67. Our check ran
successfully at 00:04 UTC December 11 (48678246379) and detected drift at
14:58 UTC (48808162593), despite an hourly schedule. A prior successful
boot probe does not survive a change of deployment as evidence of liveness.

- [Public source](https://github.com/edgelesssys/privatemode-public/tree/1ba67a24edee5783deff31fb3fcd567269416977)
  archive SHA-256 2068dec581b257ce584dadd6034b5d7e4105111683d9d1805c5a0f92345a5b8d.
- [Candidate](../evidence/privatemode-v167-candidate-manifest.json) SHA-256
  712df4071fa6bda9753a32b22db2211f1d3da99306686efa5d473c3bc0af8089.
  Previous pin 28bf838e62995e6296828ef78ae82c4f7aa25a189d177ded1c362d943a815c6c.
- **New recovery owner**, SHA-256 of the sole SeedshareOwnerPubKeys string:
  bb943f48d9866a1147ec2b5ed8a7c5a828325623486fe03e9ece7663105d757d.
  This key is not source-reproducible. There are no workload owner keys.
- [Run 48907056805](https://github.com/Lore-Hex/quill-cloud-proxy/actions/runs/48907056805)
  at 320f13f6 reproduced all eight policies and hardware reference values using
  Contrast v1.28.1, excluding only the separately fingerprinted recovery key.
  All five sandboxed Nix security image rebuilds matched, including the
  public secret-service OCI digest 69ffaf299faef2599e66b2215e1486818c3b7ecb654c6280e1d4fbf46eeb3b17.
  This digest is not a credential. Final-head CI is a separate gate.

## Scope of review

The SNP TrustedMeasurement and TDX RTMRs 1 and 2 change. All other reference
fields compare equal, including TCB floors and guest policy. Deployment
changes include driver 620.70.10 and vLLM 0.34.0. The GLM 5.3 Flash disk root
4ebdbddf2add336ea6d5dd601c155755f49264585a67736b4feebb8f797a9c49 matches
the vendor models.yaml entry for nvidia/GLM-5.3-Flash-NVFP4 revision
1d00738646cbb0c6d0a9eb403dac5f366f1473a7. This is not an independent
rebuild of the model volume. No other disk-root change was found in the
deployment diff. The vendor changed secret refresh synchronization and
removed its inference-proxy EngineLimitValidator with the vLLM upgrade.
The five-image reproduction does **not** cover the vLLM and unstructured-api
images. The prior open serving-image review condition still applies.
No change to the operator allowlist, model eligibility or inference origin.

## Isolated Linux qualification

Built from the gateway source with the reviewed launcher, sidecar, client
and a scratch filesystem. Synthetic data only. No change to production.

- Candidate: encrypted PONG with usage for gpt-oss-120b (76/17 tokens),
  glm-5.3 (21/4) and glm-5.3-flash (21/4). UID/GID 65532, zero effective
  capabilities, no_new_privs, core dump limits zero. Removing the coordinator
  policy caused HTTP 401 before inference.
- Real stale v1.66 rejection, then real independently attested Tinfoil:
  buffered 75/59, streaming 75/57. Exactly one fallback to PONG in each case.
- Simulated Tinfoil outage before output, then real encrypted v1.67
  PrivateMode: buffered 75/34, streaming 75/30, exactly one fallback each.
  Both qualification runs used the Trusted alias with supplied routes.
  The committed stale-pin test retains the original confidential alias;
  the opposite direction covers Trusted. The alias itself is not what
  authorizes these options.
  Both tests exercise the gateway with supplied candidate lists, not a
  production outage or end-to-end control-plane authorization. A named
  model, a no-fallback request or an already committed stream must not
  silently switch models.

## Before and after promotion

Baseline: all 15 GCP instances in us-central1, us-west1, us-east4 and
europe-west4 showed three manifest mismatches each. Direct TLS-preserving
checks of Dublin and Paris NLBs and Dubai and Sydney origins reported three
boot successes each; those are not proof of live v1.67 inference.

Complete the [rollout gate](privatemode.md#rollout-gate) on the final revision.
Use only the coordinated, signed regional workflows. Verify the actual
image revision, fresh encrypted probes and a synthetic request for each
region before declaring recovery. No cross-cloud failover is implied.

The v1.67 workflow also runs on an embedded manifest change and compares
the actual embedded bytes to the independently reproduced candidate. Move
that trigger and comparison to the new version's workflow on the next
rotation; keep the historical workflow reproducible against its own evidence.

For subsequent routine rotations, the operator delegated the identity decision
subject to independent verification. Record the exact owner fingerprint, source
and manifest with each release's evidence. Stop on incomplete verification or
reduced protections. This does not waive separate cloud administration controls.

Request an advance immutable manifest, public source
and a pre-cutover qualification endpoint from the vendor. Coordinate
overlap with regional promotion. Until then, compare the live digest to
the serving pins independently of boot status, and rely only on already
authorized verified alternatives during drift. Never auto-accept a new pin.
