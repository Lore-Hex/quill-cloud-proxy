# PrivateMode v1.68 deployment drift (December 16, 2026)

**Evidence for a pin update, not evidence of a completed rollout.** Keep the
reviewed v1.64.0 client, per-request credentials, strict OCSP, the immutable
embedded manifest and pinned loopback TLS. No plaintext fallback.

## Deployment and evidence

The vendor moved from continuum-843cc9 to continuum-f5ee7a. The live manifest
changed at 13:46 UTC and release v1.68.0 was published at 14:01 UTC. Our hourly
check passed at 13:18 UTC and failed at 14:18 UTC. The last successful
PrivateMode request we recorded was in the 13:00 UTC hour.

- [Public source](https://github.com/edgelesssys/privatemode-public/tree/75a943aecde87ce657afc4e62227fb244f591cd9)
  archive SHA-256 03273305302fc5d1e936cb707c5e6128454ed246fbbb2e6503320873e193a5de.
- [Candidate](../evidence/privatemode-v168-candidate-manifest.json) SHA-256
  3eff7d793b7a0676c88fc3b85400cf6e0f6191a9046c09b0e404a7ffb0d17587,
  identical in the release asset and at the vendor's live URL. Previous pin
  712df4071fa6bda9753a32b22db2211f1d3da99306686efa5d473c3bc0af8089.
- **New recovery owner**, SHA-256 of the sole SeedshareOwnerPubKeys string:
  11aed687bbc3d3a7dae966ecb5f9baf28a4a7535295141bb86714f05ff64c17b.
  Not source-reproducible. Accepted under the operator's delegation for routine
  rotations recorded in the v1.67 review. There are no workload owner keys.
- `reproduce-privatemode-v168.yml` regenerates all nine policies and the
  hardware reference values with Contrast v1.28.1, and rebuilds the five
  security images. It must pass on the final head before merge.

## Scope of review

- **SNP:** the minimum microcode rises from 88 to 91. Nothing else changes.
- **TDX:** the existing entry is unchanged. A second entry admits one machine
  (PIID a524f8dfc71f20037064ff88d5a9528f) with MRSEAM eddfa0c1...642d3c. Intel's
  [module list](https://github.com/intel/confidential-computing.tdx.tdx-module#readme)
  gives that value for TDX module 2.0.20, and the existing ab62561a...127f6b for
  1.5.34. MRTD, RTMRs and the TCB evaluation floor match the first entry.
- **Policies:** nine instead of eight. All eight existing policy hashes changed;
  their names and roles match once the namespace is substituted. The new one serves
  `deepseek-v4.1-flash` from `LibertAIDAI/DeepSeek-V4.1-Flash-1214-NVFP4`; its
  disk root matches models.yaml. We did not rebuild that volume. We do not route
  this model, and the operator allowlist does not change.
- **inference-proxy:** adds a restart endpoint (port 8385, and 8386 and 8387
  for the colocated embedding and Voxtral proxies) that drains and
  restarts a workload. It requires a client certificate with the
  `replica-restart` name and returns no request content. Frames are now read in
  bounded steps. The other changes are adapters, metrics and dependencies.
- **Serving images:** vLLM and unstructured-api keep their v1.67 digests. The
  open review condition on those two images still applies.

## Rollout

Complete the [rollout gate](privatemode.md#rollout-gate) on the final revision.
Boot probes from before the switch are not evidence. Check each region's image
revision and a fresh encrypted probe before declaring recovery.
