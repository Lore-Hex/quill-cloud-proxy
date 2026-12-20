# PrivateMode v1.69 deployment drift (December 20, 2026)

**Evidence for a pin update, not evidence of a completed rollout.** Keep the
reviewed v1.64.0 client, per-request credentials, strict OCSP, the immutable
embedded manifest and pinned loopback TLS. No plaintext fallback.

## Deployment and evidence

The vendor moved from continuum-f5ee7a to continuum-689d49 and published release
v1.69.0 at 12:22 UTC. Our hourly check passed at 11:18 UTC and failed at 12:19
UTC. The last successful PrivateMode request we recorded was at 12:03 UTC; every
later one was refused.

- [Public source](https://github.com/edgelesssys/privatemode-public/tree/ec1e5aaf2eb706f3bfc788b06b167c10f7dad57e)
  archive SHA-256 5320da9babb446abb5d4f45251876086ad377ee49437f0abe4230e2d1d6eee7d.
- [Candidate](../evidence/privatemode-v169-candidate-manifest.json) SHA-256
  d86ed35231084ad7a5b15b085459486cd93accd94d43d40927ebd81abebcec86,
  identical in the release asset and at the vendor's live URL. Previous pin
  3eff7d793b7a0676c88fc3b85400cf6e0f6191a9046c09b0e404a7ffb0d17587.
- **New recovery owner**, SHA-256 of the sole SeedshareOwnerPubKeys string:
  10701eeb18a7bfc1b2e70b3ba5ad82d42912c31572e37084e95173a38c738e2a.
  Not source-reproducible. Accepted under the operator's delegation for routine
  rotations recorded in the v1.67 review. There are no workload owner keys.
- `reproduce-privatemode-v169.yml` regenerates all nine policies and the
  hardware reference values with Contrast v1.28.2, and rebuilds the five
  security images. It must pass on the final head before merge.

## Scope of review

- **Contrast 1.28.1 to 1.28.2:** adds three genpolicy fixes for vulnerabilities
  that were under embargo: container ID and root filesystem path checks, cgroup
  path traversal, and the /dev/shm mount source. This tightens the policy. It
  changes the SNP launch measurement and TDX RTMR2. MRTD, the other RTMRs,
  MRSEAM, the admitted machine and all TCB floors are unchanged.
- **Policies:** nine, as before. All nine hashes changed; their names and roles
  match once the namespace is substituted.
- **Security images:** disk-mounter is byte-identical. The other four are
  rebuilt with new nixpkgs and Contrast SDK pins. Their own source directories
  did not change; shared forwarder code now classifies client aborts and
  malformed forms as client errors and names a web-search upstream.
- **Web search:** the vendor's client gains an opt-in, experimental web search
  that sends model-written queries to a third party. It is in the client, which
  we do not update, and is off by default. We do not enable it.
- **vLLM 0.34.0 to 0.35.0, and unstructured-api:** new vendor-built images under
  the same build scheme as v1.65. We compared the vendor's vLLM tree with
  upstream at both versions. The vendor's log redaction is unchanged or
  stricter, and the watermark now also works with speculative decoding. We did
  not rebuild either image. The open review condition on those two images still
  applies.
- **Workloads:** speculative decoding is enabled for one model, with smaller
  cache settings. The operator allowlist does not change.

## Rollout

Complete the [rollout gate](privatemode.md#rollout-gate) on the final revision.
Boot probes from before the switch are not evidence. Check each region's image
revision and a fresh encrypted probe before declaring recovery.
