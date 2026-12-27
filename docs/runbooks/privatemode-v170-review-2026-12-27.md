# Privatemode v1.70.0: candidate, not a deployment approval

**Hold the production pin transfer.** The vendor moved from continuum-689d49
to continuum-8bdb2a. A v1.69-only client should reject the replacement. Older
gateways that show `source: signed-release` can instead follow the vendor
without independent review. Neither a signature nor a green startup probe
establishes equivalence with the reviewed policy.

## Reproduction

- [Immutable release](https://github.com/edgelesssys/privatemode-public/releases/tag/v1.70.0),
  source `69407f8f7f058a916f87e0cc196013d4ce6b0073`, tarball SHA-256
  `a63ac905ee5bdaa15bf160dbcb6a110e01463268ae86bffe17810afc55d28321`.
  The [candidate](../evidence/privatemode-v170-candidate-manifest.json)
  matches the signed release and CDN byte-for-byte, SHA-256
  `c56cd6f5b77bf411034995f5f8688962ed5b3be2452597981747377a233bf73f`.
  Verified the release assets for the manifest and Contrast 1.28.3 Linux CLI
  (`1746e85849e318ce96ccbd01ac95ebdedfe3db30df772df01ce62d0cda0fac42`).
- [Run 52042253619](https://github.com/Lore-Hex/quill-cloud-proxy/actions/runs/52042253619)
  reproduced all nine policies, hardware references and five Nix-built images:
  attestation-agent, disk-mounter, inference-proxy, kernel-log, secret-service.
  Verified the downloaded policy and image archives against their GitHub digests
  and checked the outputs against the candidate and deployment. Repeat on the
  final head. This is not reproduction of vLLM, unstructured-api or model disks.
- The only excluded field is `SeedshareOwnerPubKeys`. The sole recovery key
  string hashes to `c8ec6cdddb7611f619debead206dd42f2cad1631d9f14c9248cac582723b815c`.
  It is not reproducible from source. No workload owner keys. Do not infer
  recovery-owner approval from successful reproduction.

## Review against v1.69

Contrast changes from 1.28.2 to 1.28.3. SNP TrustedMeasurement and both TDX
RTMR2 values change without lower TCB floors. The new radixark-glm-5-4-nvfp4
model root in models.yaml is not referenced by this deployment. Do not add it
to the native model list.

[deployment.yaml:438](https://github.com/edgelesssys/privatemode-public/blob/69407f8f7f058a916f87e0cc196013d4ce6b0073/deployment.yaml#L438)
adds GPU VBIOS 97.10.7e.00.03 alongside 97.10.86.00.0d for DeepSeek V4.1
Flash. See NVIDIA's [26.08.1](https://docs.nvidia.com/dgx/dgxb300-fw-update-guide/version-26-08-1.html)
and [26.09.1](https://docs.nvidia.com/dgx/dgxb300-fw-update-guide/version-26-09-1.html)
firmware tables. The expansion is not evidence of a compromise, but the
security equivalence of the added firmware has not been established.

The gateway does not select that workload. However, the vendor's
[scripts/adjust-manifest.sh:48](https://github.com/edgelesssys/privatemode-public/blob/69407f8f7f058a916f87e0cc196013d4ce6b0073/scripts/adjust-manifest.sh#L48)
adds the same continuum-etcd-client SAN to workload identities. The
[secret service role](https://github.com/edgelesssys/privatemode-public/blob/69407f8f7f058a916f87e0cc196013d4ce6b0073/secret-service/internal/etcd/builder/builder.go#L239)
permits reads under the inference-secret prefix. Model selection alone
therefore does not prove isolation. Require a policy restoring the prior
constraint or evidence of equivalent protections covering this shared scope.

## Before promotion

Retain the measured v1.69 pin and its exact embedded comparison until review
is complete. Do not roll out this intermediate branch with a stale pin. After
review, bind the new exact bytes and identity in the measured build, move the
embedded comparison to the new reproduction job, and run the [rollout
gate](privatemode.md#rollout-gate). Include successful encrypted inference,
altered-manifest rejection, and confidential-only retry before output. Verify
measurements, compiled source, manifest digest and fresh encrypted responses
regionally. No restart, CDN refresh or change of tag is a substitute.
