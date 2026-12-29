# Chutes TEE measurement snapshot

`chutes_measurements.json` contains the release-pinned snapshot fetched from
`https://api.chutes.ai/servers/tee/measurements` on 2026-08-15, plus the eight
live-verified 1.4.1 profiles and the reviewed 1.4.1, 1.5.0, 1.6.0, 1.6.1 and 1.6.2
profiles described below.

SHA-256: `34e3948295d12510ed21a51fde87c744ede93c3f271a06d8e8dc518296bad5b8`

The verifier accepts only an exact MRTD and runtime RTMR0 through RTMR3 match
from this file. A Chutes measurement change therefore fails closed until the
new public snapshot is reviewed, tested, committed, and deployed in a newly
attested TrustedRouter image.

## December 29, 2026: the pre-1.6 cutoff moves to January 15

Chutes planned to retire its VMs older than 1.6.0 by December 31, 2026, and the
verifier refused them from 2027-01-01 00:00 UTC. A keyless scan of the public
evidence endpoints on December 29 (16:08 to 16:12 UTC) returned 153 evidence
records for 24 models. All five measurements of 148 match a profile in this
file, but only 47 of those records match a profile for 1.6.0 or later. Seven of
the 24 models had no accepted record on 1.6.0 or later. Two more models returned
no evidence.
A record is one instance of one model, so these are not counts of distinct
machines.

The cutoff is therefore 2027-01-15 00:00 UTC. Nothing else changes: the same
pinned profiles, Intel and NVIDIA checks and key binding apply. On these VMs the
quote binds the encryption key to the attested machine, not to the model's
workload; only 1.6.0 and later bind the workload.

## December 24, 2026 review of VM 1.6.1 and 1.6.2

Chutes began moving its machines to VM 1.6.1 (released December 21) and 1.6.2
(December 23). The December 24 public-catalog check captured 41 previously
unpinned evidence records across 12 model IDs, including two Kimi K3 records and
one gemma-4-31B-it-heretic record. They match exactly these nine profiles:

| VM | Profile | Records verified |
| --- | --- | --- |
| 1.5.0 | `8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]` | 1 |
| 1.5.0 | `8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]` | 1 |
| 1.6.1 | `8xh200 [10.2.1, numa-188c-1128g-nvsw-node0]` | 1 |
| 1.6.1 | `8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]` | 3 |
| 1.6.1 | `8xpro_6000 [10.2.1, flat-188c-768g]` | 7 |
| 1.6.1 | `8xpro_6000 [10.2.1, numa-124c-672g]` (seven GPUs) | 6 |
| 1.6.1 | `8xpro_6000 [10.2.1, numa-124c-768g] (58443435b208)` | 14 |
| 1.6.2 | `8xb300 [10.2.1, flat-252c-1944g]` | 2 |
| 1.6.2 | `8xpro_6000 [10.2.1, numa-124c-768g] (58443435b208)` | 6 |

Seven more were added that were not seen on a machine. Each joins a hardware
layout (RTMR0) verified on a live 1.6 machine with a release (MRTD, RTMR1,
RTMR2 and RTMR3) verified on another live machine, and Chutes publishes that
exact combination. These pins avoid measurement-based refusal if those hardware
and release combinations come online and pass verification:

* 1.6.1: `8xb300 [10.2.1, flat-252c-1944g]` and
  `8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]`
* 1.6.2: the `numa-124c-1128g-nvsw-node1`, `numa-188c-1128g-nvsw-node0` and
  `numa-188c-1128g-nvsw-node1` H200 profiles, and the `flat-188c-768g` and
  `numa-124c-672g` PRO 6000 profiles

The other 34 published 1.6.1 and 1.6.2 profiles stay refused. The source is
`https://api.chutes.ai/servers/tdx/measurements`, SHA-256
`3a5e1da8ccd4de3f9ee6a5bfff3c0b76ff7aa4ef2c363d8652f0e71fb29fd909`. These are
provider-published references, not a guest image rebuild.

At 21:53 UTC, real Intel and NVIDIA verification passed for all 41 records,
newly requested. The table counts them by the profile their signed quote
matches. The signed response nonce was checked. The device nonce was taken from
NVIDIA evidence, so its derivation from the challenge and the instance's E2E key
was not independently verified. For the 39 workload-bearing records, the
collector took the config ID from the returned workload and looked up its digest
among published versions of that chute. Authenticated discovery was not used to
verify the instance's key, config ID or exact chute version. The two 1.5.0
records carried no workload. No inference was sent.

Fresh gateway verification checks the discovered E2E key and, for
workload-binding releases, the discovered config ID and published digest for the
discovered chute version. Ordinary requests may reuse an unexpired proof for the
same discovery identity. Staple requests require fresh verification.

The published verification guide and the live checks support the same
workload-binding layout for all three releases. In the public
[sek8s repository](https://github.com/chutesai/sek8s) these files have the same
git blob at tags v1.6.0, v1.6.1 and v1.6.2:

* `src/sek8s/sek8s/services/attestation.py`: `7bc890fa26032cfae5c4fe45f293c748c6ed2d03`
* `src/sek8s/sek8s/workload/digest.py`: `f176972edaa9e59ae74c3d8c2d9299dd6660dc8e`
* `src/attestation-proxy/attestation_proxy/service.py`: `9ba263b5dfc151df9576038ce070ce6e0a31b723`

`src/sek8s/sek8s/workload/runtime.py` is the same at v1.6.0 and v1.6.1. Its
v1.6.2 differences concern error reporting. The
[changelog](https://github.com/chutesai/sek8s/blob/9cc25b07742307204c7a0e2c44bc231c32299272/changelogs/vm/CHANGELOG.md)
lists the other changes.

The verifier rejects unsupported release labels in the embedded list and rejects
quotes whose measurements are absent from that list. Adding a release requires
explicit review and a verifier update.

## December 20, 2026 live fleet review

On December 20 the 15 Chutes models we route or hold listed 57 machines in
discovery. We accepted 31 and refused 26. Every machine listed for two held
models (SN120-I-9B and Qwen3.8-27B-Uncensored) was refused, so they always
failed. The 26 refused machines use exactly these eight profiles:

| VM | Profile | Machines verified |
| --- | --- | --- |
| 1.4.1 | `8xh200 [10.2.1, numa-188c-1128g-nvsw-node0]` | 3 |
| 1.4.1 | `8xpro_6000 [10.2.1, numa-204c-768g]` | 3 |
| 1.5.0 | `8xb300 [10.2.1, flat-252c-2304g]` | 1 |
| 1.5.0 | `8xh200 [10.2.1, numa-188c-1128g-nvsw-node0]` | 1 |
| 1.5.0 | `8xpro_6000 [10.2.1, flat-188c-768g]` | 3 |
| 1.5.0 | `8xpro_6000 [10.2.1, numa-124c-768g] (e934882e4c94)` | 2 |
| 1.5.0 | `8xpro_6000 [10.2.1, numa-204c-768g]` | 10 |
| 1.6.0 | `8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]` | 3 |

Only these were added, from the same published list reviewed on December 19
(`b10882a3...d10cc6`). Fresh evidence from all 26 machines passed
`TestLiveChutesEvidence` with real Intel and NVIDIA verification, using a
candidate list holding only these eight profiles. No inference was sent.

In each profile MRTD, RTMR1, RTMR2 and RTMR3 (firmware, kernel and root
filesystem) equal those of a profile already reviewed for the same VM release.
Only RTMR0, which covers the virtual hardware layout, is new. The other
published 1.4.0, 1.4.1, 1.5.0 and 1.6.0 profiles stay refused until a machine
using them is verified. These are provider-published references, not a guest
image rebuild.

Seven of the eight are pre-1.6 profiles, so they stop being accepted at
2027-01-15 00:00 UTC like the older ones (see the December 29 review).

## December 19, 2026 workload attestation

Only `8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]` was added for VM
1.6.0. The source is `https://api.chutes.ai/servers/tdx/measurements`,
SHA-256 `b10882a3a913834b04d481baa8be8f93d09b95705bdc57cba365058696d10cc6`.
The published `rtmr0` through `rtmr3` map directly to `runtime_rtmrs`.
This is a provider-published reference, not a guest or model image rebuild.

The old verifier rejected a live DeepSeek V4.1 Flash 1214 quote even
with the corresponding candidate pin. The updated verifier matched the
embedded profile, all eight GPUs and all four NVSwitches with real Intel
and NVIDIA verification. Fresh discovery through the local GCP client
and sidecar also passed, including re-verifying the filtered staple.
No inference or production deployment is implied by these checks.

* [VM v1.6.0 workload identification](https://github.com/chutesai/sek8s/blob/2fd9a1e7da7a3b7ed6f5b8f6f19b7c75f72845e0/src/sek8s/sek8s/workload/runtime.py)
  and [quote binding](https://github.com/chutesai/sek8s/blob/2fd9a1e7da7a3b7ed6f5b8f6f19b7c75f72845e0/src/sek8s/sek8s/workload/digest.py)
* [Verification guide](https://github.com/chutesai/sek8s/blob/240ec8a6c422a4e90d647d78db29ad5c9bdcd9c6/docs/tee-verification.md)
  and [reference implementation](https://github.com/chutesai/sek8s/blob/240ec8a6c422a4e90d647d78db29ad5c9bdcd9c6/tools/tee-verify/verify_chute.py)

Only the pinned TDX profile selects the report layout. For 1.6.0 the
gateway checks the signed workload against the requested chute, the
discovered config and the image digest Chutes publishes for the exact
discovered version. It verifies the original signed device strings,
not re-serialized JSON, and requires the chute's GPU allocation and the
host's exact switch count. Both NRAS calls use the original nonce/key
hash, **not** the workload hash. The standalone verifier takes those
expected discovery values from the receipt-bound bundle; it does not
independently authenticate to Chutes to repeat discovery.

Pre-1.6 profiles remain platform-only through January 14 UTC. Legacy
proofs cannot be issued or cached past 2027-01-15 00:00 UTC. A failed
1.6 check never retries the old formula. Unknown VM profiles, omitted
switch policies and unsupported platforms still fail closed.

For a prompt-free live check run `TestLiveChutesWorkload` in
`enclave-go/internal/llm` with `-tags cloud_gcp,llm_multi`, the local
GCP sidecar on `TINFOIL_ATTEST_SOCKET`, `CHUTES_API_KEY`, and
`TR_LIVE_CHUTES_CHUTE_ID` and `TR_LIVE_CHUTES_WORKLOAD_INSTANCE` set
to a known workload. It fails if discovery omits that specific instance.

## November 3, 2026 Kimi K3 investigation

The only advertised Kimi K3 TEE instance returned its CPU quote in signed
`evidence.quote`, while older instances still returned signed
`evidence.tdx_quote`. The release verifier understood only the latter and
rejected the request before any prompt was sent. Supporting both signed names
exposed a second, independent gate: this instance runs a new 1.5.0 workload.

Only the live-verified `8xb300 [10.2.1, flat-252c-1944g]` 1.5.0 profile is
added here. MRTD, RTMR0, and RTMR1 match that hardware profile's prior release;
RTMR2 and RTMR3 changed. All five measurements must still match exactly.
The downloaded public reference-manifest SHA-256 was
`d675fbfd6ace09f02e2145f4737964ea49bca41ce5211c12204436a517fbdf73`.
No other 1.5.0 profile is accepted, and the older reviewed profiles are retained.

Reviewed immutable upstream source at the `v1.5.0` release commit
`a526aef429e96f07a8971483736c4c000dcbf07a`:

- [Attestation response and quote format](https://github.com/chutesai/sek8s/blob/a526aef429e96f07a8971483736c4c000dcbf07a/src/sek8s/sek8s/services/attestation.py)
- [Signed evidence proxy](https://github.com/chutesai/sek8s/blob/a526aef429e96f07a8971483736c4c000dcbf07a/src/attestation-proxy/attestation_proxy/service.py)
- [Measured root-filesystem verification](https://github.com/chutesai/sek8s/blob/a526aef429e96f07a8971483736c4c000dcbf07a/ansible/guest/roles/rootfs-measure/files/rootfs-verify)
- [Release changelog](https://github.com/chutesai/sek8s/blob/a526aef429e96f07a8971483736c4c000dcbf07a/changelogs/vm/CHANGELOG.md)

The generic quote name does not add SEV-SNP support to TrustedRouter. The
verified bytes must still be a non-debug Intel TDX v4 quote with current
collateral, a trusted workload, and the correct fresh nonce, ML-KEM key, and
certificate-key bindings. Conflicting signed aliases are rejected, and the
unsigned outer `quote` field is never used as a substitute.

The new-format and exact-measurement regression tests failed on the old code.
The repaired sidecar suite passes with the race detector, including rejection
of tampered signatures, wrong keys/nonces, debug mode, unpinned measurements,
outdated TCB, non-TDX quotes, failed NVIDIA evidence, and mutation of each of
the five measurement registers. Real Intel and NVIDIA verification passed.
`TestLiveChutesE2EEAttestedPong` passed against `moonshotai/Kimi-K3-TEE` in
11.67 seconds using the local sidecar with these embedded pins and no candidate
override. The canary sent only a synthetic PONG request.

This is verification against provider-published reference measurements, not an
independent rebuild of the guest image. The local canary is not evidence of a
production rollout. Merging and deploying this new workload pin requires the
operator's explicit approval of this exact reviewed update.

## October 8, 2026 pool-wide investigation

Fresh nonce-bound evidence from the live TEE catalog found six additional
1.4.1 profiles in active pools. Every profile below passed real Intel TDX,
nonce/key binding, and NVIDIA verification before being pinned:

- `8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]`
- `8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]`
- `8xh200 [10.2.1, numa-236c-1128g-nvsw-node1]`
- `8xb300 [10.2.1, flat-252c-1944g]`
- `8xb300 [10.2.1, numa-flatpci-252c-2304g]`
- `8xpro_6000 [10.2.1, numa-124c-768g] (f2ab1d61fa64)`

These use the immutable 1.4.1 source linked below. The downloaded reference
manifest SHA-256 was
`2ef4fa820fd2339b7da647d77d1f0738714a677c5b88f6c07cc7970e081dc0ef`.
Only these live-verified additions are trusted; this is not automatic acceptance
of the provider's entire manifest or an independent guest-image rebuild.
Tests mutate MRTD and each runtime register separately for all six profiles.

The B300 pool's signed NRAS hardware claim is the exact literal `GB110`.
The verifier now recognizes that label only for B300 profiles, rejects
`GB112` and `GB110 unknown`, and still requires every signed security claim
and the pinned CPU workload measurements. This does not independently certify
a retail GPU SKU. NVIDIA's public architecture list identifies GB110 as
[Blackwell](https://github.com/NVIDIA/open-gpu-doc/blob/master/classes/3d/README.txt).

With the release-pinned verifier, encrypted PONG canaries passed for both
Qwen3.5 397B and Kimi K3, which previously failed before inference.
Qwen3 235B Thinking still cannot supply evidence (`chutes_version >= 0.6.0`
required) and is held out of routing. Unreviewed older and newer profiles
remain rejected, including an observed 1.4.0 pool member; callers may retry
another independently verified instance before sending any prompt.

## October 5, 2026 Mistral Nemo investigation

Fresh evidence for `unsloth/Mistral-Nemo-Instruct-2407-TEE` identified another
1.4.1 profile missing from the August snapshot:
`8xpro_6000 [10.2.1, numa-124c-768g] (58443435b208)`.
The candidate passed the real Intel and NVIDIA verification, including
nonce/key binding. Only that exact profile was added. A regression test
failed before the addition and rejects mutation of each measured register.
The reference-manifest JSON captured for this review has SHA-256
`1ee0b619fefef03eaea89acdc9e714eb260a05651036fb9205376662bfad314c`.
Release provenance is the same immutable 1.4.1 source reviewed below.

The full `TestLiveChutesE2EEAttestedPong` passed in 11.65 seconds with the
release-pinned verifier, fresh nonce, verified CPU/GPU evidence, encrypted
invocation, and authenticated response decryption. No candidate override was
used for this canary.

The provider also intermittently returned 502 while fetching evidence.
That remains an upstream availability failure, not permission to bypass
verification. Qwen3 235B Thinking's three advertised instances instead
returned 400 requiring `chutes_version >= 0.6.0`; updating workload pins
cannot repair their missing evidence capability.

## October 4, 2026 GLM-5.2 investigation

Fresh evidence for `zai-org/GLM-5.2-TEE` reproduced the production failure:
Intel TDX verification and nonce/key binding passed, but the workload was not
in the August allowlist. The matching public profile was version `1.4.1`,
`8xb200 [10.2.1, flat-272c-1536g]`. With that exact profile, the same evidence
passed the full verifier, including every NVIDIA GPU security claim. The
regression test failed before adding the profile and checks that mutating any
of MRTD or RTMR0 through RTMR3 still fails closed.

`TestLiveChutesE2EEAttestedPong` then passed against GLM-5.2 in 17.16 seconds
using the real sidecar with the new pin, a fresh nonce, verified CPU/GPU
evidence, ML-KEM encrypted invocation, and authenticated response decryption.
This proves the tested path, not every Chutes instance or production rollout.

Only that profile was added. The downloaded manifest also advertised other
1.4.x and 1.5.0 profiles; this change does not automatically trust them. Its
source SHA-256 was
`641e5548949ad85ffec02eff4b2621ea6f284eac5a59745e41607e10395ad1b5`.

Reviewed release provenance:

- [Immutable 1.4.1 source and changelog](https://github.com/chutesai/sek8s/blob/66ac30dc45b1ea1f1da46d573681649ded5e41c6/changelogs/vm/CHANGELOG.md)
- [Reproducible-build procedure](https://github.com/chutesai/sek8s/blob/66ac30dc45b1ea1f1da46d573681649ded5e41c6/docs/reproducing-measurements.md)

This is verification against the provider-published reference measurements,
not a claim that TrustedRouter independently rebuilt the guest image.

`gpu_count` is server capacity, not the number of GPUs allocated to every chute.
The signed instance evidence is filtered to `CHUTES_NVIDIA_DEVICES`, so a
single-GPU model on an eight-GPU server returns one GPU report. The verifier
requires 1 through `gpu_count` reports and independently verifies every report
with NVIDIA NRAS, including nonce, signature, security claims, and hardware
model checks. Empty, oversized, tampered, or partially verified sets fail closed.

Reviewed upstream implementation:

- [Chutes instance evidence request](https://github.com/chutesai/chutes/blob/08d79872854a664de16b32b14cd0bf947e427517/chutes/entrypoint/verify.py#L327)
- [sek8s allocation filtering](https://github.com/chutesai/sek8s/blob/168804d44aec62546f601d53f565cb0f3b963cf8/src/sek8s/sek8s/providers/nvtrust.py#L68)

NVIDIA's signed `hwmodel` for the RTX PRO 6000 instance tested on 2026-09-09
is `GB20X`, not the marketing name `pro_6000` or the die name `GB202`.
The verifier accepts that exact literal for this profile, not arbitrary
`GB20*` values. A hardware-family claim does not independently prove an exact
retail SKU; the pinned TDX measurements and signed NVIDIA security verdicts
are also required. See the [RTX PRO 6000 attestation report](https://github.com/NVIDIA/nvtrust/issues/150)
and the [provider's live attestation example](https://docs.verda.com/cpu-and-gpu-instances/confidential-computing/#run-nvidia-gpu-attestation).

## Live verification

`TestLiveChutesEvidence` verifies an evidence envelope with the real Intel and
NVIDIA services. Supply a JSON object with `chute_id`, `instance_id`, `nonce`,
`e2e_pubkey`, and `evidence`, obtained using a newly generated challenge nonce.
For 1.6.0, 1.6.1 and 1.6.2 include `config_id` and `version` from E2E discovery,
`gpu_count` from the chute's node selector and `image_digest` from the public
version listing, not from the evidence being checked. Run from this directory:

```sh
TR_LIVE_CHUTES_EVIDENCE_PATH=/path/to/evidence.json \
  go test -tags gcp . -run '^TestLiveChutesEvidence$' -count=1 -v
```

This verifies captured evidence only; the production client must generate its
own fresh nonce and bind the verified key to its encrypted invocation. The
gateway's `TestLiveChutesE2EEAttestedPong` exercises that full path. It passed
against `unsloth/Mistral-Nemo-Instruct-2407-TEE` with this verifier on
2026-09-09 UTC, including fresh TDX/NVIDIA verification and an encrypted PONG.
Neither live test runs in ordinary CI without its explicit opt-in environment.

To diagnose a newer published profile without changing production trust,
`TestLiveChutesEvidence` also accepts
`TR_LIVE_CHUTES_CANDIDATE_MEASUREMENTS_PATH`. This test-only override still runs
all Intel, nonce/key binding, and NVIDIA checks. It is not a runtime setting and
must not substitute for reviewing and pinning a release.
