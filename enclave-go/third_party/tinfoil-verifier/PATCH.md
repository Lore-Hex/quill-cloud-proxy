# Local patch to tinfoil verifier v0.12.0

This directory is a vendored copy of
`github.com/tinfoilsh/tinfoil-go/verifier` at upstream version `v0.12.0`.
`LICENSE` is preserved from that release.

## Why this fork exists

The attestation sidecar runs inside an AWS Nitro enclave, which has no network
interface or DNS resolver. Its outbound connections must travel over vsock to
byte-pipe proxies on the parent instance. HTTP requests can use a custom
`http.DefaultTransport`, but the verifier's final TLS public-key binding check
called `tls.Dial` directly and therefore attempted DNS inside the enclave.

## Exact upstream source change

The socket patch in `client/enclave_other.go` differs from upstream as follows:

1. It exports a package-level `DialTLSContext` function variable whose default
   implementation calls `tls.Dial(network, addr, cfg)` unchanged.
2. `enclaveValidPubKey` calls `DialTLSContext("tcp", addr, &tls.Config{})`
   instead of calling `tls.Dial("tcp", addr, &tls.Config{})` directly.

No verification logic was changed. In particular, TLS certificate validation,
certificate fingerprint extraction, and the comparison
`certFP != enclaveVerification.TLSPublicKeyFP` remain in their original order
and are unchanged. There is no fallback on dial failure.

The embedding sidecar assigns the hook during startup. Its implementation dials
the allowlisted parent vsock proxy, wraps that byte stream with `tls.Client`,
preserves `tls.Dial`'s `tls.Config` and inferred `ServerName` behavior, and
completes the TLS handshake inside the enclave before returning. The parent
does not terminate TLS.

For upstream receipt stapling, `client/client.go` also retains the exact provider
report and Sigstore release bundle from a successful `Verify()` run in
non-serialized GroundTruth fields. It does not fetch a replacement document,
change a trust root, or treat a failed verification as success.

To audit this fork against the cached upstream module, run:

```sh
diff -ru --exclude=PATCH.md \
  "$(go env GOMODCACHE)/github.com/tinfoilsh/tinfoil-go/verifier@v0.12.0" \
  enclave-go/third_party/tinfoil-verifier
```

## Blob signature verification for the custody list

Three additions let the embedding sidecar verify a Sigstore signature over a
blob, the gateway's custody list, with this module's pinned sigstore-go. All
are new files. No upstream file and no existing function was changed.

1. `sigstore/blob.go` adds `(*Client).VerifyBlob(artifact, bundleJSON,
   identity, issuer)`. It accepts only a protobuf bundle in JSON whose media
   type is exactly `application/vnd.dev.sigstore.bundle.v0.3+json` and which
   holds a message signature. A legacy cosign bundle, a bundle of another
   version and a DSSE envelope are refused before any verification. The
   certificate's subject alternative name and OIDC issuer are given to
   sigstore-go as exact values with empty patterns, unlike `VerifyBundle`,
   whose identity is a pattern for release tags. The verifier options are
   `WithSignedCertificateTimestamps(1)`, `WithTransparencyLog(1)` and
   `WithIntegratedTimestamps(1)`: the time must be the transparency log's
   integrated time, which the log's signed entry timestamp covers. An RFC 3161
   timestamp is not consulted and cannot stand in for it. The function returns
   those integrated times as sigstore-go's verification result reports them.
   The bundle must therefore carry a Rekor v1 entry with a signed entry
   timestamp; one logged only in a log without integrated times cannot verify.
2. `client/trusted_root.go` adds `EmbeddedTrustedRoot()`, which returns a copy
   of the embedded `trusted_root.json`. The sidecar starts from that root and
   replaces it in memory with the one it fetches through TUF. The embedded
   root is a static fallback, not evidence of the current root.
3. `sigstore/context.go` adds `TUFState`, `TUFStateFromRoot(root)` (for tests
   using a non-default TUF root), and `NewClientWithState(ctx, previous)`.
   `NewClientWithState` is `NewClient` with the same single attempt per file
   and the same process-wide HTTP client, except that every request of the
   fetch is sent with `ctx` and TUF metadata is carried between refreshes.
   Each call creates a private temporary directory as the TUF client's cache
   path (never reading or writing the default cache under the user's home
   directory) and removes it before returning. When `previous` is non-nil, it
   seeds that directory with the previous fetch's `timestamp.json`,
   `snapshot.json`, and `targets.json` and passes the previous `root.json` via
   `WithRoot`; when `previous` is nil, it starts from the TUF root compiled
   into sigstore-go. After a full online refresh and target verification
   succeed, it reads back all four regular metadata files (each bounded to
   8 MiB) and returns them in a new immutable `TUFState` alongside the client.
   On any failure it returns `nil, nil, err`. `NewClient` puts no time limit on
   the fetch; with a deadline on `ctx` the fetch returns an error once the
   deadline has passed.

None of the additions changes `NewClient`, `VerifyBundle`,
`VerifyAttestation`, the Tinfoil verification path, a trust root, or this
module's `go.mod` and `go.sum`.

## GitHub immutable release verification for Privatemode manifests

Additional files let the embedding sidecar verify GitHub's immutable release
attestation over `edgelesssys/privatemode-public`'s `manifest.json` using
GitHub's Sigstore trusted root rather than the public Sigstore root. No
existing verification logic or Sigstore path behavior was changed.

1. `sigstore/release.go` adds `(*Client).VerifyGitHubRelease(artifact,
   bundleJSON)`, `EmbeddedGitHubTrustedRoot()`, and `EmbeddedGitHubTUFRoot()`,
   embedding GitHub's trusted root (`sigstore/github-trusted-root.json`) and
   GitHub's initial TUF root (`sigstore/tuf-root.json`).
   `VerifyGitHubRelease` accepts only a `v0.3` Sigstore protobuf bundle holding
   an `application/vnd.in-toto+json` DSSE envelope (message signatures are
   refused) and requires at least one verified RFC 3161 timestamp
   (`verify.WithSignedTimestamps(1)`): GitHub's internal CA issues no SCTs and
   writes no transparency log entry. The leaf certificate must carry exact SAN
   `https://dotcom.releases.github.com` exclusively and no Fulcio OIDC issuer
   extension (issuer regexp `^$`, matching GitHub CLI's strict release
   verification). The verified in-toto v1 statement must carry
   `predicateType` `https://in-toto.io/attestation/release/v0.2`,
   `predicate.repository` `edgelesssys/privatemode-public`, `repositoryId`
   `934881228`, `ownerId` `58512657`, a strict `vMAJOR.MINOR.PATCH` `tag`
   matching the `purl` tag, and exactly one subject named `manifest.json` whose
   `sha256` digest matches `artifact`. It returns the verified release tag and
   the earliest verified RFC 3161 timestamp.
2. `sigstore/context.go` generalizes its private-cache stateful TUF fetch
   helper and adds `NewGitHubClientWithState(ctx, previous)` for repository
   `https://tuf-repo.github.com` starting from the embedded `tuf-root.json`
   when `previous` is nil and applying the same monotonic TUF state rules.
   `NewClientWithState` keeps the public Sigstore repository and behavior
   unchanged.

## Dependency security updates

`go.mod` and `go.sum` also differ from upstream. The October 2026 security
maintenance pins `golang.org/x/net` to v0.62.0, `sigstore-go` to v1.2.1,
`rekor` to v1.5.2, `timestamp-authority/v2` to v2.1.2, and `in-toto-golang` to
v0.11.0. The updated graph no longer requires the legacy MongoDB driver.
The embedding sidecar
selects the same security fixes. These updates do not broaden our trusted
identities, measurements, TLS policy, or verification fallback behavior.

The upstream `in-toto-golang` replacement was a v0.9.0 fork whose only source
changes added WebAssembly build support. We remove that replacement so this
Linux sidecar and standalone verifier tests use the patched official module.
Go ignores dependency-level replacements when building the embedding sidecar,
so its production dependency was already the official module, not that fork.
The separate upstream logger replacement is unchanged.

Advisories: GO-2026-6866, GO-2026-6162, GO-2026-5952, GO-2026-5778,
GO-2026-5763, GO-2026-5851, GO-2026-5547, and GO-2026-5327.
Advisory presence alone does not establish exploitability of our call paths.

## Coexistence with `github.com/tinfoilsh/tinfoil-go` v0.18.3

The embedding sidecar also imports upstream `github.com/tinfoilsh/tinfoil-go`
`v0.18.3` for V3 attestation verification, which uses Tinfoil's fork
`github.com/tinfoilsh/go-sev-guest` (`v0.0.0-20261118213236-e9f4702918d3`).
Linking both `github.com/google/go-sev-guest/proto/sevsnp` and
`github.com/tinfoilsh/go-sev-guest/proto/sevsnp` into the same binary panics at
process init because both register protobuf file `sevsnp.proto` in the global
registry.

`attestation/sev.go` and `go.mod` therefore switch from
`github.com/google/go-sev-guest` (`v0.14.1`) to the same pinned
`github.com/tinfoilsh/go-sev-guest` module (`kds.TCBParts` ->
`kds.TCBVersionV0`, preserving identical Genoa SPL values
`(0x7, 0x0, 0xe, 0x48)` and component-wise `LE` checks).

Exact behavioral differences in `tinfoilsh/go-sev-guest` relative to
`google/go-sev-guest@v0.14.1` and how `attestation/sev.go` handles them:

1. **Firmware version/build ordering (restored):** the fork's
   `validate.validateVersion` compares `(major, minor, build)`
   lexicographically (`major<<16 | minor<<8 | build`), which would accept e.g.
   API `1.56` build `1` under `MinimumVersion=1.55, MinimumBuild=21`. Google
   `v0.14.1` independently required `CurrentBuild >= 21`.
   `validateLegacySevReportConstraints` in `attestation/sev.go` restores the
   independent `CurrentBuild >= MinimumBuild` check.
2. **Newly recognized reserved policy and platform bits (restored):** the
   fork's `abi.ParseSnpPolicy` recognizes guest policy bit 25
   (`PageSwapDisable`, previously rejected by `mbz64(..., 63, 25)`), and
   `abi.ParseSnpPlatformInfo` recognizes platform info bits 6
   (`IOMMUWriteSafe`) and 7 (`TIOEnabled`, previously rejected by
   `maxPlatformInfoBit = 5`). With zero-value options, the fork still rejects
   `TIOEnabled` (bit 7), but would accept policy bit 25 and platform info bit
   6. `validateLegacySevReportConstraints` explicitly rejects any nonzero bit
   in `policy[63:25]` and `platform_info[63:6]`, preserving Google `v0.14.1`'s
   exact rejection boundary.
3. **Genoa-only / VCEK-only product restriction on both fetched and supplied-VCEK paths (restored):**
   in Google `v0.14.1`, `verify.SnpAttestation` always fetched missing ASK/ARK
   certificates through `sev.go`'s Genoa-only `/vcek/v1/Genoa/cert_chain`
   getter, even when a VCEK was pre-supplied (`VerifyWithVCEK`). The
   `tinfoilsh/go-sev-guest` fork skips that chain fetch in `SnpAttestation`
   and selects embedded roots from the report's CPUID (`cpuid_1_eax_fms`); for
   report versions ≥3, `opts.Product` is not enforced, which would otherwise
   broaden `VerifyWithVCEK` to Milan reports. `attestation/sev.go` explicitly
   pins `opts.TrustedRoots` exclusively to the embedded AMD Genoa VCEK root
   (`trust.GetDefaultRootCerts("Genoa")`, byte-identical to
   `genoa_cert_chain.pem`) and calls `validateLegacySevProduct` to require
   `abi.VcekReportSigner` and reject any nonzero `cpuid_1_eax_fms` outside
   `"Genoa"`.
4. **Canonical base64 and exact 1,184-byte report length (hardened):**
   `decodeLegacySevReportBytes` requires canonical standard base64 and
   exactly `abi.ReportSize` (1,184) report bytes (single gzip stream with no
   trailing bytes when compressed), rejecting truncated reports, trailing
   bytes ignored by `abi.ReportToProto`, and oversized payloads.
5. **Tighter or Genoa-equivalent fork changes (retained):** `verify.SnpAttestation`
   verifies VCEK chains against the pinned official AMD Genoa roots rather
   than trusting ASK/ARK from an incoming attestation chain, and validates
   that the report's CPUID product TCB struct version matches the VCEK
   certificate's TCB struct version (`0` for Genoa); `abi.CertTable.Unmarshal`
   uses overflow-safe `uint64` bounds checks; `validate.validateMitigationVectors`
   is a no-op with zero minimum masks; `validateVCEKChipID` keeps the exact
   64-byte HWID check for Genoa. No v2 verification check is loosened relative
   to `google/go-sev-guest@v0.14.1`.
