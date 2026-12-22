`tdx_quote_v4.dat` is the `tdx_prod_quote_SPR_E4.dat` test fixture from
`github.com/google/go-tdx-guest` v0.3.1. It is used only to exercise quote
parsing and TrustedRouter's local policy checks; tests replace the report data
and measurements and stub network collateral verification. The upstream
project is licensed under Apache-2.0.

`signed-blobs/` holds real signed files, each with its signature bundle as
`<file>.bundle`; where each was copied from is said below. The protobuf
bundles verify without the network against the trusted root embedded in the
verifier fork, and they keep verifying: a signing certificate is checked at
the transparency log's integrated time, not at the time of the test.

- `custody_list.json`: the first custody list, `custody-accepted.json` of the
  branch `custody-list-gcp` as issued on 2026-12-09, signed by
  `custody-list-gcp.yml` on main with a protobuf bundle. The custody list
  check accepts this signer and this bundle format.
- `gcp_signed_blob.json`: `trust-page/gcp/stage-d-accepted.json` as of
  2026-12-08, signed by `publish-trust-gcp.yml` on main with a protobuf
  bundle. That workflow signs files of main whatever they hold, and it was
  the accepted signer before the custody list had a signer of its own: a
  sound signature by a signer that is refused now.
- `azure_rollout_signed_blob.json`: one file of
  `trust-page/trust/azure-builds/`, signed by `rollout-azure-gateway.yml` on
  main with a protobuf bundle. A sound signature by another workflow of this
  repository.
- `gcp_legacy_bundle_blob.json`: `trust-page/gcp-release.json` as of
  2026-12-08, signed by `publish-trust-gcp.yml` on main with a legacy cosign
  bundle: a bundle format that is refused, whoever signed. (The custody
  list's own workflow writes protobuf bundles only, so there is no real
  bundle of this format by the accepted signer.)

`tinfoil-v3-2026-12-21/attestation.json` is a real live V3 attestation document
fetched from `https://inference.tinfoil.sh/.well-known/tinfoil-attestation` at
`2026-12-21T20:38:35Z` with fixed 32-byte nonce
`00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff`. Tests verify
it completely offline with `VerifyV3At` and `verifyStaple` at its capture time
against the embedded AMD, Sigstore, and Tinfoil trust roots.
