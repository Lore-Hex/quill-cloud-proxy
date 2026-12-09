`tdx_quote_v4.dat` is the `tdx_prod_quote_SPR_E4.dat` test fixture from
`github.com/google/go-tdx-guest` v0.3.1. It is used only to exercise quote
parsing and TrustedRouter's local policy checks; tests replace the report data
and measurements and stub network collateral verification. The upstream
project is licensed under Apache-2.0.

`signed-blobs/` holds real signed files copied from this repository's
`trust-page/` directory, each with its signature bundle as `<file>.bundle`.
The two protobuf bundles verify without the network against the trusted root
embedded in the verifier fork, and they keep verifying: a signing certificate
is checked at the transparency log's integrated time, not at the time of the
test.

- `gcp_signed_blob.json`: `trust-page/gcp/stage-d-accepted.json` as of
  2026-12-08, signed by `publish-trust-gcp.yml` on main with a protobuf
  bundle. The custody list check accepts this signer and this bundle format,
  so the pair stands in for a signed custody list.
- `azure_rollout_signed_blob.json`: one file of
  `trust-page/trust/azure-builds/`, signed by `rollout-azure-gateway.yml` on
  main with a protobuf bundle. A sound signature by another workflow of this
  repository.
- `gcp_legacy_bundle_blob.json`: `trust-page/gcp-release.json` as of
  2026-12-08, signed by `publish-trust-gcp.yml` on main with a legacy cosign
  bundle. The accepted signer in a bundle format that is refused.
