# Go security toolchains, 2026-12-11

Five official Go advisories published on 2026-12-08 describe resource and
connection-handling faults in the standard library's HTTP code and in
`golang.org/x/net`:

- [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052): excessive CPU use in
  `ReverseProxy` when forwarding many trailers.
- [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051): excessive CPU use in
  IDNA processing.
- [GO-2026-7049](https://pkg.go.dev/vuln/GO-2026-7049): an HTTP/2 connection
  through an HTTPS proxy pooled under the target's authority.
- [GO-2026-7039](https://pkg.go.dev/vuln/GO-2026-7039): small multipart field
  names can keep large `Content-Disposition` headers in memory.
- [GO-2026-7037](https://pkg.go.dev/vuln/GO-2026-7037): excessive allocations
  in media type parsing.

The reachable Go vulnerability scan of CI on `main` (run 48693906001) failed
on all five with Go 1.26.11 and `golang.org/x/net` v0.62.0, in the parent job
and in the enclave build jobs. Earlier source CI preceded the advisories.
The scan reports reachable code, not use: nothing here says any of these was
triggered in production. Do not suppress the findings, retry unchanged CI, or
qualify an old image by running its source through only a newer CI
toolchain.

The fixes are in Go 1.26.12 and 1.27.5 and in `golang.org/x/net` v0.64.0.

- The main enclave, sidecar, parent-pump and probe builders and CI use Go
  1.26.12.
- The enclave, sidecar and Tinfoil verifier modules require
  `golang.org/x/net` v0.64.0, with the newer `golang.org/x/crypto`, `mod`,
  `sync`, `sys`, `term` and `text` that it requires.
- The separately built PrivateMode helper uses Go 1.27.5.

Official Docker Hub index digests:

- `1.26.12-bookworm`: `sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff`
- `1.27.5-bookworm`: `sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f`

The PrivateMode source archive, reviewed patch, dependency override and
policy manifest remain unchanged; its `golang.org/x/net` override is a
separate change with its own review. Maple source and approved upstream
measurements remain unchanged. New gateway images still require full CI,
immutable build provenance, independent measurement verification, published
signed trust, the two per-image TLS access grants and the ordinary guarded
regional rollout. Images already built with Go 1.26.11 do not acquire these
fixes from a later merge.

GCP is the immediate deployment priority. Updating shared build definitions
does not authorize an AWS or Azure production rollout while those are
deferred.
