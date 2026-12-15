# Phala ACI: Qwen3 Embedding 8B

Only the GCP multi-provider binary dispatches this route. The router name
`qwen/qwen3-embedding-8b-phala` isolates the vector space from other hosts.
The request to Phala uses the native ID `qwen/qwen3-embedding-8b`. No ordinary
HTTP embedding path, BYOK, chat auction, Trusted classification or alternate
worker is admitted. Output is fixed at 4,096 floats per input.

## Review and rotation

* [Front release](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-stable-2026-12-07):
  check the immutable release assets, app compose and launcher image provenance.
  The release supplies the front TLS SPKI, application identity, compose and
  boot registers. The verifier checks a fresh nonce, receipt key custody,
  and TLS key binding. Certificate validation and the SPKI pin apply on every
  connection, including evidence and receipt reads.
* [Worker release](https://github.com/Phala-Network/confidential-models/releases/tag/gemma-4-embedding%2F2026-12-10):
  verify the measurements using the release-publish workflow at that tag.
  Match its exact app and compose, including the model path, and the digest of
  `weights.embedding.sha256` to the worker's measured preparation step.
  Do not rely on a catalog TEE flag or a non-enforcing acceptance list.
  The worker loads Qwen revision `1d8ad4ca9b3dd8059ad90a75d4983776a23d44af`.
  This is a release pin, not a measurement of GPU memory on every request.
* [Dstack OS](https://github.com/Dstack-TEE/dstack/releases/tag/mkosi-os-v0.6.7):
  the SHA-256 of `dstack-0.6.7.tar.gz` must be
  `f76487a9fada25d72c79fdc038001fb17a2e514eda8b14db14bf43938eeb7a65`.
  With dstack-mr at `cff41d01d247e0815e1bb81d591cd942e1150d78`, reproduce
  the worker registers from that artifact:

      dstack-mr measure --cpu 32 --memory 206158430208 --pci-hole64-size 8796093022208 \
        --num-gpus 1 --qemu-version 10.2.1 --json dstack-0.6.7/metadata.json

Both Intel TDX quotes require current collateral and UpToDate TCB. GPU CC
is checked against the measured Dstack guest's boot event and the pinned
gateway's hardware-proven session claims, not a per-inference GPU quote.
The verified front is trusted to enforce the constrained ACI session before
forwarding. The transport sends only the verified session ID and discards
the result unless the Ed25519 receipt binds that session, exact route,
revision, and the hashes of the sent and received bytes. No fallback or retry
by the adapter. Different measurements require a reviewed source update.

The isolated helper accepts only public evidence on stdin. Build with the
archive pinned in `../Dockerfile.enclave.gcp.multi`:

    sh prepare.sh /path/to/aci.tar.gz
    cargo test --locked
    cargo build --locked --release

From enclave-go run `go test -tags cloud_gcp,llm_multi ./internal/llm -run TestPhala`.
The live test is opt-in only: it needs TR_PHALA_VERIFY_BINARY and PHALA_API_KEY.
The production process has no environment override for the executable or pins.
