//go:build cloud_gcp

package main

import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowfacts"

// sealedShadowFacts are the shadow facts of this process, one boot
// (docs/design/sealed-batches.md, "What shadow reports"). They start at no
// when the process starts and are never reset. configureSealedStorage hands
// their observer to the batch service, which tells it anything only while
// the storage switch is "shadow"; at "off" they stay at no. The hourly
// publisher, a later piece, reads them with one atomic load: Snapshot.
//
// They are declared here and not in a sealed_custody*.go file: those hold
// custody's own state only, and the facts are the batch service's.
var sealedShadowFacts shadowfacts.Facts
