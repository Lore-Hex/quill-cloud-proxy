package client

import "bytes"

// EmbeddedTrustedRoot returns a copy of the Sigstore trusted root compiled into
// this package from trusted_root.json. A caller may change the copy without
// changing the root this package verifies with.
func EmbeddedTrustedRoot() []byte {
	return bytes.Clone(embeddedTrustedRoot)
}
