//go:build !cloud_gcp

package attestation

import (
	"errors"
	"testing"
)

func TestMintBoundTokenIsUnavailableOutsideGCP(t *testing.T) {
	// Only the Confidential Space launcher mints these tokens. Every other
	// build refuses, for the custody audiences as for anything else, and does
	// not report the refusal as a failure worth retrying.
	for _, audience := range []string{"trustedrouter-custody-peer-v1", "trustedrouter-sealing-key-v1", "quill-cloud", ""} {
		token, err := MintBoundToken(t.Context(), audience, [32]byte{1})
		if err == nil || token != nil {
			t.Fatalf("MintBoundToken(%q) = %q, %v; want a refusal", audience, token, err)
		}
		if errors.Is(err, ErrIssuerUnavailable) || errors.Is(err, ErrBoundTokenBusy) {
			t.Fatalf("MintBoundToken(%q) reported %v, which a caller would retry", audience, err)
		}
	}
}
