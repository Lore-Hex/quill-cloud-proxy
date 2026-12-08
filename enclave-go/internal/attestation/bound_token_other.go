//go:build !cloud_gcp

package attestation

import (
	"context"
	"errors"
)

// MintBoundToken exists only in GCP builds: the tokens it asks for come from
// the Confidential Space launcher. Everywhere else it refuses.
func MintBoundToken(context.Context, string, [32]byte) ([]byte, error) {
	return nil, errors.New("attestation: Confidential Space bound tokens are unavailable in this build")
}
