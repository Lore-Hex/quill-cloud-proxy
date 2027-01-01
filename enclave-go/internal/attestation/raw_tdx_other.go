//go:build !cloud_gcp

package attestation

import "context"

func GetRawTDX(context.Context, []byte, []byte, []byte) ([]byte, error) {
	return nil, ErrRawEvidenceUnsupported
}
