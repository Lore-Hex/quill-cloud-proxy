//go:build !cloud_gcp

package main

import (
	"context"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

// startSealedCustody is a no-op outside GCP builds, where Confidential Space
// key custody does not exist.
func startSealedCustody(context.Context, func(string, ...any)) *manager.Manager {
	return nil
}

func buildSealingProof(*manager.Manager, [32]byte) ([]byte, string) {
	return nil, "no_manager"
}
