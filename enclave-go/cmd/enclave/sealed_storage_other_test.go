//go:build !cloud_gcp

package main

import (
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

// Outside GCP builds no mode constructs a held keyring, with or without a
// manager.
func TestSealedStorageConstructionOutsideGCP(t *testing.T) {
	for _, mode := range []string{"off", "dark", "shadow", "held"} {
		if keys := sealedStorageKeys(mode, &manager.Manager{}); keys != nil {
			t.Errorf("mode %q constructs %T outside GCP", mode, keys)
		}
	}
}
