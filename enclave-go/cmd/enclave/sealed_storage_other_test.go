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

// Outside GCP no adapter runs custody. Enabling the batch service there
// would let a held build create jobs in the old format.
func TestSealedStorageNoBatchServiceOutsideGCP(t *testing.T) {
	if _, enabled := productionBatchConfig(); enabled {
		t.Fatal("batch service enabled without a custody adapter")
	}
}
