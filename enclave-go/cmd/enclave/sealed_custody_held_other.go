//go:build !cloud_gcp

package main

import (
	"context"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

// sealedStorageKeys supplies no held keyring outside GCP builds, where key
// custody does not run, whatever the storage switch says. The adapter is in
// sealed_custody_held_gcp.go. This file must not import the custody package
// itself: a direct import from package main changes which package's copy of
// a shared generic instantiation the linker keeps, and the off guards then
// find custody symbols in builds that run no custody.
func sealedStorageKeys(string, *manager.Manager) batch.HeldKeyring {
	return nil
}

func configureSealedStorage(context.Context, *batch.Service, *manager.Manager) error { return nil }
