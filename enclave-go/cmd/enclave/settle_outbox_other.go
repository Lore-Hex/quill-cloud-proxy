//go:build !cloud_gcp

package main

import (
	"errors"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/settleoutbox"
)

// AWS and Azure enclaves have no attested GCS identity; the outbox stays off
// there even when a bucket is configured.
func settleOutboxStore(string) (settleoutbox.Store, error) {
	return nil, errors.New("unsupported_cloud")
}

func settleOutboxCopies(string, *byokcache.ConfidentialSpaceTokenSource) settleoutbox.ObjectStore {
	return nil
}
