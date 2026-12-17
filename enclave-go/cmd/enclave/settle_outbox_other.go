//go:build !cloud_gcp

package main

import "errors"

// AWS and Azure enclaves have no attested GCS identity; the outbox stays off
// there even when a bucket is configured.
func newSettleOutboxStores(string) (settleOutboxStores, error) {
	return settleOutboxStores{}, errors.New("unsupported_cloud")
}
