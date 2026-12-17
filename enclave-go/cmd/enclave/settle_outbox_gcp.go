//go:build cloud_gcp

package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
)

// newSettleOutboxStores is the Batch pattern: the plain-HTTP GCS client with a
// federated token from the Confidential Space attestation, through the same
// workload identity provider Batch uses. storage.googleapis.com and
// sts.googleapis.com are already in the enclave's egress for Batch, so the
// outbox adds no host.
func newSettleOutboxStores(bucket string) (settleOutboxStores, error) {
	config, ok := productionBatchConfig()
	if !ok || config.WIFProvider == "" {
		return settleOutboxStores{}, errors.New("no attested identity provider")
	}
	identity, err := byokcache.NewConfidentialSpaceTokenSource(config.WIFProvider, byokcache.NewVsockKMSClient())
	if err != nil {
		return settleOutboxStores{}, err
	}
	return settleOutboxStoresOf(identity, func(tokens batchapi.AccessTokenSource) *batchapi.GCSStore {
		return batchapi.NewGCSStoreWithTokenSource(bucket, tokens).WithOwnConnections()
	}), nil
}

func settleOutboxStoresOf(identity *byokcache.ConfidentialSpaceTokenSource, newStore func(batchapi.AccessTokenSource) *batchapi.GCSStore) settleOutboxStores {
	return settleOutboxStores{
		Store:  newStore(identity),
		copies: newStore(identity.Kept()),
		keepToken: func(ctx context.Context) {
			identity.Keep(ctx, func(err error) {
				fmt.Fprintf(os.Stderr, "enclave.settle_outbox_token_failed err=%q\n", err.Error())
			})
		},
	}
}
