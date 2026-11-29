//go:build !cloud_gcp || !llm_multi

package main

import (
	"context"
	tr "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func startGrowthAttempts(ctx context.Context, _ *tr.Client) (context.Context, func(), error) {
	return ctx, func() {}, nil
}
