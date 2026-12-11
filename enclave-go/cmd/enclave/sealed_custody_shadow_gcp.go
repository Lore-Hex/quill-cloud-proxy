//go:build cloud_gcp

package main

import (
	"context"
	"fmt"
	"os"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/gcsdrop"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowfacts"
)

// startSealedShadowReports starts this boot's shadow fact reporting
// (docs/design/sealed-batches.md, "What shadow reports"). It runs only in
// shadow: configureSealedStorage calls it when the batch service keeps facts,
// and at off the service keeps none.
//
// The hourly publisher runs on a goroutine of its own, with a reporting
// client and a token source of its own, so a stalled report holds no custody
// or batch lock and nothing waits for it. When ctx ends, at the orderly exit,
// the closure stops the batch service; only once all of its work has joined
// does it set closed and write the closed snapshot, all within
// sealedShadowCloseLimit of the exit's start. main waits for the closure no
// longer than that.
//
// Without the pinned identity, the configuration or a token source nothing is
// reported, and the collector finds the boot unreported.
func startSealedShadowReports(ctx context.Context, service *batch.Service, mgr *manager.Manager, facts *shadowfacts.Facts) {
	boot, pinned := mgr.PinIdentity()
	config, configured := productionBatchConfig()
	if !pinned || !configured || config.WIFProvider == "" {
		fmt.Fprintln(os.Stderr, "custody.error op=shadow_reports")
		return
	}
	tokens, err := byokcache.NewCustodyTokenSource(config.WIFProvider, byokcache.NewVsockKMSClient())
	if err != nil {
		fmt.Fprintln(os.Stderr, "custody.error op=shadow_reports")
		return
	}
	reports, err := gcsdrop.NewReports(boot, tokens)
	if err != nil {
		fmt.Fprintln(os.Stderr, "custody.error op=shadow_reports")
		return
	}
	publisher := mgr.ReportShadowFacts(facts.Snapshot, reports)
	go publisher.PublishHourly(ctx)
	closing := &shadowClosing{signal: ctx, done: make(chan struct{})}
	sealedShadowClose = closing
	go func() {
		defer close(closing.done)
		<-ctx.Done()
		closeCtx, cancel := context.WithDeadline(context.Background(), closing.begin())
		defer cancel()
		publisher.Close(closeCtx, service.Stop, facts.SetClosed)
	}()
}
