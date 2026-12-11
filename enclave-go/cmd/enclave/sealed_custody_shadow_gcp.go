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
// sealedShadowCloseLimit of the signal. main waits for the closure no longer
// than that. A panic in either goroutine ends that goroutine with a fixed log
// line.
//
// The boot is the one whose identity custody start pinned (PinIdentity). A
// boot whose identity was not pinned then, or without the configuration or a
// token source, reports nothing, and the collector finds it unreported.
func startSealedShadowReports(ctx context.Context, service *batch.Service, mgr *manager.Manager, facts *shadowfacts.Facts) {
	logf := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}
	boot, pinned := mgr.PinnedBootID()
	config, configured := productionBatchConfig()
	if !pinned || !configured || config.WIFProvider == "" {
		logf("custody.error op=shadow_reports")
		return
	}
	tokens, err := byokcache.NewCustodyTokenSource(config.WIFProvider, byokcache.NewVsockKMSClient())
	if err != nil {
		logf("custody.error op=shadow_reports")
		return
	}
	reports, err := gcsdrop.NewReports(boot, tokens)
	if err != nil {
		logf("custody.error op=shadow_reports")
		return
	}
	publisher := mgr.ReportShadowFacts(facts.Snapshot, reports)
	go func() {
		defer recoverShadowReport(logf, "hour")
		publisher.PublishHourly(ctx)
	}()
	closing := newShadowClosing(ctx)
	sealedShadowClose = closing
	go closing.run(logf, func(closeCtx context.Context) {
		publisher.Close(closeCtx, service.Stop, facts.SetClosed)
	})
}
