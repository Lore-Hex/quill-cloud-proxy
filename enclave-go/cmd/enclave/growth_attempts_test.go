package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	tr "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func TestGrowthFramesMatchLegacyKeysAndNeverExportUserText(t *testing.T) {
	s := &attemptStream{instance: "123", queue: make(chan tr.GrowthFrame, 2)}
	ctx := context.WithValue(context.Background(), attemptStreamKey{}, s)
	i := requestAuditIdentity{credentialFingerprint: strings.Repeat("c", 64), workspaceID: "private-workspace", rejectionValuePreview: "private-content", credentialID: "private-key"}
	recordGrowthAttempt(ctx, "start", "GET", "/v1/responses", "req-1", i, 0, 0)
	recordGrowthAttempt(ctx, "start", "POST", "/v1/responses?private-content", "req-1", i, 0, 0)
	recordGrowthAttempt(ctx, "start", "POST", "/v1/responses", "req-1", i, 0, 0)
	recordGrowthAttempt(ctx, "end", "POST", "/v1/responses", "req-1", i, 401, 250*time.Millisecond)
	recordGrowthAttempt(ctx, "start", "POST", "/v1/responses", "other", i, 0, 0)
	if s.observed.Load() != 3 || s.lost.Load() != 1 {
		t.Fatal("incorrect observation or loss counters")
	}
	start, end := <-s.queue, <-s.queue
	if start.Attempt != attemptDigest("gateway-attempt:gcp:123:req-1") || start.Attempt != end.Attempt || start.Stage != "start" || end.Stage != "end" || start.Workspace != "" || start.Status != 0 || end.Status != 401 || end.Elapsed != 250 || end.Workspace != attemptDigest("private-workspace") || end.MarketingWorkspace != attemptDigest("tr-marketing-workspace:private-workspace") || start.Credential != attemptDigest("tr-marketing-credential:"+i.credentialFingerprint) {
		t.Fatal("unexpected boundary or identity")
	}
	raw, err := json.Marshal([]tr.GrowthFrame{start, end})
	if err != nil || strings.Contains(string(raw), "private") || strings.Contains(string(raw), i.credentialFingerprint) || strings.Contains(string(raw), "req-1") {
		t.Fatal("unsanitized frame")
	}
}

func TestGrowthWorkerRetriesLostAcknowledgementWithSameIdentity(t *testing.T) {
	s := &attemptStream{source: attemptDigest("source"), queue: make(chan tr.GrowthFrame, 2)}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	closing := make(chan struct{})
	s.queue <- tr.GrowthFrame{Attempt: "id", At: time.Now().UnixMilli()}
	s.queue <- tr.GrowthFrame{Attempt: "expired", At: time.Now().Add(-11 * time.Minute).UnixMilli()}
	calls := 0
	s.run(ctx, func(_ context.Context, frames []tr.GrowthFrame, report *tr.GrowthDelivery) error {
		if len(frames) == 0 {
			return nil
		}
		calls++
		if len(frames) != 1 || frames[0].Attempt != "id" {
			t.Fatal("changed retry identity or exported stale data")
		}
		if calls == 1 {
			close(closing)
			return errors.New("lost acknowledgement")
		}
		if report == nil || report.Lost != 1 {
			t.Fatal("silent loss")
		}
		return nil
	}, closing)
	if ctx.Err() != nil || calls != 2 || s.delivered.Load() != 1 {
		t.Fatal("retry or drain failed")
	}
}
