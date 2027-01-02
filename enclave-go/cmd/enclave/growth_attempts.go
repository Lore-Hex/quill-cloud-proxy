package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	tr "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

type attemptStreamKey struct{}
type attemptSink func(context.Context, []tr.GrowthFrame, *tr.GrowthDelivery) error
type attemptStream struct {
	instance, source          string
	queue                     chan tr.GrowthFrame
	observed, delivered, lost atomic.Uint64
}

func attemptDigest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func recordGrowthAttempt(ctx context.Context, stage, method, route, id string, identity requestAuditIdentity, status int, elapsed time.Duration) {
	s, _ := ctx.Value(attemptStreamKey{}).(*attemptStream)
	if s == nil || method != "POST" {
		return
	}
	switch route {
	case "/v1/chat/completions", "/v1/responses", "/v1/messages", "/v1/embeddings", "/v1/images/generations", "/v1/audio/speech":
	default:
		return
	}
	f := tr.GrowthFrame{Stage: stage, Route: route, Attempt: attemptDigest("gateway-attempt:gcp:" + s.instance + ":" + id), At: time.Now().UnixMilli(), Status: status, Elapsed: elapsed.Milliseconds()}
	if identity.credentialFingerprint != "" {
		f.Credential = attemptDigest("tr-marketing-credential:" + identity.credentialFingerprint)
	}
	if stage == "end" && identity.workspaceID != "" {
		f.Workspace = attemptDigest(identity.workspaceID)
		f.MarketingWorkspace = attemptDigest("tr-marketing-workspace:" + identity.workspaceID)
	}
	s.observed.Add(1)
	select {
	case s.queue <- f:
	default:
		s.lost.Add(1)
	}
}

// deliverAttempts is one delivery. One that panics failed, so its frames are sent again.
func deliverAttempts(ctx context.Context, sink attemptSink, frames []tr.GrowthFrame, report *tr.GrowthDelivery) (err error) {
	defer panicguard.Catch("attempts", "", func(failure error) { err = failure })
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return sink(ctx, frames, report)
}

// One off-path worker; retries retain event IDs. Never hold a response or
// allocate an unbounded backlog when the receiver cannot acknowledge.
func (s *attemptStream) run(ctx context.Context, sink attemptSink, closing <-chan struct{}) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	var pending []tr.GrowthFrame
	lastReport := time.Time{}
	for {
		for len(pending) < 128 {
			select {
			case frame := <-s.queue:
				pending = append(pending, frame)
			default:
				goto collected
			}
		}
	collected:
		now := time.Now()
		valid := pending[:0]
		for _, f := range pending {
			if f.At < now.Add(-9*time.Minute).UnixMilli() {
				s.lost.Add(1)
			} else {
				valid = append(valid, f)
			}
		}
		pending = valid
		var report *tr.GrowthDelivery
		if now.Sub(lastReport) >= time.Minute || closing == nil {
			report = &tr.GrowthDelivery{Source: s.source, Observed: s.observed.Load(), Delivered: s.delivered.Load(), Lost: s.lost.Load()}
		}
		if len(pending) != 0 || report != nil {
			err := deliverAttempts(ctx, sink, pending, report)
			if err == nil {
				hadFrames := len(pending) != 0
				if report != nil {
					lastReport = now
				}
				s.delivered.Add(uint64(len(pending)))
				pending = pending[:0]
				if len(s.queue) != 0 || (closing == nil && hadFrames) {
					continue
				}
				if closing == nil {
					return
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-closing:
			closing = nil
		case <-tick.C:
		}
	}
}
