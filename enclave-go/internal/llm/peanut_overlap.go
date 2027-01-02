//go:build llm_multi

package llm

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

type peanutProcess struct {
	ctx    context.Context
	cancel context.CancelFunc
	stdout io.Reader
	wait   func() error
}

type peanutRequestKey struct{}

type peanutRequest struct {
	policy string
	worker *peanutScheduler
}

type peanutPending struct {
	request *peanutRequest
	input   []byte
	job     *peanutProcess
	timer   *time.Timer
}

// The digest is the gateway's credential + routing-policy digest, not a
// credential or a reusable authorization. Successful local generations earn
// a single repeat start; first calls share a separate per-gateway budget.
type previewBudget struct {
	mu       sync.Mutex
	policy   string
	last     *peanutScheduler
	expires  time.Time
	nextCold time.Time
	pending  *peanutPending
}

type peanutScheduler struct {
	*previewBudget
	walnut bool
	idle   func() bool // only inspect after acquiring peanutSlot
	start  func(context.Context, []byte) (*peanutProcess, error)
}

// Separate unused processes, one CPU slot and preview budget. An authorized
// call can preempt the other model's speculative work but cannot adopt it.
var localPreview previewBudget
var peanutCPU = newLocalScheduler(false)
var walnutCPU = newLocalScheduler(true)

func newLocalScheduler(walnut bool) *peanutScheduler {
	s := &peanutScheduler{previewBudget: &localPreview, walnut: walnut}
	s.start = s.startCold
	return s
}

// Preview and authorized dispatch must choose the same enabled worker.
func localCPU(model string) *peanutScheduler {
	switch {
	case peanutEnabled && model == trustedrouter.PeanutModel:
		return peanutCPU
	case peanutEnabled && walnutEnabled && model == trustedrouter.WalnutModel:
		return walnutCPU
	default:
		return nil
	}
}

func (*multiClient) PreparePeanut(ctx context.Context, req *qtypes.OpenAIChatRequest, policy string) (context.Context, func()) {
	// The head start runs before authorize, which is where the standard-only
	// rule is applied.
	if req == nil || !req.Stream || len(req.Models) != 0 || trustedrouter.StandardOnly(ctx) || policy == "" {
		return ctx, func() {}
	}
	cpu := localCPU(req.Model)
	if cpu == nil || trustedrouter.ValidateHostRouting(ctx, req.Provider) != nil ||
		!trustedrouter.PrivateEndpointDispatchAllowed(ctx, "trustedrouter", req.Model,
			trustedrouter.LocalNative(req.Model), trustedrouter.LocalEndpoint(req.Model), "Credits", false) {
		return ctx, func() {}
	}
	input, _, err := peanutInput(req)
	if err != nil || len(input) > 2048 {
		return ctx, func() {}
	}
	return cpu.prepare(ctx, policy, input, len(input) <= 1024 && peanutColdEligible(req.Provider))
}

// Only the local, managed text route can use the idle worker. Leave requests
// with placement, pricing, or other routing constraints to normal admission.
func peanutColdEligible(p *qtypes.ProviderRouting) bool {
	if p == nil {
		return true
	}
	for _, usage := range []string{p.Usage, p.UsageType, p.Billing} {
		if usage != "" && !strings.EqualFold(usage, "credits") {
			return false
		}
	}
	return (len(p.Only) == 0 || len(p.Only) == 1 && strings.EqualFold(p.Only[0], "hixtube")) &&
		len(p.Order) == 0 && len(p.Ignore) == 0 && len(p.Quantizations) == 0 &&
		p.Jurisdiction == "" && p.Country == "" && p.ProviderCountry == "" && p.HeadquartersCountry == "" &&
		len(p.MaxPrice) == 0 && len(p.Options) == 0
}

func (s *peanutScheduler) remember(ctx context.Context) {
	if r, _ := ctx.Value(peanutRequestKey{}).(*peanutRequest); r != nil && r.worker == s {
		s.mu.Lock()
		s.last, s.policy, s.expires = s, r.policy, time.Now().Add(30*time.Second)
		s.mu.Unlock()
	}
}

func (s *peanutScheduler) prepare(ctx context.Context, policy string, input []byte, coldEligible bool) (context.Context, func()) {
	r := &peanutRequest{policy: policy, worker: s}
	next := context.WithValue(ctx, peanutRequestKey{}, r)
	// Never delay authorization behind another request reaping a worker.
	if ctx.Err() != nil || !s.mu.TryLock() {
		return next, func() {}
	}
	defer s.mu.Unlock()
	now := time.Now()
	repeat := s.last == s && policy == s.policy && now.Before(s.expires)
	if !repeat && (!coldEligible || s.idle == nil || now.Before(s.nextCold)) {
		return next, func() {}
	}
	select {
	case peanutSlot <- struct{}{}:
	default:
		return next, func() {}
	}
	kept := false
	defer func() {
		if !kept {
			<-peanutSlot
		}
	}()
	if repeat {
		s.policy = ""
	} else {
		if !s.idle() {
			return next, func() {}
		}
		// Consume before start, even on failure. Rotating keys or changing
		// policies cannot obtain more than one 250 ms preview per 10 s.
		s.nextCold = now.Add(10 * time.Second)
	}
	job, err := s.start(ctx, input)
	if err != nil {
		return next, func() {}
	}
	kept = true
	// No goroutine drains stdout until a fresh authorization, route, circuit
	// and credential check all pass. Until then output stays in the OS pipe.
	pending := &peanutPending{request: r, input: input, job: job}
	s.pending = pending
	discard := func() {
		defer panicguard.Catch("preview_discard", "", nil)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.pending == pending {
			s.discardLocked()
		}
	}
	pending.timer = time.AfterFunc(250*time.Millisecond, discard)
	return next, discard
}

func (s *peanutScheduler) discardLocked() {
	defer func() { <-peanutSlot }()
	r := s.pending
	s.pending = nil
	r.timer.Stop()
	r.job.cancel()
	_ = r.job.wait()
}

// Only invokePeanut, after exact authorized dispatch, can take the reader.
// Reap any different or expired preview before admitting paid work. Never
// interrupt an already admitted invocation or hand its output to a waiter.
func (s *peanutScheduler) claim(ctx context.Context, input []byte) (*peanutProcess, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r, _ := ctx.Value(peanutRequestKey{}).(*peanutRequest)
	if r != nil && r.worker != s {
		return nil, errPeanut
	}
	if p := s.pending; p != nil {
		if p.request == r {
			if !bytes.Equal(p.input, input) {
				s.discardLocked()
				return nil, errPeanut
			}
			s.pending = nil
			p.timer.Stop()
			return p.job, nil
		}
		s.discardLocked()
	}
	select {
	case peanutSlot <- struct{}{}:
	default:
		return nil, &upstreamerror.Error{Status: 429, Body: "Local inference is busy"}
	}
	kept := false
	defer func() {
		if !kept {
			<-peanutSlot
		}
	}()
	job, err := s.start(ctx, input)
	kept = err == nil
	return job, err
}
