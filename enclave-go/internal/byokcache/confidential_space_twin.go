//go:build cloud_gcp

package byokcache

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// heldToken is the last token that a source, or its Twin, has fetched.
type heldToken struct {
	mu        sync.Mutex // never held while waiting
	token     string
	expiresAt time.Time
	mint      *mintCall // the last one, until Google has answered for it
}

// mintCall is a call to the launcher by one of two twins. attestation and err
// may be read once over is closed.
type mintCall struct {
	over        chan struct{}
	attestation []byte
	err         error
}

// at returns the token there is at now, if any.
func (h *heldToken) at(now time.Time) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.atLocked(now)
}

func (h *heldToken) atLocked(now time.Time) string {
	if h.token != "" && now.Before(h.expiresAt.Add(-30*time.Second)) {
		return h.token
	}
	return ""
}

// Twin returns a second source of the same token. Neither of the two waits for
// what the other asks Google, over connections that they do not share. But the
// launcher answers one call at a time, and refuses some when it is busy, so they
// share what it gives: while one waits for it, so does the other, and either asks
// for an attestation of its own only if that one gets it no token. Call Twin
// before s is used.
func (s *ConfidentialSpaceTokenSource) Twin() *ConfidentialSpaceTokenSource {
	s.twins = true
	httpc := *httpClient(s.HTTPClient)
	if shared, ok := http.DefaultTransport.(*http.Transport); ok && httpc.Transport == nil {
		httpc.Transport = shared.Clone()
	}
	return &ConfidentialSpaceTokenSource{
		ProviderAudience: s.ProviderAudience,
		HTTPClient:       &httpc,
		STSEndpoint:      s.STSEndpoint,
		Now:              s.Now,
		MintToken:        s.MintToken,
		held:             s.held,
		twins:            true,
	}
}

func (s *ConfidentialSpaceTokenSource) tokenBesideTwin(ctx context.Context, now time.Time) (string, error) {
	for {
		token, call, own := s.next(ctx, now)
		if token != "" {
			return token, nil
		}
		var err error
		select {
		case <-call.over:
			token, err = s.exchange(ctx, now, call.attestation, call.err)
		case <-ctx.Done():
			return s.exchange(ctx, now, nil, ctx.Err())
		}
		if err == nil || ctx.Err() == nil {
			s.held.answered(call)
		}
		if err == nil || ctx.Err() != nil || own {
			return token, err
		}
	}
}

// next returns the token there is, or the call to the launcher to wait for: one
// that Google has not answered for yet, or else its own.
func (s *ConfidentialSpaceTokenSource) next(ctx context.Context, now time.Time) (token string, call *mintCall, own bool) {
	h := s.held
	h.mu.Lock()
	defer h.mu.Unlock()
	if token := h.atLocked(now); token != "" {
		return token, nil, false
	}
	if h.mint != nil {
		return "", h.mint, false
	}
	// The Twin may come to wait for it too, so it does not end when its caller
	// gives up. It ends when its caller would have had to.
	mintCtx, cancel := context.WithoutCancel(ctx), context.CancelFunc(func() {})
	if deadline, ok := ctx.Deadline(); ok {
		mintCtx, cancel = context.WithDeadline(mintCtx, deadline)
	}
	call = &mintCall{over: make(chan struct{})}
	h.mint = call
	go func() {
		defer cancel()
		defer close(call.over)
		call.attestation, call.err = s.MintToken(mintCtx, confidentialSpaceSTSAudience)
	}()
	return "", call, true
}

func (h *heldToken) answered(call *mintCall) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.mint == call {
		h.mint = nil
	}
}
