//go:build llm_multi && cloud_gcp && !cloud_aws && !cloud_azure

package llm

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

type sendProofFixture struct {
	check   func(context.Context) error
	mu      *sync.Mutex
	revoke  func()
	replace func()
	refused error
}

func newSendProofFixture(provider string) sendProofFixture {
	end := time.Now().Add(time.Minute)
	if provider == "phala" {
		p := phalaBinding{expires: end, clock: newPhalaClock()}
		c := &phalaCache{current: p}
		return sendProofFixture{
			check: func(ctx context.Context) error { return c.checkSend(ctx, p) },
			mu:    &c.mu, refused: errPhalaACI,
			revoke:  func() { c.invalidate(p) },
			replace: func() { c.replaceLocked(p) },
		}
	}
	p := confAITestProof()
	p.Expires = end
	c := &confAICache{last: p}
	return sendProofFixture{
		check: func(ctx context.Context) error { return c.checkSend(ctx, p) },
		mu:    &c.mu, refused: errConfAI,
		revoke:  func() { c.invalidate(p) },
		replace: func() { c.replaceLocked(p) },
	}
}

func TestProviderSendProof(t *testing.T) {
	for _, provider := range []string{"confidential-ai", "phala"} {
		for _, change := range []string{"lasting", "revoked", "replaced", "expired"} {
			t.Run(provider+"/"+change, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					f := newSendProofFixture(provider)
					if err := f.check(t.Context()); err != nil {
						t.Fatalf("initial unsealed check = %v", err)
					}
					entered, resume := make(chan struct{}), make(chan struct{})
					ctx := sendcheck.With(t.Context(), func() error {
						close(entered)
						<-resume
						return nil
					})
					result := make(chan error, 1)
					go func() { result <- f.check(ctx) }()
					select {
					case <-entered:
					case err := <-result:
						t.Fatalf("check returned before permission: %v", err)
					}
					if !f.mu.TryLock() {
						close(resume)
						t.Fatal("cache locked while asking permission")
					}
					f.mu.Unlock()
					want := f.refused
					switch change {
					case "lasting":
						want = nil
					case "revoked":
						f.revoke()
					case "replaced":
						// Even a refresh with identical public fields is a new proof.
						f.mu.Lock()
						f.replace()
						f.mu.Unlock()
					case "expired":
						<-time.After(time.Minute) // advance the test clock to the exact end
					}
					close(resume)
					if err := <-result; !errors.Is(err, want) {
						t.Errorf("check waiting for permission = %v, want %v", err, want)
					}
					if err := f.check(t.Context()); !errors.Is(err, want) {
						t.Errorf("unsealed check after change = %v, want %v", err, want)
					}
					if err := f.check(sendcheck.With(t.Context(), func() error { return nil })); !errors.Is(err, want) {
						t.Errorf("worker check after change = %v, want %v", err, want)
					}
				})
			})
		}
	}
}

func TestPhalaSendPermissionDuringCacheWait(t *testing.T) {
	f := newSendProofFixture("phala")
	var ended atomic.Bool
	refused := errors.New("permission ended")
	ctx := sendcheck.With(t.Context(), func() error {
		if ended.Load() {
			return refused
		}
		return nil
	})
	id := make(chan string)
	result := make(chan error, 1)
	func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		go func() {
			id <- currentGoroutineID()
			result <- f.check(ctx)
		}()
		waitForProofCache(t, <-id)
		ended.Store(true)
	}()
	if err := <-result; !errors.Is(err, refused) {
		t.Errorf("permission ended during cache wait: got %v, want %v", err, refused)
	}
}
