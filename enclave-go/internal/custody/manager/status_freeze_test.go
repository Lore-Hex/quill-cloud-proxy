package manager

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// Status supplies the error header to the route; the route's tests cover its
// HTTP serialization. Exercise the real Run boundary here, not a seeded snapshot.
func checkFrozenHistory(t *testing.T, m *Manager, point, want string) {
	t.Helper()
	if _, got := m.Status(); got != want {
		t.Errorf("%s: error header = %q, want %q", point, got, want)
	}
}

func TestStatusFrozenHistory(t *testing.T) {
	for _, history := range []string{"", "mint_peer"} {
		for _, writer := range []string{"writer", "atomic"} {
			t.Run(history+"/"+writer, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					store, launcher, lists := newMemStore(), newTestLauncher(), newTestListPublisher()
					digest := testDigest("frozen-history")
					lists.publish(digest)
					passes := newLoopCounts()
					var firstPass sync.Map
					node := startNode(t, context.Background(), store, launcher, lists, "frozen-history", digest, "us-central1-a", func(m *Manager) {
						mint := m.opts.Mint
						firstMint := true
						m.opts.Mint = func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
							if firstMint && history != "" {
								firstMint = false
								return nil, errors.New("first start fails")
							}
							return mint(ctx, audience, binding)
						}
						// Every supervisor must restart after the freeze, before any
						// loop work; the test writes history during that restart wait.
						m.testLoopPass = func(name string) {
							passes.add(name)
							if _, seen := firstPass.LoadOrStore(name, true); !seen {
								panic("restart after startup")
							}
						}
					})
					defer node.stop()
					synctest.Wait()
					if history != "" {
						requireStatus(t, node.mgr, "starting", history)
						time.Sleep(mintBackoffInitial)
						synctest.Wait()
					}
					m := node.mgr
					if m.Keyring() == nil {
						t.Fatal("start did not complete")
					}
					write := m.counts.recordStartError
					if writer == "atomic" {
						write = func(op string) { m.counts.lastOpError.Store(op) }
					}
					check := func(point string) { checkFrozenHistory(t, m, point, history) }
					write("self_claims")
					check("direct late write")
					// A second freeze is a no-op, including when the first value was empty.
					m.freezeStartError()
					check("second freeze")
					var timerWrites atomic.Int32
					time.AfterFunc(time.Minute, func() { write("new_identity"); timerWrites.Add(1) })
					time.Sleep(panicRestartDelay)
					synctest.Wait()
					check("loop restarts")
					for name, count := range passes.snapshot() {
						if count < 2 {
							t.Errorf("%s made %d passes, want a restart", name, count)
						}
					}
					time.Sleep(summaryLogInterval)
					synctest.Wait()
					check("timer and summary")
					if timerWrites.Load() != 1 || m.counts.lastOpError.Load() != "new_identity" {
						t.Fatal("delayed write did not execute")
					}
					if !node.logs.contains("custody.error op=loop_panic count=6") {
						t.Fatal("summary did not execute")
					}
					node.stop()
					check("shutdown")
					write("new_list_state")
					check("write after shutdown")
					time.AfterFunc(time.Minute, func() { write("start_panic"); timerWrites.Add(1) })
					time.Sleep(2 * time.Minute)
					synctest.Wait()
					if timerWrites.Load() != 2 {
						t.Fatal("post-shutdown timer did not execute")
					}
					check("delayed write after shutdown")
					// Once frozen, Status must not even consult the live counters.
					// Run and both timers have joined, so removing them is race-free.
					m.counts = nil
					check("live history detached")
				})
			})
		}
	}
}

// Reproduce the reviewer's t=0,5,15,60,65 sequence, including the delayed
// rewrites that a wrapped history Store could schedule outside the writer.
func TestStatusDistinctStartErrorsFrozen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, launcher, lists := newMemStore(), newTestLauncher(), newTestListPublisher()
		digest := testDigest("distinct-start-errors")
		lists.publish(digest)
		start := time.Now()
		var attempts atomic.Int32
		node := startNode(t, context.Background(), store, launcher, lists, "distinct-start-errors", digest, "us-central1-a", func(m *Manager) {
			mint, claims := m.opts.Mint, m.opts.SelfClaims
			m.opts.Mint = func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
				if attempts.Add(1) == 1 {
					time.AfterFunc(time.Minute, func() { m.counts.lastOpError.Store("mint_peer") })
					return nil, errors.New("first mint fails")
				}
				return mint(ctx, audience, binding)
			}
			m.opts.SelfClaims = func(token []byte) (string, string, string, error) {
				if attempts.Load() == 2 {
					time.AfterFunc(time.Minute, func() { m.counts.lastOpError.Store("self_claims") })
					return "", "", "", errors.New("second start fails claims")
				}
				return claims(token)
			}
		})
		defer node.stop()
		for _, step := range []struct {
			at      time.Duration
			state   string
			history string
			live    string
		}{
			{0, "starting", "mint_peer", "mint_peer"},
			{5 * time.Second, "starting", "self_claims", "self_claims"},
			{15 * time.Second, "no_epoch", "self_claims", "self_claims"},
			{60 * time.Second, "no_epoch", "self_claims", "mint_peer"},
			{65 * time.Second, "no_epoch", "self_claims", "self_claims"},
			{75 * time.Second, "no_epoch", "self_claims", "self_claims"},
			{135 * time.Second, "no_epoch", "self_claims", "self_claims"},
		} {
			time.Sleep(step.at - time.Since(start))
			synctest.Wait()
			state, history := node.mgr.Status()
			if state != step.state || history != step.history {
				t.Errorf("t=%v: Status = (%q, %q), want (%q, %q)", step.at, state, history, step.state, step.history)
			}
			if live := node.mgr.counts.lastOpError.Load(); live != step.live {
				t.Errorf("t=%v: live history = %v, want %q", step.at, live, step.live)
			}
		}
		if attempts.Load() != 3 || !node.logs.contains("custody.error op=self_claims count=1") {
			t.Fatal("three starts and summary were not exercised")
		}
		node.stop()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		checkFrozenHistory(t, node.mgr, "after shutdown", "self_claims")
	})
}

// Guard every Store entry point, even methods reached indirectly before the
// first history write. Forward after checking so the loops really use the drop.
type beforeFreezeStore struct {
	Store
	t     *testing.T
	m     *Manager
	calls atomic.Int32
}

func (s *beforeFreezeStore) check(method string) {
	s.t.Helper()
	s.calls.Add(1)
	if s.m.frozenStartError.Load() == nil {
		s.t.Errorf("drop %s called before startup freeze", method)
	}
}
func (s *beforeFreezeStore) List(ctx context.Context, prefix, after string, limit int) ([]ObjectInfo, error) {
	s.check("List")
	return s.Store.List(ctx, prefix, after, limit)
}
func (s *beforeFreezeStore) Read(ctx context.Context, name string, generation, limit int64) ([]byte, error) {
	s.check("Read")
	return s.Store.Read(ctx, name, generation, limit)
}
func (s *beforeFreezeStore) Create(ctx context.Context, name string, data []byte) (int64, error) {
	s.check("Create")
	return s.Store.Create(ctx, name, data)
}
func (s *beforeFreezeStore) Delete(ctx context.Context, name string, generation int64) error {
	s.check("Delete")
	return s.Store.Delete(ctx, name, generation)
}

type startErrorReader struct {
	io.Reader
	failed bool
}

func (r *startErrorReader) Read(p []byte) (int, error) {
	if !r.failed {
		r.failed = true
		return 0, errors.New("identity randomness fails")
	}
	return r.Reader.Read(p)
}

func TestStartNeverTouchesDropBeforeFreeze(t *testing.T) {
	for _, failure := range []string{"new_identity", "mint_peer", "self_claims", "new_list_state", "new_keyring", "new_handoff", "verify_self_token", "start_panic", "success"} {
		t.Run(failure, func(t *testing.T) {
			// These two constructors only reject inconsistent arguments which
			// the manager cannot normally supply. Inject their dependency errors
			// to execute both defensive branches on this manager only.
			synctest.Test(t, func(t *testing.T) {
				mem, launcher, lists := newMemStore(), newTestLauncher(), newTestListPublisher()
				store := &beforeFreezeStore{Store: mem, t: t}
				digest := testDigest("drop-boundary")
				lists.publish(digest)
				mem.plant(prefixRequests+"probe.json", []byte("untrusted drop bytes"), time.Now(), 0)
				passes := newLoopCounts()
				want := failure
				if failure == "success" {
					want = ""
				}
				node := startNode(t, context.Background(), store, launcher, lists, "drop-boundary", digest, "us-central1-a", func(m *Manager) {
					store.m = m
					injected := false
					failOnce := func() bool {
						if injected {
							return false
						}
						injected = true
						return true
					}
					fault := errors.New("start dependency failed")
					switch failure {
					case "new_identity":
						m.opts.Rand = &startErrorReader{Reader: m.opts.Rand}
					case "mint_peer", "start_panic":
						mint := m.opts.Mint
						m.opts.Mint = func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
							if failOnce() {
								if failure == "start_panic" {
									panic("startup panic")
								}
								return nil, fault
							}
							return mint(ctx, audience, binding)
						}
					case "self_claims", "new_list_state":
						claims := m.opts.SelfClaims
						m.opts.SelfClaims = func(token []byte) (string, string, string, error) {
							if failOnce() {
								if failure == "new_list_state" {
									return "invalid digest", "us-central1-a", "vm", nil
								}
								return "", "", "", fault
							}
							return claims(token)
						}
					case "new_keyring":
						m.newKeyring = func(opts custody.KeyringOptions) (*custody.Keyring, error) {
							if failOnce() {
								return nil, fault
							}
							return custody.NewKeyring(opts)
						}
					case "new_handoff":
						m.newHandoff = func(opts custody.HandoffOptions) (*custody.Handoff, error) {
							if failOnce() {
								return nil, fault
							}
							return custody.NewHandoff(opts)
						}
					case "verify_self_token":
						m.opts.Tokens = stubTokenVerifier{fn: func(ctx context.Context, token []byte, audience string) (custody.PeerEvidence, error) {
							if failOnce() {
								return custody.PeerEvidence{}, fault
							}
							return launcher.VerifyToken(ctx, token, audience)
						}}
					}
					m.testLoopPass = func(name string) {
						passes.add(name)
						if frozen := m.frozenStartError.Load(); frozen != want {
							t.Errorf("%s pass: frozen history = %v, want %q before first pass", name, frozen, want)
						}
						checkFrozenHistory(t, m, name+" pass", want)
					}
				})
				defer node.stop()
				synctest.Wait()
				checkFrozenHistory(t, node.mgr, "first start", want)
				if failure != "success" && failure != "verify_self_token" {
					if store.calls.Load() != 0 || node.mgr.frozenStartError.Load() != nil {
						t.Error("failed startup touched the drop or froze history")
					}
					time.Sleep(mintBackoffInitial)
					synctest.Wait()
				}
				for name, count := range passes.snapshot() {
					if count == 0 {
						t.Errorf("%s never made its first pass", name)
					}
				}
				if store.calls.Load() == 0 {
					t.Error("no post-freeze drop access exercised")
				}
				node.stop()
				checkFrozenHistory(t, node.mgr, "shutdown", want)
			})
		})
	}
}
