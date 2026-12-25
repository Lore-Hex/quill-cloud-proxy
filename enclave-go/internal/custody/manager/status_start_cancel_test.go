package manager

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func startCancellationStore(t *testing.T) *beforeFreezeStore {
	t.Helper()
	mem := newMemStore()
	// Keep a nonempty, generation-addressable object behind the sentinel: an
	// illicit List followed by Read must reach real bytes, even after cancel.
	mem.plant(prefixRequests+"probe.json", []byte("untrusted drop bytes"), time.Now(), 0)
	return &beforeFreezeStore{Store: mem, t: t}
}

func checkCanceledStart(t *testing.T, node *testNode, store *beforeFreezeStore, passes *loopCounts, want string) {
	t.Helper()
	if got := store.calls.Load(); got != 0 {
		t.Errorf("canceled startup made %d store calls, want 0", got)
	}
	for name, count := range passes.snapshot() {
		if count != 0 {
			t.Errorf("%s made %d loop passes during canceled startup, want 0", name, count)
		}
	}
	if node.mgr.Keyring() != nil || node.mgr.frozenStartError.Load() != nil {
		t.Error("canceled startup published a keyring or froze history")
	}
	if state, history := node.mgr.Status(); state != "starting" || history != want {
		t.Errorf("canceled startup Status = (%q, %q), want (starting, %q)", state, history, want)
	}
	if got, _ := node.mgr.counts.lastOpError.Load().(string); got != want {
		t.Errorf("live history after cancellation = %q, want %q", got, want)
	}
}

func joinCanceledStart(t *testing.T, node *testNode, canceledAt time.Time) {
	t.Helper()
	select {
	case <-node.done:
	case <-time.After(2 * time.Minute):
		t.Fatal("Run did not return within one second of cancellation")
	}
	if elapsed := time.Since(canceledAt); elapsed != 0 {
		t.Errorf("Run took %v to return after cancellation, want no virtual time", elapsed)
	}
}

// Unlike TestStatusDistinctStartErrorsFrozen, these tests never write history
// themselves. The two real errors at t=0 and t=5 must remain the entire history,
// even if startup has not frozen it when M07's first timer would fire at t=60.
func TestStatusDistinctStartErrorsSlowOrCanceled(t *testing.T) {
	for _, ending := range []string{"slow_success", "cancel_retry"} {
		t.Run(ending, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := startCancellationStore(t)
				launcher, lists := newTestLauncher(), newTestListPublisher()
				digest := testDigest("slow-or-canceled")
				lists.publish(digest)
				passes := newLoopCounts()
				var attempts atomic.Int32
				var retryWaits atomic.Int32
				start := time.Now()
				node := startNode(t, context.Background(), store, launcher, lists, "slow-or-canceled", digest, "us-central1-a", func(m *Manager) {
					store.m = m
					m.testLoopPass = passes.add
					m.testLoopWait = func(name string, _ time.Duration) {
						if name == "startup" {
							retryWaits.Add(1)
						}
					}
					mint, claims := m.opts.Mint, m.opts.SelfClaims
					m.opts.Mint = func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
						switch attempts.Add(1) {
						case 1:
							return nil, errors.New("first mint fails")
						case 3:
							time.Sleep(47 * time.Second)
						}
						return mint(ctx, audience, binding)
					}
					m.opts.SelfClaims = func(token []byte) (string, string, string, error) {
						if attempts.Load() == 2 {
							return "", "", "", errors.New("second attempt fails claims")
						}
						return claims(token)
					}
				})
				defer node.stop()
				at := func(elapsed time.Duration) {
					t.Helper()
					time.Sleep(elapsed - time.Since(start))
					synctest.Wait()
				}
				at(0)
				requireStatus(t, node.mgr, "starting", "mint_peer")
				at(5 * time.Second)
				requireStatus(t, node.mgr, "starting", "self_claims")
				if attempts.Load() != 2 || retryWaits.Load() != 2 {
					t.Fatal("did not reach the second startup retry wait")
				}
				if ending == "cancel_retry" {
					canceledAt := time.Now()
					node.cancel()
					joinCanceledStart(t, node, canceledAt)
					checkCanceledStart(t, node, store, passes, "self_claims")
					// Inspect between the two possible rewrites as well as two
					// minutes after shutdown; t=125 alone would miss M07.
					for _, elapsed := range []time.Duration{60 * time.Second, 65 * time.Second, 125 * time.Second} {
						at(elapsed)
						checkCanceledStart(t, node, store, passes, "self_claims")
					}
					if attempts.Load() != 2 {
						t.Error("startup retried after cancellation")
					}
					return
				}
				at(15 * time.Second)
				if attempts.Load() != 3 || node.mgr.frozenStartError.Load() != nil {
					t.Fatal("third mint did not block before the freeze")
				}
				at(60 * time.Second)
				if state, _ := node.mgr.Status(); state != "starting" {
					t.Errorf("t=60 state = %q, want starting while the third mint is blocked", state)
				}
				checkFrozenHistory(t, node.mgr, "t=60 before slow startup freeze", "self_claims")
				at(62 * time.Second)
				if node.mgr.Keyring() == nil {
					t.Fatal("47-second third mint did not complete startup at t=62")
				}
				if got := node.mgr.frozenStartError.Load(); got != "self_claims" {
					t.Errorf("frozen history = %v, want self_claims", got)
				}
				checkFrozenHistory(t, node.mgr, "immediately after slow startup freeze", "self_claims")
				at(65 * time.Second)
				checkFrozenHistory(t, node.mgr, "after both possible rewrites", "self_claims")
				at(182 * time.Second)
				checkFrozenHistory(t, node.mgr, "two minutes after slow startup freeze", "self_claims")
				if attempts.Load() != 3 {
					t.Errorf("mint attempts = %d, want 3", attempts.Load())
				}
			})
		})
	}
}

type cancelStartReader struct {
	io.Reader
	cancel func()
}

func (r *cancelStartReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.cancel()
	return n, err
}

func TestCanceledStartNeverTouchesDrop(t *testing.T) {
	for _, checkpoint := range []string{
		"already_canceled", "after_identity", "blocked_mint", "after_claims",
		"verify_error", "verify_success", "after_verify_error_log", "retry_error", "retry_panic",
	} {
		t.Run(checkpoint, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := startCancellationStore(t)
				launcher, lists := newTestLauncher(), newTestListPublisher()
				passes := newLoopCounts()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var canceledAt time.Time
				cancelStart := func() { canceledAt = time.Now(); cancel() }
				reached := false
				want := ""
				if checkpoint == "already_canceled" {
					reached = true
					cancelStart()
				}
				node := startNode(t, ctx, store, launcher, lists, "cancel-boundary", testDigest("cancel-boundary"), "us-central1-a", func(m *Manager) {
					store.m = m
					m.testLoopPass = passes.add
					fault := errors.New("start dependency failed")
					switch checkpoint {
					case "already_canceled":
						m.opts.Rand = &cancelStartReader{Reader: m.opts.Rand, cancel: func() {
							t.Error("pre-canceled Run attempted identity creation")
						}}
					case "after_identity":
						m.opts.Rand = &cancelStartReader{Reader: m.opts.Rand, cancel: func() {
							reached = true
							cancelStart()
						}}
					case "blocked_mint":
						m.opts.Mint = func(ctx context.Context, _ string, _ [32]byte) ([]byte, error) {
							reached = true
							<-ctx.Done()
							return nil, ctx.Err()
						}
					case "after_claims":
						m.opts.SelfClaims = func([]byte) (string, string, string, error) {
							reached = true
							cancelStart()
							return "", "", "", fault
						}
					case "verify_error", "verify_success", "after_verify_error_log":
						m.opts.Tokens = stubTokenVerifier{fn: func(context.Context, []byte, string) (custody.PeerEvidence, error) {
							if checkpoint != "after_verify_error_log" {
								reached = true
								cancelStart()
							}
							if checkpoint == "verify_success" {
								// The serialized verifier refuses success after cancel.
								return custody.PeerEvidence{}, nil
							}
							return custody.PeerEvidence{}, fault
						}}
						if checkpoint == "after_verify_error_log" {
							want = "verify_self_token"
							logf := m.opts.Logf
							m.opts.Logf = func(format string, args ...any) {
								logf(format, args...)
								if format == "custody.error op=verify_self_token" {
									// This error is nonfatal. Cancel after its inner
									// context check, at the final pre-publication check.
									reached = true
									cancelStart()
								}
							}
						}
					case "retry_error", "retry_panic":
						want = "mint_peer"
						if checkpoint == "retry_panic" {
							want = "start_panic"
						}
						m.opts.Mint = func(context.Context, string, [32]byte) ([]byte, error) {
							if checkpoint == "retry_panic" {
								panic("startup mint panic")
							}
							return nil, fault
						}
						m.testLoopWait = func(name string, _ time.Duration) {
							if name == "startup" {
								reached = true
							}
						}
					}
				})
				defer node.stop()
				synctest.Wait()
				if !reached {
					t.Fatal("cancellation checkpoint was not reached")
				}
				if checkpoint == "blocked_mint" || checkpoint == "retry_error" || checkpoint == "retry_panic" {
					select {
					case <-node.done:
						t.Fatal("Run returned before cancellation of the blocked operation")
					default:
					}
					requireStatus(t, node.mgr, "starting", want)
					cancelStart()
				}
				joinCanceledStart(t, node, canceledAt)
				checkCanceledStart(t, node, store, passes, want)
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				checkCanceledStart(t, node, store, passes, want)
			})
		})
	}
}
