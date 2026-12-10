package manager

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// A periodic pass has a decision/snapshot reading and a pre-wait reading.
// These tests keep the 14-second expiry and four readiness cases, injecting
// the crossing at each reading.
func TestPeriodicExpiryFourteenSeconds(t *testing.T) {
	for _, jumpRead := range []int32{1, 2} {
		t.Run(fmt.Sprintf("read_%d", jumpRead), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v := &virtualClock{}
				l := newTestLauncher()
				l.nowFn = v.Now
				ls := newTestListPublisher()
				ls.nowFn = v.Now
				digest := testDigest("v1")
				ls.publish(digest)

				m := newFix3Manager(t, newMemStore(), l, ls, fmt.Sprintf("r10-14s-%d", jumpRead))
				var (
					armed   atomic.Bool
					reads   atomic.Int32
					crossed atomic.Bool
				)
				m.opts.Now = func() time.Time {
					if armed.Load() && reads.Add(1) == jumpRead {
						v.Jump(14 * time.Second)
						crossed.Store(true)
					}
					return v.Now()
				}

				if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
					t.Fatalf("runStartAttempt = %v, want startDone", outcome)
				}
				m.fetchAndOfferLists(context.Background())
				rec, err := m.Keyring().Create()
				if err != nil {
					t.Fatal(err)
				}

				expiry := time.Unix(rec.OpenNotAfter, 0)
				v.Jump(expiry.Sub(v.Now()) - 14*time.Second)
				ls.publish(digest)
				m.fetchAndOfferLists(context.Background())

				ctx, cancel := context.WithCancel(context.Background())
				m.wg.Add(1)
				go m.runLoop(ctx, "tokens", m.tokensLoop)
				defer func() {
					cancel()
					m.wg.Wait()
				}()

				synctest.Wait()
				if _, ok := m.SealingKey(); !ok {
					t.Fatal("no initial publication")
				}

				t0 := time.Now()
				armed.Store(true)
				m.wakeDoc()
				synctest.Wait()

				if !crossed.Load() {
					t.Fatalf("clock did not cross deadline (reads=%d)", reads.Load())
				}
				if elapsed := time.Since(t0); elapsed != 0 {
					t.Fatalf("elapsed virtual time = %v, want 0", elapsed)
				}
				if _, ok := m.SealingKey(); ok {
					t.Fatalf("expired answer still served after periodic pass parked (reads=%d)", reads.Load())
				}
			})
		})
	}
}

// TestReadinessCrossing checks document budget, retry and refresh boundaries
// at both the pass sample and the pre-wait reading, without waiting out a stale remainder.
func TestReadinessCrossing(t *testing.T) {
	const remainder = 4 * time.Second

	for _, kind := range []string{"budget", "backoff", "refresh", "peer_refresh"} {
		for _, jumpRead := range []int32{1, 2} {
			t.Run(fmt.Sprintf("%s/read_%d", kind, jumpRead), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					v := &virtualClock{}
					l := newTestLauncher()
					l.nowFn = v.Now
					ls := newTestListPublisher()
					ls.nowFn = v.Now
					digest := testDigest("v1")
					ls.publish(digest)

					m := newFix3Manager(t, newMemStore(), l, ls, fmt.Sprintf("r10-ready-%s-%d", kind, jumpRead))
					var (
						armed   atomic.Bool
						reads   atomic.Int32
						crossed atomic.Bool
					)
					m.opts.Now = func() time.Time {
						if armed.Load() && reads.Add(1) == jumpRead {
							v.Jump(remainder)
							crossed.Store(true)
						}
						return v.Now()
					}

					baseMint := m.opts.Mint
					var (
						docCalls  atomic.Int32
						peerCalls atomic.Int32
						failDocAt atomic.Int32
					)
					m.opts.Mint = func(ctx context.Context, aud string, binding [32]byte) ([]byte, error) {
						switch aud {
						case custody.AudienceSealingKey:
							n := docCalls.Add(1)
							if f := failDocAt.Load(); f > 0 && n == f {
								return nil, fmt.Errorf("retry fixture")
							}
						case custody.AudiencePeer:
							peerCalls.Add(1)
						}
						return baseMint(ctx, aud, binding)
					}

					if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
						t.Fatalf("runStartAttempt = %v, want startDone", outcome)
					}
					m.fetchAndOfferLists(context.Background())
					if _, err := m.Keyring().Create(); err != nil {
						t.Fatal(err)
					}
					// Advance past the 30-minute spread period so E1 is already
					// advertised before tokensLoop starts (no later pending ->
					// advertised content transition).
					v.Jump(31 * time.Minute)

					ctx, cancel := context.WithCancel(context.Background())
					m.wg.Add(1)
					go m.runLoop(ctx, "tokens", m.tokensLoop)
					defer func() {
						cancel()
						m.wg.Wait()
					}()

					synctest.Wait()
					if _, ok := m.SealingKey(); !ok || docCalls.Load() != 1 || peerCalls.Load() != 2 {
						t.Fatalf("initial setup failed: docCalls=%d peerCalls=%d", docCalls.Load(), peerCalls.Load())
					}

					var wantDoc, wantPeer int32
					switch kind {
					case "budget":
						// At +31m: docLastMintEnd=+31m, minBudgetAt=+36m,
						// peerNextDue=+61m, refreshAt=+61m.
						v.Jump(m.tokensState.docLastMintEnd.Add(docChangeMinInterval).Sub(v.Now()) - remainder)
						if _, err := m.Keyring().Create(); err != nil {
							t.Fatal(err)
						}
						wantDoc = 2
						wantPeer = 2

					case "peer_refresh":
						// Trigger a content-driven document mint at +41m so
						// doc refresh (+71m) and peer refresh (+61m) are
						// separated by 10 minutes.
						v.Jump(10 * time.Minute)
						ls.publish(digest)
						m.fetchAndOfferLists(context.Background())
						m.wakeDoc()
						synctest.Wait()
						if docCalls.Load() != 2 || peerCalls.Load() != 2 {
							t.Fatalf("offset setup failed: docCalls=%d peerCalls=%d", docCalls.Load(), peerCalls.Load())
						}
						v.Jump(m.tokensState.peerNextDue.Sub(v.Now()) - remainder)
						wantDoc = 2
						wantPeer = 3

					case "refresh":
						// Separate doc refresh (+71m) from peer refresh (+61m),
						// let peer refresh complete at +61m (moving peerNextDue
						// to +91m), then position 4s before doc refresh (+71m).
						v.Jump(10 * time.Minute)
						ls.publish(digest)
						m.fetchAndOfferLists(context.Background())
						m.wakeDoc()
						synctest.Wait()
						if docCalls.Load() != 2 || peerCalls.Load() != 2 {
							t.Fatalf("offset setup failed: docCalls=%d peerCalls=%d", docCalls.Load(), peerCalls.Load())
						}
						v.Jump(m.tokensState.peerNextDue.Sub(v.Now()))
						m.wakeDoc()
						synctest.Wait()
						if docCalls.Load() != 2 || peerCalls.Load() != 3 {
							t.Fatalf("peer refresh setup failed: docCalls=%d peerCalls=%d", docCalls.Load(), peerCalls.Load())
						}
						v.Jump(m.tokensState.docIssuedAt.Add(docTokenRefreshInterval).Sub(v.Now()) - remainder)
						wantDoc = 3
						wantPeer = 3

					case "backoff":
						// Separate doc refresh (+71m) from peer refresh (+61m),
						// let peer refresh run at +61m, fail doc refresh #3 at
						// +71m so docRetryAfter is +71m05s, then position 4s
						// before docRetryAfter.
						v.Jump(10 * time.Minute)
						ls.publish(digest)
						m.fetchAndOfferLists(context.Background())
						m.wakeDoc()
						synctest.Wait()
						if docCalls.Load() != 2 || peerCalls.Load() != 2 {
							t.Fatalf("offset setup failed: docCalls=%d peerCalls=%d", docCalls.Load(), peerCalls.Load())
						}
						v.Jump(m.tokensState.peerNextDue.Sub(v.Now()))
						m.wakeDoc()
						synctest.Wait()
						if docCalls.Load() != 2 || peerCalls.Load() != 3 {
							t.Fatalf("peer refresh setup failed: docCalls=%d peerCalls=%d", docCalls.Load(), peerCalls.Load())
						}
						failDocAt.Store(3)
						v.Jump(m.tokensState.docIssuedAt.Add(docTokenRefreshInterval).Sub(v.Now()))
						m.wakeDoc()
						synctest.Wait()
						if docCalls.Load() != 3 || m.tokensState.docRetryAfter.IsZero() {
							t.Fatalf("backoff setup failed: docCalls=%d retryAfter=%v", docCalls.Load(), m.tokensState.docRetryAfter)
						}
						v.Jump(m.tokensState.docRetryAfter.Sub(v.Now()) - remainder)
						wantDoc = 4
						wantPeer = 3
					}

					t0 := time.Now()
					armed.Store(true)
					m.wakeDoc()
					synctest.Wait()

					if !crossed.Load() {
						t.Fatalf("%s: clock did not cross readiness (reads=%d)", kind, reads.Load())
					}
					if elapsed := time.Since(t0); elapsed != 0 {
						t.Fatalf("%s: elapsed virtual time = %v, want 0", kind, elapsed)
					}
					if jumpRead == 2 {
						// The old sample must not start work early, and the next pass
						// must wait the floor, rather than the old four-second remainder.
						if docCalls.Load() == wantDoc && peerCalls.Load() == wantPeer {
							t.Fatal("due mint started without the intervening wait")
						}
						time.Sleep(loopWaitFloor)
						synctest.Wait()
					}
					if got := docCalls.Load(); got != wantDoc {
						t.Fatalf("%s: parked with docCalls = %d, want %d without waiting %v", kind, got, wantDoc, remainder)
					}
					if got := peerCalls.Load(); got != wantPeer {
						t.Fatalf("%s: parked with peerCalls = %d, want %d without waiting %v", kind, got, wantPeer, remainder)
					}
				})
			})
		}
	}
}
