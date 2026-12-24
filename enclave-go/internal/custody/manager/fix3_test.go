package manager

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func newFix3Manager(t *testing.T, s Store, l *testLauncher, ls *testListPublisher, label string) *Manager {
	t.Helper()
	logs := &testLog{}
	m, err := New(Options{
		Store:      s,
		Mint:       l.mintFor(testDigest("v1"), "us-central1-a", "vm-"+label),
		SelfClaims: l.SelfClaims,
		Tokens:     l,
		Lists:      ls,
		FetchLists: ls.FetchLists,
		Now:        time.Now,
		Rand:       newTestRand("fix3-" + label),
		Logf:       logs.Logf,
	})
	if err != nil {
		t.Fatalf("New(%s): %v", label, err)
	}
	return m
}

// =============================================================================
// R04: Mint worker isolation, launch bookkeeping, clock/Mint panic sweeps, join
// =============================================================================

// R04: A clock panic when a document mint completes never escapes the mint
// worker or terminates the process; Run remains cancelable and exits cleanly.
func TestMintCompletionClockPanicContained(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		s := newMemStore()
		var broken atomic.Bool

		m := newFix3Manager(t, s, l, ls, "comp-clock-panic")
		base := m.opts.Mint
		m.opts.Now = func() time.Time {
			if broken.Load() {
				panic("clock failure")
			}
			return time.Now()
		}
		m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
			tok, err := base(ctx, aud, b)
			if aud == custody.AudienceSealingKey {
				broken.Store(true)
			}
			return tok, err
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			m.Run(ctx)
		}()
		synctest.Wait()

		if _, err := m.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		m.wakeDoc()
		synctest.Wait()

		start := time.Now()
		cancel()
		<-done
		if time.Since(start) != 0 {
			t.Fatalf("Run took %v to stop after completion clock panic, want 0", time.Since(start))
		}
	})
}

// R04: A clock panic during mint launch happens before in-flight bookkeeping,
// so tokensLoop cleanup does not strand shutdown waiting for an unlaunched worker.
func TestMintLaunchClockPanicDoesNotStrandRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		m := newFix3Manager(t, newMemStore(), l, ls, "launch-clock-panic")
		if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
			t.Fatalf("runStartAttempt = %v, want startDone", outcome)
		}
		m.fetchAndOfferLists(context.Background())
		m.tokensState.peerNextDue = time.Now()

		// The pass's single scheduling reading is also the mint start time.
		// A panic there must happen before any worker is launched.
		var calls int
		m.now = func() time.Time {
			calls++
			if calls == 1 {
				panic("launch clock failure")
			}
			return time.Now()
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = recover() }()
			m.tokensLoop(ctx)
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Error("tokensLoop is waiting for a mint worker although no worker was launched")
		}
	})
}

// R04: Sweep a single clock panic across every k-th clock read in one full
// cycle (start, peer mint, epoch creation, document mint, publication).
func TestClockPanicSweep(t *testing.T) {
	runCycle := func(t *testing.T, panicOnCall int) (totalReads int) {
		t.Helper()
		synctest.Test(t, func(t *testing.T) {
			s := newMemStore()
			l := newTestLauncher()
			ls := newTestListPublisher()
			digest := testDigest("v1")
			ls.publish(digest)
			logs := &testLog{}

			var readCount atomic.Int64
			var panicFired atomic.Bool
			baseMint := l.mintFor(digest, "us-central1-a", "vm-sweep")
			m, err := New(Options{
				Store: s,
				Mint: func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
					return baseMint(ctx, aud, b)
				},
				SelfClaims: l.SelfClaims,
				Tokens:     l,
				Lists:      ls,
				FetchLists: ls.FetchLists,
				Now: func() time.Time {
					n := readCount.Add(1)
					if panicOnCall > 0 && int(n) == panicOnCall {
						panicFired.Store(true)
						panic("single-shot clock fault")
					}
					return time.Now()
				},
				Rand: newTestRand("clock-sweep"),
				Logf: logs.Logf,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			runDone := make(chan struct{})
			go func() {
				defer close(runDone)
				m.Run(ctx)
			}()
			defer func() {
				cancel()
				<-runDone
			}()

			// Wait for startup to publish the keyring (retrying past startup backoff if needed).
			synctest.Wait()
			for i := 0; i < 12 && m.Keyring() == nil; i++ {
				time.Sleep(5 * time.Second)
				synctest.Wait()
			}
			if m.Keyring() == nil {
				t.Fatalf("k=%d: Keyring never initialized after clock fault", panicOnCall)
			}

			// Create an epoch once listsLoop has accepted a list (if listsLoop took
			// the panic, it restarts after panicRestartDelay = 1m).
			createEpoch := func() (custody.EpochRecord, error) {
				var rec custody.EpochRecord
				var createErr error
				func() {
					defer func() {
						if recover() != nil {
							createErr = errors.New("recovered create panic")
						}
					}()
					rec, createErr = m.Keyring().Create()
				}()
				return rec, createErr
			}

			var created bool
			for attempt := 0; attempt < 4; attempt++ {
				if _, err := createEpoch(); err == nil {
					created = true
					break
				}
				time.Sleep(65 * time.Second)
				synctest.Wait()
			}
			if !created {
				t.Fatalf("k=%d: could not create epoch after clock fault", panicOnCall)
			}

			m.wakeDoc()
			synctest.Wait()

			if panicOnCall == 0 {
				if _, ok := m.SealingKey(); !ok {
					t.Fatal("baseline: SealingKey was not published")
				}
				totalReads = int(readCount.Load())
				return
			}

			// Ensure the k-th clock read actually fires even if goroutine
			// scheduling reached initial publication in slightly fewer reads
			// than the baseline run, then wait long enough for any 1m loop
			// restart and 5m doc budget if the panic struck after a completed
			// document mint.
			for i := 0; i < 40; i++ {
				if panicFired.Load() {
					if _, ok := m.SealingKey(); ok {
						break
					}
				}
				time.Sleep(10 * time.Second)
				synctest.Wait()
			}

			if !panicFired.Load() {
				t.Fatalf("k=%d: fault did not trigger (totalReads=%d)", panicOnCall, readCount.Load())
			}
			select {
			case <-runDone:
				t.Fatalf("k=%d: Run exited early after single clock panic", panicOnCall)
			default:
			}
			body, ok := m.SealingKey()
			if !ok {
				t.Fatalf("k=%d: SealingKey not published after clock recovered; logs=%v", panicOnCall, logs.snapshot())
			}
			verifySealingKeyEnvelope(t, l, []byte(body))

			l.mu.Lock()
			maxConc := l.maxConcurrentMint
			l.mu.Unlock()
			if maxConc > 1 {
				t.Fatalf("k=%d: maxConcurrentMint = %d, want <= 1", panicOnCall, maxConc)
			}

			stopAt := time.Now()
			cancel()
			<-runDone
			if time.Since(stopAt) != 0 {
				t.Fatalf("k=%d: Run took %v to stop after cancel, want 0", panicOnCall, time.Since(stopAt))
			}
		})
		return totalReads
	}

	baselineReads := runCycle(t, 0)
	if baselineReads == 0 {
		t.Fatal("baseline recorded 0 clock reads")
	}
	for k := 1; k <= baselineReads; k++ {
		runCycle(t, k)
	}
}

// R04: Sweep a single Mint panic on the k-th Mint call for k = 1..4.
func TestMintPanicSweep(t *testing.T) {
	for k := 1; k <= 4; k++ {
		k := k
		t.Run(fmt.Sprintf("call_%d", k), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newMemStore()
				l := newTestLauncher()
				ls := newTestListPublisher()
				digest := testDigest("v1")
				ls.publish(digest)
				logs := &testLog{}

				var mintCalls atomic.Int32
				var panicFired atomic.Bool
				baseMint := l.mintFor(digest, "us-central1-a", "vm-mint-sweep")
				m, err := New(Options{
					Store: s,
					Mint: func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
						if int(mintCalls.Add(1)) == k {
							panicFired.Store(true)
							panic("single-shot mint fault")
						}
						return baseMint(ctx, aud, b)
					},
					SelfClaims: l.SelfClaims,
					Tokens:     l,
					Lists:      ls,
					FetchLists: ls.FetchLists,
					Now:        time.Now,
					Rand:       newTestRand(fmt.Sprintf("mint-sweep-%d", k)),
					Logf:       logs.Logf,
				})
				if err != nil {
					t.Fatalf("New: %v", err)
				}

				ctx, cancel := context.WithCancel(context.Background())
				runDone := make(chan struct{})
				go func() {
					defer close(runDone)
					m.Run(ctx)
				}()
				defer func() {
					cancel()
					<-runDone
				}()

				// Call 1: startup peer mint (plus 5s retry if k==1).
				time.Sleep(10 * time.Second)
				synctest.Wait()
				if m.Keyring() == nil {
					t.Fatalf("k=%d: Keyring not initialized after startup", k)
				}

				// Call 2: first document mint for E1 (plus 5s retry if k==2).
				e1, err := m.Keyring().Create()
				if err != nil {
					t.Fatalf("Create E1: %v", err)
				}
				m.wakeDoc()
				time.Sleep(10 * time.Second)
				synctest.Wait()

				// Call 3: second document mint after 5-minute budget for E1+E2 (plus 5s retry if k==3).
				time.Sleep(5 * time.Minute)
				synctest.Wait()
				e2, err := m.Keyring().Create()
				if err != nil {
					t.Fatalf("Create E2: %v", err)
				}
				m.wakeDoc()
				time.Sleep(10 * time.Second)
				synctest.Wait()

				// Call 4: peer token refresh at 30 minutes (plus 5s retry if k==4).
				time.Sleep(26 * time.Minute)
				synctest.Wait()

				if !panicFired.Load() {
					t.Fatalf("k=%d: Mint panic did not fire (total calls=%d)", k, mintCalls.Load())
				}
				select {
				case <-runDone:
					t.Fatalf("k=%d: Run exited early after Mint panic", k)
				default:
				}
				body, ok := m.SealingKey()
				if !ok {
					t.Fatalf("k=%d: SealingKey not published after Mint recovered", k)
				}
				env := verifySealingKeyEnvelope(t, l, []byte(body))
				adv, pend, _ := documentEpochIDs(t, env.Document)
				all := append(adv, pend...)
				if !slices.Contains(all, e1.EpochID.String()) || !slices.Contains(all, e2.EpochID.String()) {
					t.Fatalf("k=%d: published epochs %v missing E1/E2", k, all)
				}

				l.mu.Lock()
				maxConc := l.maxConcurrentMint
				l.mu.Unlock()
				if maxConc > 1 {
					t.Fatalf("k=%d: maxConcurrentMint = %d, want <= 1", k, maxConc)
				}

				stopAt := time.Now()
				cancel()
				<-runDone
				if time.Since(stopAt) != 0 {
					t.Fatalf("k=%d: Run took %v to stop after cancel, want 0", k, time.Since(stopAt))
				}
			})
		})
	}
}

// R04: A noncooperative Mint that ignores cancellation holds Run (with the
// published answer cleared) until the worker's done channel closes, both while
// Mint itself is blocked and even after the worker's result has been taken.
func TestNoncooperativeMintJoinedAndNotPublished(t *testing.T) {
	t.Run("blocked Mint holds Run and late result is not published", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			m := newFix3Manager(t, newMemStore(), l, ls, "noncoop-blocked")
			base := m.opts.Mint
			gate := make(chan struct{})
			var docCalls atomic.Int32
			m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
				if aud == custody.AudienceSealingKey {
					docCalls.Add(1)
					<-gate
					return base(context.Background(), aud, b)
				}
				return base(ctx, aud, b)
			}

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				m.Run(ctx)
			}()
			synctest.Wait()

			if _, err := m.Keyring().Create(); err != nil {
				t.Fatal(err)
			}
			m.wakeDoc()
			synctest.Wait()

			time.Sleep(100 * time.Second)
			synctest.Wait()
			if docCalls.Load() != 1 {
				t.Fatalf("docCalls = %d, want 1 (no overlapping/replacement mint)", docCalls.Load())
			}

			cancel()
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("Run returned while its mint worker was still blocked")
			default:
			}

			close(gate)
			<-done
			if _, ok := m.SealingKey(); ok {
				t.Fatal("late result published after cancellation")
			}
		})
	})

	t.Run("prior published answer is cleared while Run waits for blocked Mint", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			m := newFix3Manager(t, newMemStore(), l, ls, "noncoop-cleared")
			base := m.opts.Mint
			gate := make(chan struct{})
			var docCalls atomic.Int32
			m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
				if aud == custody.AudienceSealingKey && docCalls.Add(1) == 2 {
					<-gate
					return base(context.Background(), aud, b)
				}
				return base(ctx, aud, b)
			}

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				m.Run(ctx)
			}()
			synctest.Wait()

			if _, err := m.Keyring().Create(); err != nil {
				t.Fatal(err)
			}
			m.wakeDoc()
			synctest.Wait()
			if _, ok := m.SealingKey(); !ok {
				t.Fatal("setup: initial SealingKey not published")
			}

			time.Sleep(5 * time.Minute)
			synctest.Wait()
			if _, err := m.Keyring().Create(); err != nil {
				t.Fatal(err)
			}
			m.wakeDoc()
			synctest.Wait()

			// Cancel while mint #2 is blocked: answer is cleared at once while Run waits.
			cancel()
			synctest.Wait()
			if _, ok := m.SealingKey(); ok {
				t.Fatal("published answer remained set while Run was waiting for blocked Mint")
			}
			select {
			case <-done:
				t.Fatal("Run returned while its mint worker was still blocked")
			default:
			}

			close(gate)
			<-done
			if _, ok := m.SealingKey(); ok {
				t.Fatal("published answer present after Run returned")
			}
		})
	})

	t.Run("Run waits for worker done even after worker result was taken", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			m := newFix3Manager(t, newMemStore(), l, ls, "noncoop-after-result")
			exitGate := make(chan struct{})
			m.testMintExitGate = exitGate

			var mintReturned atomic.Bool
			base := m.opts.Mint
			m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
				tok, err := base(ctx, aud, b)
				if aud == custody.AudienceSealingKey {
					mintReturned.Store(true)
				}
				return tok, err
			}

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				m.Run(ctx)
			}()
			synctest.Wait()

			if _, err := m.Keyring().Create(); err != nil {
				t.Fatal(err)
			}
			m.wakeDoc()
			synctest.Wait()

			if !mintReturned.Load() {
				t.Fatal("setup: Mint did not return and send its result")
			}

			// The worker has already returned from Mint and sent its result into resCh,
			// and tokensLoop has already taken that result and is waiting on done.
			// Cancel Run: Run must NOT return until the worker's done channel closes.
			cancel()
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("Run returned before worker done closed even though result was taken")
			default:
			}

			close(exitGate)
			<-done
			if _, ok := m.SealingKey(); ok {
				t.Fatal("result published after cancellation while waiting for worker done")
			}
		})
	})
}

// =============================================================================
// R01: Every completed document mint counts against the five-minute budget,
// with the repeat already used
// =============================================================================

// R01: Content changes occurring during a document mint cannot cause repeated
// immediate mints at the same virtual instant.
func TestDroppedMintsRespectLauncherBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		s := newMemStore()

		var calls atomic.Int32
		m := newFix3Manager(t, s, l, ls, "dropped-budget")
		m.tokensState.docRepeated = true // the repeat that does not count was used before
		base := m.opts.Mint
		m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
			if aud == custody.AudienceSealingKey {
				n := calls.Add(1)
				if n <= 10 {
					if _, err := m.Keyring().Create(); err != nil {
						return nil, err
					}
				}
			}
			return base(ctx, aud, b)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			m.Run(ctx)
		}()
		defer func() {
			cancel()
			<-done
		}()
		synctest.Wait()

		if _, err := m.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		m.wakeDoc()
		synctest.Wait()

		if n := calls.Load(); n > 1 {
			t.Fatalf("%d successful document mints at one virtual instant after in-flight content changes; want at most 1", n)
		}
	})
}

// R01: Table over every reason for a document mint, checking one second before
// and at the exact earliest instant at which the next document mint may start.
func TestDocumentMintEarliestStartByReason(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "first mint is not delayed",
			run: func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					l := newTestLauncher()
					ls := newTestListPublisher()
					ls.publish(testDigest("v1"))
					m := newFix3Manager(t, newMemStore(), l, ls, "reason-first")
					var docCalls atomic.Int32
					base := m.opts.Mint
					m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
						if aud == custody.AudienceSealingKey {
							docCalls.Add(1)
						}
						return base(ctx, aud, b)
					}
					ctx, cancel := context.WithCancel(context.Background())
					done := make(chan struct{})
					go func() { defer close(done); m.Run(ctx) }()
					defer func() { cancel(); <-done }()
					synctest.Wait()

					if _, err := m.Keyring().Create(); err != nil {
						t.Fatal(err)
					}
					m.wakeDoc()
					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("first doc mint calls at t=0: %d, want 1", docCalls.Load())
					}
				})
			},
		},
		{
			name: "refresh at 30 minutes without content change",
			run: func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					l := newTestLauncher()
					ls := newTestListPublisher()
					ls.publish(testDigest("v1"))
					m := newFix3Manager(t, newMemStore(), l, ls, "reason-refresh")
					var docCalls atomic.Int32
					base := m.opts.Mint
					m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
						if aud == custody.AudienceSealingKey {
							docCalls.Add(1)
						}
						return base(ctx, aud, b)
					}
					ctx, cancel := context.WithCancel(context.Background())
					done := make(chan struct{})
					go func() { defer close(done); m.Run(ctx) }()
					defer func() { cancel(); <-done }()
					synctest.Wait()

					if _, err := m.Keyring().Create(); err != nil {
						t.Fatal(err)
					}
					m.wakeDoc()
					synctest.Wait()

					// Advance 35m so the epoch is already advertised (no further content change).
					time.Sleep(35 * time.Minute)
					synctest.Wait()
					body, ok := m.SealingKey()
					if !ok {
						t.Fatal("setup: steady SealingKey missing")
					}
					env := verifySealingKeyEnvelope(t, l, []byte(body))
					before := docCalls.Load()

					time.Sleep(time.Until(env.Evidence.IssuedAt.Add(30*time.Minute - time.Second)))
					synctest.Wait()
					if docCalls.Load() != before {
						t.Fatalf("refresh mint started 1s early (at 29m59s): calls=%d want %d", docCalls.Load(), before)
					}
					time.Sleep(time.Second)
					synctest.Wait()
					if docCalls.Load() != before+1 {
						t.Fatalf("refresh mint did not start at 30m00s: calls=%d want %d", docCalls.Load(), before+1)
					}
				})
			},
		},
		{
			name: "content change waits 5 minutes from previous mint end",
			run: func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					l := newTestLauncher()
					ls := newTestListPublisher()
					ls.publish(testDigest("v1"))
					m := newFix3Manager(t, newMemStore(), l, ls, "reason-change")
					var docCalls atomic.Int32
					base := m.opts.Mint
					m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
						if aud == custody.AudienceSealingKey {
							docCalls.Add(1)
							// Take 10s so start != end and we verify the 5m is from end.
							if !waitTimer(ctx, 10*time.Second) {
								return nil, ctx.Err()
							}
						}
						return base(ctx, aud, b)
					}
					ctx, cancel := context.WithCancel(context.Background())
					done := make(chan struct{})
					go func() { defer close(done); m.Run(ctx) }()
					defer func() { cancel(); <-done }()
					synctest.Wait()

					if _, err := m.Keyring().Create(); err != nil {
						t.Fatal(err)
					}
					m.wakeDoc()
					time.Sleep(10 * time.Second)
					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("setup: docCalls=%d, want 1", docCalls.Load())
					}

					// Change content 1m after mint #1 ended.
					time.Sleep(time.Minute)
					synctest.Wait()
					if _, err := m.Keyring().Create(); err != nil {
						t.Fatal(err)
					}
					m.wakeDoc()

					// 4m59s after mint #1 ended (3m59s more): no second mint yet.
					time.Sleep(3*time.Minute + 59*time.Second)
					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("change mint started at 4m59s: calls=%d, want 1", docCalls.Load())
					}
					// At 5m00s after mint #1 ended: second mint starts.
					time.Sleep(time.Second)
					synctest.Wait()
					if docCalls.Load() != 2 {
						t.Fatalf("change mint did not start at 5m00s: calls=%d, want 2", docCalls.Load())
					}
				})
			},
		},
		{
			name: "after dropped result waits 5 minutes from dropped mint end",
			run: func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					l := newTestLauncher()
					ls := newTestListPublisher()
					ls.publish(testDigest("v1"))
					m := newFix3Manager(t, newMemStore(), l, ls, "reason-dropped")
					m.tokensState.docRepeated = true // the repeat that does not count was used before
					var docCalls atomic.Int32
					base := m.opts.Mint
					m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
						if aud == custody.AudienceSealingKey {
							if docCalls.Add(1) == 1 {
								if !waitTimer(ctx, 10*time.Second) {
									return nil, ctx.Err()
								}
								if _, err := m.Keyring().Create(); err != nil {
									return nil, err
								}
							}
						}
						return base(ctx, aud, b)
					}
					ctx, cancel := context.WithCancel(context.Background())
					done := make(chan struct{})
					go func() { defer close(done); m.Run(ctx) }()
					defer func() { cancel(); <-done }()
					synctest.Wait()

					if _, err := m.Keyring().Create(); err != nil {
						t.Fatal(err)
					}
					m.wakeDoc()
					time.Sleep(10 * time.Second)
					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("setup: docCalls=%d, want 1", docCalls.Load())
					}

					// 4m59s after dropped mint ended: still no second mint.
					time.Sleep(4*time.Minute + 59*time.Second)
					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("mint after dropped result started at 4m59s: calls=%d, want 1", docCalls.Load())
					}
					// At 5m00s after dropped mint ended: second mint starts.
					time.Sleep(time.Second)
					synctest.Wait()
					if docCalls.Load() != 2 {
						t.Fatalf("mint after dropped result did not start at 5m00s: calls=%d, want 2", docCalls.Load())
					}
				})
			},
		},
		{
			name: "after failed attempt (error) retries at 5 seconds",
			run: func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					l := newTestLauncher()
					ls := newTestListPublisher()
					ls.publish(testDigest("v1"))
					m := newFix3Manager(t, newMemStore(), l, ls, "reason-fail-err")
					var docCalls atomic.Int32
					base := m.opts.Mint
					m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
						if aud == custody.AudienceSealingKey && docCalls.Add(1) == 1 {
							return nil, errors.New("temporary launcher error")
						}
						return base(ctx, aud, b)
					}
					ctx, cancel := context.WithCancel(context.Background())
					done := make(chan struct{})
					go func() { defer close(done); m.Run(ctx) }()
					defer func() { cancel(); <-done }()
					synctest.Wait()

					if _, err := m.Keyring().Create(); err != nil {
						t.Fatal(err)
					}
					m.wakeDoc()
					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("setup: docCalls=%d, want 1", docCalls.Load())
					}

					time.Sleep(4 * time.Second)
					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("error retry started at 4s: calls=%d, want 1", docCalls.Load())
					}
					time.Sleep(time.Second)
					synctest.Wait()
					if docCalls.Load() != 2 {
						t.Fatalf("error retry did not start at 5s: calls=%d, want 2", docCalls.Load())
					}
				})
			},
		},
		{
			name: "after failed attempt (panic) retries at 5 seconds",
			run: func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					l := newTestLauncher()
					ls := newTestListPublisher()
					ls.publish(testDigest("v1"))
					m := newFix3Manager(t, newMemStore(), l, ls, "reason-fail-panic")
					var docCalls atomic.Int32
					base := m.opts.Mint
					m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
						if aud == custody.AudienceSealingKey && docCalls.Add(1) == 1 {
							panic("transient mint panic")
						}
						return base(ctx, aud, b)
					}
					ctx, cancel := context.WithCancel(context.Background())
					done := make(chan struct{})
					go func() { defer close(done); m.Run(ctx) }()
					defer func() { cancel(); <-done }()
					synctest.Wait()

					if _, err := m.Keyring().Create(); err != nil {
						t.Fatal(err)
					}
					m.wakeDoc()
					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("setup: docCalls=%d, want 1", docCalls.Load())
					}

					time.Sleep(4 * time.Second)
					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("panic retry started at 4s: calls=%d, want 1", docCalls.Load())
					}
					time.Sleep(time.Second)
					synctest.Wait()
					if docCalls.Load() != 2 {
						t.Fatalf("panic retry did not start at 5s: calls=%d, want 2", docCalls.Load())
					}
				})
			},
		},
		{
			name: "failed attempt (first backoff step), then last epoch expires, then new epoch arrives",
			run: func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					v := &virtualClock{}
					l := newTestLauncher()
					l.nowFn = v.Now
					ls := newTestListPublisher()
					ls.nowFn = v.Now
					ls.publish(testDigest("v1"))
					m := newFix3Manager(t, newMemStore(), l, ls, "reason-empty-backoff-1")
					m.opts.Now = v.Now
					if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
						t.Fatalf("runStartAttempt = %v, want startDone", outcome)
					}
					m.fetchAndOfferLists(context.Background())

					rec, err := m.Keyring().Create()
					if err != nil {
						t.Fatal(err)
					}
					v.Jump(time.Unix(rec.OpenNotAfter, 0).Sub(v.Now()) - time.Second)
					ls.publish(testDigest("v1"))
					m.fetchAndOfferLists(context.Background())

					var docCalls atomic.Int32
					base := m.opts.Mint
					m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
						if aud == custody.AudienceSealingKey && docCalls.Add(1) == 1 {
							return nil, errors.New("first launcher failure")
						}
						return base(ctx, aud, b)
					}
					ctx, cancel := context.WithCancel(context.Background())
					m.wg.Add(1)
					go m.runLoop(ctx, "tokens", m.tokensLoop)
					defer func() { cancel(); m.wg.Wait() }()

					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("setup: docCalls=%d, want 1", docCalls.Load())
					}

					// Epoch expires at +1s; new epoch arrives at +2s.
					time.Sleep(2 * time.Second)
					synctest.Wait()
					if _, err := m.Keyring().Create(); err != nil {
						t.Fatal(err)
					}
					m.wakeDoc()
					synctest.Wait()

					// 4s after failure (+2s more): still waiting on 5s backoff.
					time.Sleep(2 * time.Second)
					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("retry started at 4s after empty-keyring transition: calls=%d, want 1", docCalls.Load())
					}
					// At 5s after failure: retry starts.
					time.Sleep(time.Second)
					synctest.Wait()
					if docCalls.Load() != 2 {
						t.Fatalf("retry did not start at 5s after empty-keyring transition: calls=%d, want 2", docCalls.Load())
					}
				})
			},
		},
		{
			name: "failed attempt (later backoff step), then last epoch expires, then new epoch arrives",
			run: func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					v := &virtualClock{}
					l := newTestLauncher()
					l.nowFn = v.Now
					ls := newTestListPublisher()
					ls.nowFn = v.Now
					ls.publish(testDigest("v1"))
					m := newFix3Manager(t, newMemStore(), l, ls, "reason-empty-backoff-2")
					m.opts.Now = v.Now
					if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
						t.Fatalf("runStartAttempt = %v, want startDone", outcome)
					}
					m.fetchAndOfferLists(context.Background())

					rec, err := m.Keyring().Create()
					if err != nil {
						t.Fatal(err)
					}
					// Position clock 6s before open_not_after so failure #1 occurs at -6s
					// (5s backoff), failure #2 occurs at -1s (10s backoff), and the last
					// epoch expires 1s after failure #2.
					v.Jump(time.Unix(rec.OpenNotAfter, 0).Sub(v.Now()) - 6*time.Second)
					ls.publish(testDigest("v1"))
					m.fetchAndOfferLists(context.Background())

					var docCalls atomic.Int32
					base := m.opts.Mint
					m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
						if aud == custody.AudienceSealingKey && docCalls.Add(1) <= 2 {
							return nil, errors.New("repeated launcher failure")
						}
						return base(ctx, aud, b)
					}
					ctx, cancel := context.WithCancel(context.Background())
					m.wg.Add(1)
					go m.runLoop(ctx, "tokens", m.tokensLoop)
					defer func() { cancel(); m.wg.Wait() }()

					// Failure #1 at t=0 -> 5s backoff.
					synctest.Wait()
					if docCalls.Load() != 1 {
						t.Fatalf("setup failure #1: docCalls=%d, want 1", docCalls.Load())
					}

					// Failure #2 at t=5s -> 10s backoff (to t=15s).
					time.Sleep(5 * time.Second)
					synctest.Wait()
					if docCalls.Load() != 2 {
						t.Fatalf("setup failure #2: docCalls=%d, want 2", docCalls.Load())
					}

					// Last epoch expires at t=6s; new epoch arrives at t=7s (2s after failure #2).
					time.Sleep(2 * time.Second)
					synctest.Wait()
					if _, err := m.Keyring().Create(); err != nil {
						t.Fatal(err)
					}
					m.wakeDoc()
					synctest.Wait()

					// 9s after failure #2 (t=14s): still waiting on the 10s backoff.
					time.Sleep(7 * time.Second)
					synctest.Wait()
					if docCalls.Load() != 2 {
						t.Fatalf("later-step retry started at 9s after empty-keyring transition: calls=%d, want 2", docCalls.Load())
					}
					// At 10s after failure #2 (t=15s): retry starts.
					time.Sleep(time.Second)
					synctest.Wait()
					if docCalls.Load() != 3 {
						t.Fatalf("later-step retry did not start at 10s after empty-keyring transition: calls=%d, want 3", docCalls.Load())
					}
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, tc.run)
	}
}

// R01: Both the 55-minute token withdrawal and the last epoch's expiry happen
// at their exact instants even while tokensLoop is waiting out the five-minute
// budget after a dropped mint.
func TestWithdrawalAndEpochExpiryDuringFiveMinuteWait(t *testing.T) {
	t.Run("55-minute withdrawal fires at exact instant during 5-minute wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			m := newFix3Manager(t, newMemStore(), l, ls, "withdraw-during-5m")

			var failDoc atomic.Bool
			var dropOnce atomic.Bool
			base := m.opts.Mint
			m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
				if aud == custody.AudienceSealingKey {
					if failDoc.Load() {
						return nil, errors.New("doc mint unavailable")
					}
					if dropOnce.Swap(false) {
						// Delay 7s so completion (and subsequent 15s check ticks)
						// cannot align with the exact 55m00s withdrawal instant.
						if !waitTimer(ctx, 7*time.Second) {
							return nil, ctx.Err()
						}
						// Mutate content during the mint so this completed mint is dropped.
						if _, err := m.Keyring().Create(); err != nil {
							return nil, err
						}
					}
				}
				return base(ctx, aud, b)
			}

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); m.Run(ctx) }()
			defer func() { cancel(); <-done }()
			synctest.Wait()

			// Publish E1 at t=0, let it advertise at 30m, then take the advertised baseline.
			if _, err := m.Keyring().Create(); err != nil {
				t.Fatal(err)
			}
			m.wakeDoc()
			time.Sleep(31 * time.Minute)
			synctest.Wait()

			publishedBody, ok := m.SealingKey()
			if !ok {
				t.Fatal("setup: SealingKey missing after advertisement")
			}
			env := verifySealingKeyEnvelope(t, l, []byte(publishedBody))
			issuedAt := env.Evidence.IssuedAt

			// Fail refreshes until 53m30s, then allow the next 1-minute backoff retry
			// (at 54m15s) to run 7s and be dropped at 54m22s, so tokensLoop enters a
			// 5-minute wait until 59m22s while 15s check ticks land at 54m52s and 55m07s.
			failDoc.Store(true)
			time.Sleep(time.Until(issuedAt.Add(53*time.Minute + 30*time.Second)))
			synctest.Wait()

			dropOnce.Store(true)
			failDoc.Store(false)
			time.Sleep(time.Until(issuedAt.Add(54*time.Minute + 59*time.Second)))
			synctest.Wait()

			if dropOnce.Load() {
				t.Fatal("setup: dropped mint did not run before 54m59s")
			}
			// At 54m59s (during the 5m wait): previous answer is STILL published.
			if body, ok := m.SealingKey(); !ok || body != publishedBody {
				t.Fatal("published answer cleared before 55m00s")
			}

			// At exactly 55m00s (still inside the 5m wait): answer MUST be withdrawn.
			time.Sleep(time.Second)
			synctest.Wait()
			if _, ok := m.SealingKey(); ok {
				t.Fatal("published answer was NOT withdrawn at exact 55m00s during 5-minute wait")
			}
		})
	})

	t.Run("last epoch expiry fires at exact instant during 5-minute wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := &virtualClock{}
			s := newMemStore()
			s.nowFn = v.Now
			l := newTestLauncher()
			l.nowFn = v.Now
			ls := newTestListPublisher()
			ls.nowFn = v.Now
			digest := testDigest("v1")
			ls.publish(digest)

			var m *Manager
			var err error
			var dropOnce atomic.Bool
			base := l.mintFor(digest, "us-central1-a", "vm-expiry-5m")
			logs := &testLog{}
			m, err = New(Options{
				Store: s,
				Mint: func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
					if aud == custody.AudienceSealingKey && dropOnce.Swap(false) {
						// Offer a newer custody list while this mint is in flight so
						// document content changes (custody_list.issued_at) and this
						// completed mint is dropped, starting a 5-minute wait.
						nextPair := ls.buildPair(v.Now().Unix()+1, digest)
						if _, offerErr := m.lists.Offer(context.Background(), nextPair.Document, nextPair.Bundle); offerErr != nil {
							return nil, offerErr
						}
					}
					return base(ctx, aud, b)
				},
				SelfClaims: l.SelfClaims,
				Tokens:     l,
				Lists:      ls,
				FetchLists: ls.FetchLists,
				Now:        v.Now,
				Rand:       newTestRand("expiry-5m"),
				Logf:       logs.Logf,
			})
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); m.Run(ctx) }()
			defer func() { cancel(); <-done }()
			synctest.Wait()

			rec, err := m.Keyring().Create()
			if err != nil {
				t.Fatal(err)
			}
			m.SetDraining(true)
			m.wakeDoc()
			synctest.Wait()

			// Jump to 6m07s before open_not_after (off the 15s docCheckInterval grid),
			// publish fresh list + open_only answer.
			openAt := time.Unix(rec.OpenNotAfter, 0)
			v.Jump(openAt.Sub(v.Now()) - (6*time.Minute + 7*time.Second))
			ls.publish(digest)
			m.fetchAndOfferLists(context.Background())
			m.wakeDoc()
			synctest.Wait()
			publishedBody, ok := m.SealingKey()
			if !ok {
				t.Fatal("setup: open_only answer not published")
			}

			// Advance 5m00s to open_not_after - 1m07s (off the 15s grid), trigger a dropped
			// mint by offering a newer list once and letting dropOnce offer an even newer
			// list mid-mint so open_not_after falls strictly between 15s check ticks.
			time.Sleep(5 * time.Minute)
			synctest.Wait()
			dropOnce.Store(true)
			ls.publish(digest)
			m.fetchAndOfferLists(context.Background())
			m.wakeDoc()
			synctest.Wait()
			if dropOnce.Load() {
				t.Fatal("setup: dropped mint did not run at open_not_after - 1m")
			}

			// Now waiting out 5m until open_not_after + 4m.
			// At open_not_after - 1s: still published.
			time.Sleep(openAt.Add(-time.Second).Sub(v.Now()))
			synctest.Wait()
			if body, ok := m.SealingKey(); !ok || body != publishedBody {
				t.Fatal("published answer cleared before last epoch open_not_after")
			}

			// At exact open_not_after (still inside the 5m wait): cleared immediately.
			time.Sleep(time.Second)
			synctest.Wait()
			if _, ok := m.SealingKey(); ok {
				t.Fatal("published answer NOT cleared at exact open_not_after during 5-minute wait")
			}
		})
	})
}

// =============================================================================
// R02: Verification returning success after its attempt context ended
// =============================================================================

type lateSuccessListVerifier struct {
	inner custody.ListVerifier
	armed atomic.Bool
}

func (v *lateSuccessListVerifier) VerifyCustodyList(ctx context.Context, doc, bundle []byte) (time.Time, error) {
	at, err := v.inner.VerifyCustodyList(ctx, doc, bundle)
	if err == nil && v.armed.Load() {
		<-ctx.Done()
	}
	return at, err
}

// R02: A list verifier that returns success right as the 2-minute watch
// deadline expires is refused by serializedLists, preventing a post-deadline import.
func TestSuccessfulVerificationAtWatchDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		s := newMemStore()
		v := &lateSuccessListVerifier{inner: ls}

		m := newFix3Manager(t, s, l, ls, "late-verify")
		m.opts.Lists = v
		if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
			t.Fatalf("runStartAttempt = %v, want startDone", outcome)
		}
		m.fetchAndOfferLists(context.Background())
		if ok, _ := m.publishRequest(context.Background(), &m.reqOutState, false); !ok {
			t.Fatal("publishRequest failed")
		}
		req := m.reqOutState.active[0]
		obj, _ := s.get(req.name)
		rec, ans := buildPeerAnswerForRequest(t, l, ls, obj.data)
		s.plant(prefixResponses+req.id.String()+"/answer", ans, time.Now(), 0)

		time.Sleep(118 * time.Second)
		v.armed.Store(true)
		// pollResponses bounds the poll by the request's own watch, which ends
		// two seconds from here; the verifier returns its success only then.
		// The caller's context has no deadline of its own: one that ended at
		// the same instant as the watch would make it a matter of chance
		// which of the two the test saw end first.
		m.pollResponses(context.Background(), req)

		if m.now().Before(req.expiresAt) {
			t.Fatal("setup: the request's watch did not end")
		}
		if m.Keyring().Has(rec.EpochID) {
			t.Fatal("import committed at the expired request deadline after late successful verification")
		}
	})
}

type stubTokenVerifier struct {
	fn func(ctx context.Context, token []byte, audience string) (custody.PeerEvidence, error)
}

func (s stubTokenVerifier) VerifyToken(ctx context.Context, token []byte, audience string) (custody.PeerEvidence, error) {
	return s.fn(ctx, token, audience)
}

type stubListVerifier struct {
	fn func(ctx context.Context, doc, bundle []byte) (time.Time, error)
}

func (s stubListVerifier) VerifyCustodyList(ctx context.Context, doc, bundle []byte) (time.Time, error) {
	return s.fn(ctx, doc, bundle)
}

// R02: Unit tests for serializedTokens and serializedLists on their own:
//   - inner ends ctx then returns success -> wrapper returns zero value + ctx.Err;
//   - inner returns success with ctx alive -> wrapper returns success unchanged;
//   - inner returns its own error -> wrapper returns that error unchanged.
func TestSerializedVerifiersPostReturnContextCheck(t *testing.T) {
	wantEv := custody.PeerEvidence{
		ImageDigest: testDigest("v1"),
		Zone:        "us-central1-a",
		InstanceID:  "vm-1",
	}
	wantAt := time.Unix(1_800_000_000, 0)
	sentinelErr := errors.New("verifier inner failure")

	t.Run("token wrapper", func(t *testing.T) {
		t.Run("inner cancels ctx then returns success", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			w := newSerializedTokens(stubTokenVerifier{fn: func(callCtx context.Context, _ []byte, _ string) (custody.PeerEvidence, error) {
				cancel()
				<-callCtx.Done()
				return wantEv, nil
			}})
			got, err := w.VerifyToken(ctx, nil, custody.AudiencePeer)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want context.Canceled", err)
			}
			if got != (custody.PeerEvidence{}) {
				t.Fatalf("got non-zero PeerEvidence %+v after canceled context", got)
			}
		})

		t.Run("inner exceeds 30s attempt deadline then returns success", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newSerializedTokens(stubTokenVerifier{fn: func(callCtx context.Context, _ []byte, _ string) (custody.PeerEvidence, error) {
					<-callCtx.Done()
					return wantEv, nil
				}})
				got, err := w.VerifyToken(context.Background(), nil, custody.AudiencePeer)
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("err = %v, want context.DeadlineExceeded", err)
				}
				if got != (custody.PeerEvidence{}) {
					t.Fatalf("got non-zero PeerEvidence %+v after deadline", got)
				}
			})
		})

		t.Run("inner returns success with ctx alive", func(t *testing.T) {
			w := newSerializedTokens(stubTokenVerifier{fn: func(context.Context, []byte, string) (custody.PeerEvidence, error) {
				return wantEv, nil
			}})
			got, err := w.VerifyToken(context.Background(), nil, custody.AudiencePeer)
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got != wantEv {
				t.Fatalf("got %+v, want %+v", got, wantEv)
			}
		})

		t.Run("inner returns its own error unchanged", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			w := newSerializedTokens(stubTokenVerifier{fn: func(callCtx context.Context, _ []byte, _ string) (custody.PeerEvidence, error) {
				cancel()
				<-callCtx.Done()
				return custody.PeerEvidence{}, sentinelErr
			}})
			got, err := w.VerifyToken(ctx, nil, custody.AudiencePeer)
			if !errors.Is(err, sentinelErr) {
				t.Fatalf("err = %v, want %v", err, sentinelErr)
			}
			if got != (custody.PeerEvidence{}) {
				t.Fatalf("got non-zero PeerEvidence %+v on error", got)
			}
		})
	})

	t.Run("list wrapper", func(t *testing.T) {
		t.Run("inner cancels ctx then returns success", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			w := newSerializedLists(stubListVerifier{fn: func(callCtx context.Context, _, _ []byte) (time.Time, error) {
				cancel()
				<-callCtx.Done()
				return wantAt, nil
			}})
			got, err := w.VerifyCustodyList(ctx, nil, nil)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want context.Canceled", err)
			}
			if !got.IsZero() {
				t.Fatalf("got non-zero time %v after canceled context", got)
			}
		})

		t.Run("inner exceeds 30s attempt deadline then returns success", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newSerializedLists(stubListVerifier{fn: func(callCtx context.Context, _, _ []byte) (time.Time, error) {
					<-callCtx.Done()
					return wantAt, nil
				}})
				got, err := w.VerifyCustodyList(context.Background(), nil, nil)
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("err = %v, want context.DeadlineExceeded", err)
				}
				if !got.IsZero() {
					t.Fatalf("got non-zero time %v after deadline", got)
				}
			})
		})

		t.Run("inner returns success with ctx alive", func(t *testing.T) {
			w := newSerializedLists(stubListVerifier{fn: func(context.Context, []byte, []byte) (time.Time, error) {
				return wantAt, nil
			}})
			got, err := w.VerifyCustodyList(context.Background(), nil, nil)
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if !got.Equal(wantAt) {
				t.Fatalf("got %v, want %v", got, wantAt)
			}
		})

		t.Run("inner returns its own error unchanged", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			w := newSerializedLists(stubListVerifier{fn: func(callCtx context.Context, _, _ []byte) (time.Time, error) {
				cancel()
				<-callCtx.Done()
				return time.Time{}, sentinelErr
			}})
			got, err := w.VerifyCustodyList(ctx, nil, nil)
			if !errors.Is(err, sentinelErr) {
				t.Fatalf("err = %v, want %v", err, sentinelErr)
			}
			if !got.IsZero() {
				t.Fatalf("got non-zero time %v on error", got)
			}
		})
	})
}

// R02: The 30-second verification attempt deadline covers both lane wait and
// call on the list verification lane, matching the token lane.
func TestListVerificationDeadlineCoversWaitPlusCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ls := newTestListPublisher()
		ls.verifyDelay = 20 * time.Second
		ls.verifyEnteredCh = make(chan struct{}, 4)
		wrapped := newSerializedLists(ls)
		pair := ls.buildPair(time.Now().Unix(), testDigest("v1"))

		// Caller 1 enters the list lane first and holds it for 20s before succeeding.
		done1 := make(chan error, 1)
		go func() {
			_, err := wrapped.VerifyCustodyList(context.Background(), pair.Document, pair.Bundle)
			done1 <- err
		}()
		<-ls.verifyEnteredCh

		// Caller 2 starts immediately after caller 1 entered, waits 20s for the
		// lane, then has only 10s left of its 30s budget, so its 20s call times out at 30s.
		start2 := time.Now()
		var elapsed2 time.Duration
		done2 := make(chan error, 1)
		go func() {
			_, err := wrapped.VerifyCustodyList(context.Background(), pair.Document, pair.Bundle)
			elapsed2 = time.Since(start2)
			done2 <- err
		}()

		time.Sleep(35 * time.Second)
		synctest.Wait()

		if err := <-done1; err != nil {
			t.Fatalf("first list verify failed: %v", err)
		}
		if err := <-done2; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("second list verify err = %v, want DeadlineExceeded", err)
		}
		if elapsed2 != 30*time.Second {
			t.Fatalf("second list verify total wait+call elapsed = %v, want 30s", elapsed2)
		}
	})
}

type watchReadStore struct {
	*memStore
	events chan time.Duration
}

func (s watchReadStore) Read(ctx context.Context, name string, gen int64, limit int64) ([]byte, error) {
	if strings.HasPrefix(name, prefixResponses) {
		at := time.Now()
		<-ctx.Done()
		s.events <- time.Since(at)
		return nil, ctx.Err()
	}
	return s.memStore.Read(ctx, name, gen, limit)
}

// R02: An in-flight response Read is bounded by the remaining 2-minute watch deadline.
func TestInflightReadStopsAtWatchDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		inner := newMemStore()
		s := watchReadStore{memStore: inner, events: make(chan time.Duration, 20)}

		n := startNode(t, context.Background(), s, l, ls, "watch-read", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		reqNames := inner.namesWithPrefix(prefixRequests)
		if len(reqNames) == 0 {
			t.Fatal("setup: no request published")
		}
		reqID := strings.TrimSuffix(strings.TrimPrefix(reqNames[0], prefixRequests), ".json")
		inner.plant(prefixResponses+reqID+"/answer", []byte("{}"), time.Now(), 0)

		time.Sleep(121 * time.Second)
		synctest.Wait()

		var ds []time.Duration
		for len(s.events) > 0 {
			ds = append(ds, <-s.events)
		}
		if len(ds) != 6 || ds[len(ds)-1] != 8*time.Second {
			t.Fatalf("read durations %v; want five 20s attempts and a final 8s watch-limited attempt", ds)
		}
	})
}

// =============================================================================
// R03: Cleanup scheduler keeps sweep, retirement, and age pass moving
// =============================================================================

type adjustableSlowDeleteStore struct {
	*memStore
	delayNs atomic.Int64
}

func (s *adjustableSlowDeleteStore) Delete(ctx context.Context, name string, gen int64) error {
	if d := time.Duration(s.delayNs.Load()); d > 0 {
		if !waitTimer(ctx, d) {
			return ctx.Err()
		}
	}
	return s.memStore.Delete(ctx, name, gen)
}

// R03: With 15-second deletes and continuous retirement work, Keyring.Sweep
// still runs at least ten times in twelve minutes (observed directly through
// destroyed epochs from Keyring.Sweep, not an internal counter) and no two
// sweeps are more than 60s + storeCallTimeout (80s) apart.
func TestSlowRetirementKeepsSweepRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := &virtualClock{}
		inner := newMemStore()
		inner.nowFn = v.Now
		s := &adjustableSlowDeleteStore{memStore: inner}
		l := newTestLauncher()
		l.nowFn = v.Now
		ls := newTestListPublisher()
		ls.nowFn = v.Now
		digest := testDigest("v1")
		ls.publish(digest)

		var (
			sweepMu    sync.Mutex
			sweepTimes []time.Time
			recording  atomic.Bool
		)
		logs := &testLog{}
		mgr, err := New(Options{
			Store:      s,
			Mint:       l.mintFor(digest, "us-central1-a", "vm-sweep-slow"),
			SelfClaims: l.SelfClaims,
			Tokens:     l,
			Lists:      ls,
			FetchLists: ls.FetchLists,
			Now:        v.Now,
			Rand:       newTestRand("sweep-slow"),
			Logf: func(format string, args ...any) {
				line := fmt.Sprintf(format, args...)
				logs.Logf("%s", line)
				if recording.Load() && strings.HasPrefix(line, "custody.epoch_destroyed ") {
					now := v.Now()
					sweepMu.Lock()
					if len(sweepTimes) == 0 || !sweepTimes[len(sweepTimes)-1].Equal(now) {
						sweepTimes = append(sweepTimes, now)
					}
					sweepMu.Unlock()
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			mgr.Run(ctx)
		}()
		defer func() {
			cancel()
			<-done
		}()
		synctest.Wait()

		// Create 14 epochs spaced 1 minute apart so one epoch reaches
		// open_not_after each minute during our 12-minute observation window.
		for i := 0; i < 14; i++ {
			if _, err := mgr.Keyring().Create(); err != nil {
				t.Fatalf("Create epoch %d: %v", i, err)
			}
			if i < 13 {
				v.Jump(time.Minute)
			}
		}

		// Jump to 2m15s before epoch 0 expires (42d - 2m15s), refresh list, and
		// let 2m05s pass so listsLoop accepts the fresh list and cleanupLoop
		// settles on the new clock before epoch 0 expires.
		v.Jump(42*24*time.Hour - 13*time.Minute - 2*time.Minute - 15*time.Second)
		ls.publish(digest)
		time.Sleep(2*time.Minute + 5*time.Second)
		synctest.Wait()

		// Add one fresh steady-state epoch so requestsOutLoop does not trigger
		// cold-start creation during the 12-minute window.
		if _, err := mgr.Keyring().Create(); err != nil {
			t.Fatalf("Create steady epoch: %v", err)
		}

		// Enable 15s deletes and start recording Keyring.Sweep executions via
		// custody.epoch_destroyed lines.
		s.delayNs.Store(int64(15 * time.Second))
		windowStart := v.Now()
		recording.Store(true)

		for step := 0; step < 24; step++ {
			mgr.AskPeers()
			synctest.Wait()
			for _, reqName := range inner.namesWithPrefix(prefixRequests) {
				reqID := strings.TrimSuffix(strings.TrimPrefix(reqName, prefixRequests), ".json")
				for j := 0; j < 63; j++ {
					name := fmt.Sprintf("%s%s/%03d", prefixResponses, reqID, j)
					if _, ok := inner.get(name); !ok {
						inner.plant(name, []byte("{}"), v.Now(), 0)
					}
				}
			}
			time.Sleep(30 * time.Second)
			synctest.Wait()
		}
		windowEnd := v.Now()
		recording.Store(false)

		sweepMu.Lock()
		got := slices.Clone(sweepTimes)
		sweepMu.Unlock()

		if len(got) < 10 {
			t.Fatalf("observed only %d keyring sweeps in 12 minutes with continuous 15s retirement deletes, want >= 10 (times=%v)", len(got), got)
		}
		maxGap := sweepInterval + storeCallTimeout // 60s + 20s = 80s
		if firstGap := got[0].Sub(windowStart); firstGap > maxGap {
			t.Fatalf("gap to first sweep = %v, want <= %v", firstGap, maxGap)
		}
		for i := 1; i < len(got); i++ {
			if gap := got[i].Sub(got[i-1]); gap > maxGap {
				t.Fatalf("gap between sweeps %d and %d = %v, want <= %v (times=%v)", i-1, i, gap, maxGap, got)
			}
		}
		if tailGap := windowEnd.Sub(got[len(got)-1]); tailGap > maxGap {
			t.Fatalf("gap from last sweep to window end = %v, want <= %v", tailGap, maxGap)
		}
	})
}

// R03: Under continuous 15-second retirement deletes, a two-hour-old object
// under prefixLocks is deleted within a bounded time derived from alternation
// and delete duration, while retirement deletes continue to make progress:
//   - Wait for next sweep to start an age pass: <= sweepInterval (60s) + deleteDelay (15s) = 75s.
//   - Worst-case age pass when locks/ is the 3rd prefix: 3 instant List calls
//     alternating with 3 retirement Deletes (3 * 15s = 45s), plus 1 age Delete
//     of the old lock (15s) = 60s.
//   - Derived upper bound: 75s + 60s = 135s (2m15s).
func TestSlowRetirementStillDeletesOldLockWithinBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		inner := newMemStore()
		s := slowDeleteStore{memStore: inner, delay: 15 * time.Second}

		n := startNode(t, context.Background(), s, l, ls, "slow-old-lock", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatal(err)
		}

		feedRetirements := func(steps int) {
			for step := 0; step < steps; step++ {
				n.mgr.AskPeers()
				synctest.Wait()
				for _, reqName := range inner.namesWithPrefix(prefixRequests) {
					reqID := strings.TrimSuffix(strings.TrimPrefix(reqName, prefixRequests), ".json")
					for j := 0; j < 63; j++ {
						name := fmt.Sprintf("%s%s/%03d", prefixResponses, reqID, j)
						if _, ok := inner.get(name); !ok {
							inner.plant(name, []byte("{}"), time.Now(), 0)
						}
					}
				}
				time.Sleep(30 * time.Second)
				synctest.Wait()
			}
		}

		// Run 2m30s first so requests have retired and slow retirement deletes
		// are actively draining a deep queue.
		feedRetirements(5)

		countRetireDeletes := func() int {
			inner.mu.Lock()
			defer inner.mu.Unlock()
			c := 0
			for _, d := range inner.deleteCalls {
				if !strings.HasPrefix(d.Name, prefixLocks) {
					c++
				}
			}
			return c
		}

		retireBefore := countRetireDeletes()
		if retireBefore == 0 {
			t.Fatal("setup: expected retirement deletes to be running before planting old lock")
		}

		// Plant a 2-hour-old lock object while slow retirements keep arriving.
		oldLock := prefixLocks + "two-hours-old.json"
		inner.plant(oldLock, []byte("{}"), time.Now().Add(-2*time.Hour), 0)

		// Derived bound: 75s (max sweep wait) + 60s (3 alternating retire deletes + 1 age delete) = 135s.
		const derivedBound = 135 * time.Second
		// Advance in 30s steps up to 120s (continuing to feed retirements), then 15s more = 135s.
		feedRetirements(4)
		time.Sleep(derivedBound - 4*30*time.Second)
		synctest.Wait()

		if _, exists := inner.get(oldLock); exists {
			t.Fatalf("2-hour-old lock object %s survived derived %v bound under slow retirement deletes", oldLock, derivedBound)
		}
		retireAfter := countRetireDeletes()
		if retireAfter <= retireBefore {
			t.Fatalf("retirement deletes stopped making progress: before=%d after=%d", retireBefore, retireAfter)
		}
	})
}

// R03: Fast continuous retirement deletes still leave budget for age cleanup.
func TestFastRetirementLeavesAgeCleanupBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		s := newMemStore()

		n := startNode(t, context.Background(), s, l, ls, "age-budget", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		oldName := prefixLocks + "unrelated-old"
		for step := 0; step < 24; step++ {
			if step == 5 {
				s.plant(oldName, []byte("{}"), time.Now().Add(-2*time.Hour), 0)
			}
			n.mgr.AskPeers()
			synctest.Wait()
			for _, reqName := range s.namesWithPrefix(prefixRequests) {
				reqID := strings.TrimSuffix(strings.TrimPrefix(reqName, prefixRequests), ".json")
				for j := 0; j < 63; j++ {
					name := fmt.Sprintf("%s%s/%03d", prefixResponses, reqID, j)
					if _, ok := s.get(name); !ok {
						s.plant(name, []byte("{}"), time.Now(), 0)
					}
				}
			}
			time.Sleep(30 * time.Second)
			synctest.Wait()
		}
		if _, ok := s.get(oldName); ok {
			t.Fatal("old lock object survived 9.5 minutes of cleanup under fast retirement load")
		}
	})
}

type cleanupOrderStore struct {
	*memStore
	deleteDelay time.Duration

	orderMu sync.Mutex
	order   []string
}

func (s *cleanupOrderStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]ObjectInfo, error) {
	s.orderMu.Lock()
	s.order = append(s.order, "age")
	s.orderMu.Unlock()
	return s.memStore.List(ctx, prefix, startAfter, limit)
}

func (s *cleanupOrderStore) Delete(ctx context.Context, name string, gen int64) error {
	kind := "age"
	if strings.Contains(name, "/retire-") {
		kind = "retire"
	}
	s.orderMu.Lock()
	s.order = append(s.order, kind)
	s.orderMu.Unlock()
	if s.deleteDelay > 0 {
		if !waitTimer(ctx, s.deleteDelay) {
			return ctx.Err()
		}
	}
	return s.memStore.Delete(ctx, name, gen)
}

// R03: When both retirement deletes and age-pass steps have work available,
// cleanupLoop strictly alternates one of each and never runs either twice in a row.
func TestCleanupAlternatesRetirementAndAgePass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inner := newMemStore()
		recStore := &cleanupOrderStore{memStore: inner, deleteDelay: 2 * time.Second}
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))

		m := newFix3Manager(t, recStore, l, ls, "cleanup-alt")
		if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
			t.Fatalf("runStartAttempt = %v, want startDone", outcome)
		}

		// Plant 5 two-hour-old objects under each of the 3 prefixes (3 Lists + 15 Deletes = 18 age steps).
		oldAt := time.Now().Add(-2 * time.Hour)
		for i := 0; i < 5; i++ {
			inner.plant(fmt.Sprintf("%sold-%02d.json", prefixRequests, i), []byte("{}"), oldAt, 0)
			inner.plant(fmt.Sprintf("%sold/%02d.json", prefixResponses, i), []byte("{}"), oldAt, 0)
			inner.plant(fmt.Sprintf("%sold-%02d.json", prefixLocks, i), []byte("{}"), oldAt, 0)
		}

		// Plant 40 fresh retirement objects to enqueue just before the 1m sweep.
		var retItems []pendingDelete
		for i := 0; i < 40; i++ {
			name := fmt.Sprintf("%sretire-%02d.json", prefixResponses, i)
			gen := inner.plant(name, []byte("{}"), time.Now(), 0)
			retItems = append(retItems, pendingDelete{name: name, generation: gen, op: "delete_response"})
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			m.cleanupLoop(ctx)
		}()
		defer func() {
			cancel()
			<-done
		}()

		// Enqueue all 40 retirement deletes at t=59s: delete #0 runs 59s..61s,
		// then at t=61s sweep starts the age pass while 39 retirement deletes remain.
		time.Sleep(59 * time.Second)
		synctest.Wait()
		m.enqueueDeletes(retItems)

		// Advance 90s: all 18 age-pass steps complete while retirement still has work left.
		time.Sleep(90 * time.Second)
		synctest.Wait()

		cancel()
		<-done

		recStore.orderMu.Lock()
		seq := slices.Clone(recStore.order)
		recStore.orderMu.Unlock()

		// Locate the overlap window starting at the first "age" step (t=61s) and
		// ending at the 18th "age" step (while retirement still has >20 items left).
		firstAge := slices.Index(seq, "age")
		if firstAge < 0 {
			t.Fatalf("no age-pass store calls recorded; seq=%v", seq)
		}
		ageCount := 0
		retireCount := 0
		lastAgeIdx := -1
		for i := firstAge; i < len(seq); i++ {
			if seq[i] == "age" {
				ageCount++
				if ageCount == 18 {
					lastAgeIdx = i
					break
				}
			} else {
				retireCount++
			}
		}
		if lastAgeIdx < 0 {
			t.Fatalf("age pass did not complete 18 steps (saw %d); seq=%v", ageCount, seq)
		}
		if retireCount < 17 {
			t.Fatalf("expected >= 17 alternating retirement deletes during 18 age steps, got %d; seq=%v", retireCount, seq[firstAge:lastAgeIdx+1])
		}
		overlap := seq[firstAge : lastAgeIdx+1]
		for i := 1; i < len(overlap); i++ {
			if overlap[i] == overlap[i-1] {
				t.Fatalf("cleanupLoop ran %q twice in a row at index %d while both duties had work: %v", overlap[i], i, overlap)
			}
		}
	})
}
