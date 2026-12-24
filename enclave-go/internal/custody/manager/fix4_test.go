package manager

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// lastingSignPermit is a caller's permit that lasts through the tests here:
// a signature they ask for is refused by the epoch's own end, not by the
// caller's.
var lastingSignPermit = custody.Permit{
	CustodyEnd: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC),
	Running:    func() time.Duration { return 0 },
	RunningEnd: 1,
}

// =============================================================================
// R05: No frozen clock fallback; clock panics stop the operation without
// leaving any core lock held or authorizing on an old reading.
// =============================================================================

func catchPanic(fn func()) (panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	fn()
	return false
}

// R05: With the clock failing from one second before the accepted list expires,
// no response object is written at or after expiry, and restoring the clock
// completes promptly without any held custody lock.
func TestClockFailureAtListExpiryRefusesExport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		pair := ls.publish(testDigest("v1"))
		parsed, err := custody.ParseCustodyList(pair.Document)
		if err != nil {
			t.Fatal(err)
		}

		store := newMemStore()
		m := newFix3Manager(t, store, l, ls, "expiry-donor")
		var broken, armed atomic.Bool
		m.opts.Now = func() time.Time {
			if broken.Load() {
				panic("clock fault")
			}
			return time.Now()
		}
		m.opts.Tokens = stubTokenVerifier{fn: func(ctx context.Context, tok []byte, aud string) (custody.PeerEvidence, error) {
			ev, verifyErr := l.VerifyToken(ctx, tok, aud)
			if armed.Load() {
				time.Sleep(2 * time.Second)
				broken.Store(true)
			}
			return ev, verifyErr
		}}

		if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
			t.Fatalf("runStartAttempt = %v, want startDone", outcome)
		}
		m.fetchAndOfferLists(context.Background())
		if _, err := m.Keyring().Create(); err != nil {
			t.Fatal(err)
		}

		// Advance to one second before the accepted list expires.
		time.Sleep(time.Until(time.Unix(parsed.ExpiresAt(), 0).Add(-time.Second)))

		peer := newFix3Manager(t, newMemStore(), l, ls, "expiry-requester")
		if outcome := peer.runStartAttempt(context.Background()); outcome != startDone {
			t.Fatalf("peer runStartAttempt = %v, want startDone", outcome)
		}
		peer.fetchAndOfferLists(context.Background())
		req, id, err := peer.handoff.BuildRequest(peer.getPeerToken())
		if err != nil {
			t.Fatal(err)
		}

		own, err := m.opts.Mint(context.Background(), custody.AudiencePeer, m.identity.Binding())
		if err != nil {
			t.Fatal(err)
		}
		m.setPeerToken(own)
		store.plant(prefixRequests+id.String()+".json", req, time.Now(), 0)

		armed.Store(true)
		panicked := catchPanic(func() {
			m.pollIncomingRequests(context.Background())
		})
		if !panicked {
			t.Fatal("pollIncomingRequests did not propagate clock panic")
		}
		if names := store.namesWithPrefix(prefixResponses); len(names) > 0 {
			t.Fatalf("manager wrote %d response(s) %v after accepted list expiry while clock panicked",
				len(names), time.Since(time.Unix(parsed.ExpiresAt(), 0)))
		}

		// Restore the clock (now 1s past expiry): no custody lock was left held
		// and re-polling still refuses to export under the expired list.
		armed.Store(false)
		broken.Store(false)
		m.pollIncomingRequests(context.Background())
		if names := store.namesWithPrefix(prefixResponses); len(names) > 0 {
			t.Fatalf("manager wrote %d response(s) after expiry once clock recovered", len(names))
		}
	})
}

// R05: With the clock failing for 43 days, an expired epoch does not sign, no
// epoch is created under the expired list, and another manager does not adopt
// the expired list as its first; once the clock recovers, no lock was left held
// and every expired operation is refused.
func TestFrozenClockRejectsExpiredOperations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		pair := ls.publish(testDigest("v1"))
		m := newFix3Manager(t, newMemStore(), l, ls, "frozen-holder")
		var broken atomic.Bool
		sharedNow := func() time.Time {
			if broken.Load() {
				panic("clock fault")
			}
			return time.Now()
		}
		m.opts.Now = sharedNow
		if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
			t.Fatalf("runStartAttempt = %v, want startDone", outcome)
		}
		m.fetchAndOfferLists(context.Background())
		rec, err := m.Keyring().Create()
		if err != nil {
			t.Fatal(err)
		}

		// A second manager has no accepted list and only the initial good reading.
		other := newFix3Manager(t, newMemStore(), l, ls, "frozen-other")
		other.opts.Now = sharedNow
		if outcome := other.runStartAttempt(context.Background()); outcome != startDone {
			t.Fatalf("other runStartAttempt = %v, want startDone", outcome)
		}

		broken.Store(true)
		time.Sleep(43 * 24 * time.Hour)

		var sig []byte
		var signErr error
		signPanicked := catchPanic(func() {
			sig, signErr = m.Keyring().Sign(rec.EpochID, lastingSignPermit, []byte("expired key"))
		})
		if !signPanicked && signErr == nil {
			t.Error("expired epoch signed after 43 days while clock failed")
		}
		if len(sig) != 0 {
			t.Error("expired epoch returned signature bytes while clock failed")
		}

		var created custody.EpochRecord
		var createErr error
		createPanicked := catchPanic(func() {
			created, createErr = m.Keyring().Create()
		})
		if !createPanicked && createErr == nil {
			t.Error("new epoch created under expired custody list while clock failed")
		}
		if created != (custody.EpochRecord{}) {
			t.Errorf("unexpected created epoch while clock failed: %+v", created)
		}

		var adopted bool
		var offerErr error
		offerPanicked := catchPanic(func() {
			adopted, offerErr = other.lists.Offer(context.Background(), pair.Document, pair.Bundle)
		})
		if !offerPanicked && (offerErr == nil || adopted) {
			t.Errorf("expired list accepted while clock failed: adopted=%v err=%v", adopted, offerErr)
		}
		if adopted {
			t.Error("expired list was adopted while clock failed")
		}

		// Restore the clock: no custody lock was left held and all three fail
		// cleanly on expiry.
		broken.Store(false)
		if _, err := m.Keyring().Sign(rec.EpochID, lastingSignPermit, []byte("expired key")); err == nil {
			t.Error("expired epoch signed after clock recovered")
		}
		if _, err := m.Keyring().Create(); err == nil {
			t.Error("new epoch created under expired list after clock recovered")
		}
		if adopted, err := other.lists.Offer(context.Background(), pair.Document, pair.Bundle); err == nil || adopted {
			t.Errorf("expired list adopted after clock recovered: adopted=%v err=%v", adopted, err)
		}
	})
}

// =============================================================================
// R01: Completed document mints survive loop panic restarts and, with the
// repeat already used, never evade the five-minute launcher budget.
// =============================================================================

// R01: Both when a clock panic strikes after result receipt and when it strikes
// while the mint worker is in flight, the restarted loop remembers the
// completed mint and starts no second document mint sooner than five minutes.
func TestSuccessfulMintBudgetSurvivesClockPanic(t *testing.T) {
	for _, where := range []string{"result", "inflight"} {
		where := where
		t.Run(where, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newTestLauncher()
				ls := newTestListPublisher()
				ls.publish(testDigest("v1"))
				m := newFix3Manager(t, newMemStore(), l, ls, "r01-"+where)
				if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
					t.Fatalf("runStartAttempt = %v, want startDone", outcome)
				}
				m.fetchAndOfferLists(context.Background())
				if _, err := m.Keyring().Create(); err != nil {
					t.Fatal(err)
				}

				originalNow := m.now
				var trip atomic.Bool
				var calls atomic.Int32
				m.now = func() time.Time {
					if trip.Swap(false) {
						panic("one clock fault")
					}
					return originalNow()
				}
				base := m.opts.Mint
				m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
					n := calls.Add(1)
					if n == 1 && where == "inflight" {
						trip.Store(true)
						<-ctx.Done()
						return base(context.Background(), aud, b)
					}
					tok, err := base(ctx, aud, b)
					if n == 1 {
						trip.Store(true)
					}
					return tok, err
				}

				ctx, cancel := context.WithCancel(context.Background())
				m.wg.Add(1)
				go m.runLoop(ctx, "tokens", m.tokensLoop)
				defer func() {
					cancel()
					m.wg.Wait()
				}()

				synctest.Wait()
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if n := calls.Load(); n != 1 {
					t.Fatalf("%d successful mints within two minutes after %s clock panic; want 1", n, where)
				}

				// Mutate document content to force wantMint=true and confirm no
				// second mint starts sooner than 5 minutes after the first.
				if _, err := m.Keyring().Create(); err != nil {
					t.Fatal(err)
				}
				m.wakeDoc()
				time.Sleep(2*time.Minute + 59*time.Second) // total 4m59s since t=0
				synctest.Wait()
				if n := calls.Load(); n != 1 {
					t.Fatalf("%d mints within 4m59s after %s clock panic; want 1", n, where)
				}
			})
		})
	}
}

// R01: A document mint that finishes while tokensLoop is in its one-minute
// panic restart pause is applied by the restarted loop and, when its content
// still matches the keyring and the token is young enough, published without
// starting a second mint.
func TestMintCompletedDuringRestartPauseAppliedAndPublished(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		m := newFix3Manager(t, newMemStore(), l, ls, "r01-pause-complete")
		if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
			t.Fatalf("runStartAttempt = %v, want startDone", outcome)
		}
		m.fetchAndOfferLists(context.Background())
		if _, err := m.Keyring().Create(); err != nil {
			t.Fatal(err)
		}

		originalNow := m.now
		var trip atomic.Bool
		var calls atomic.Int32
		mintStarted := make(chan struct{}, 1)
		releaseMint := make(chan struct{})
		mintFinished := make(chan struct{}, 1)

		m.now = func() time.Time {
			if trip.Swap(false) {
				panic("single clock fault while mint runs")
			}
			return originalNow()
		}
		base := m.opts.Mint
		m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
			if aud == custody.AudienceSealingKey && calls.Add(1) == 1 {
				mintStarted <- struct{}{}
				<-releaseMint
				tok, err := base(ctx, aud, b)
				mintFinished <- struct{}{}
				return tok, err
			}
			return base(ctx, aud, b)
		}

		ctx, cancel := context.WithCancel(context.Background())
		m.wg.Add(1)
		go m.runLoop(ctx, "tokens", m.tokensLoop)
		defer func() {
			cancel()
			m.wg.Wait()
		}()

		<-mintStarted
		synctest.Wait()

		// Trigger a clock panic in tokensLoop while the worker is still running.
		trip.Store(true)
		m.wakeDoc()
		synctest.Wait()

		// Advance 20 seconds into the 1-minute restart pause, then let the
		// worker complete while tokensLoop is paused.
		time.Sleep(20 * time.Second)
		close(releaseMint)
		<-mintFinished
		synctest.Wait()

		// Still in the restart pause: nothing published yet.
		if _, ok := m.SealingKey(); ok {
			t.Fatal("answer published while tokensLoop was still in restart pause")
		}

		// Finish the 1-minute restart pause (40s remaining): the restarted loop
		// applies the completed result and publishes it with no second mint.
		time.Sleep(40 * time.Second)
		synctest.Wait()
		body, ok := m.SealingKey()
		if !ok {
			t.Fatal("restarted loop did not publish result completed during restart pause")
		}
		verifySealingKeyEnvelope(t, l, []byte(body))
		if n := calls.Load(); n != 1 {
			t.Fatalf("document mint calls = %d, want 1", n)
		}
	})

	t.Run("content changed during pause drops result yet preserves five-minute budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			m := newFix3Manager(t, newMemStore(), l, ls, "r01-pause-stale")
			m.tokensState.docRepeated = true // the repeat that does not count was used before
			if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
				t.Fatalf("runStartAttempt = %v, want startDone", outcome)
			}
			m.fetchAndOfferLists(context.Background())
			if _, err := m.Keyring().Create(); err != nil {
				t.Fatal(err)
			}

			originalNow := m.now
			var trip atomic.Bool
			var calls atomic.Int32
			mintStarted := make(chan struct{}, 1)
			releaseMint := make(chan struct{})
			mintFinished := make(chan struct{}, 1)

			m.now = func() time.Time {
				if trip.Swap(false) {
					panic("single clock fault while mint runs")
				}
				return originalNow()
			}
			base := m.opts.Mint
			m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
				if aud == custody.AudienceSealingKey && calls.Add(1) == 1 {
					mintStarted <- struct{}{}
					<-releaseMint
					tok, err := base(ctx, aud, b)
					mintFinished <- struct{}{}
					return tok, err
				}
				return base(ctx, aud, b)
			}

			ctx, cancel := context.WithCancel(context.Background())
			m.wg.Add(1)
			go m.runLoop(ctx, "tokens", m.tokensLoop)
			defer func() {
				cancel()
				m.wg.Wait()
			}()

			<-mintStarted
			synctest.Wait()

			// Panic tokensLoop into its 1-minute restart pause.
			trip.Store(true)
			m.wakeDoc()
			synctest.Wait()

			// Complete worker during pause, then change keyring content before restart.
			time.Sleep(20 * time.Second)
			close(releaseMint)
			<-mintFinished
			if _, err := m.Keyring().Create(); err != nil {
				t.Fatal(err)
			}

			// Restart at t=1m: stale result must NOT be published and must charge
			// the 5-minute budget from t=1m (so next mint is at t=6m).
			time.Sleep(40 * time.Second)
			synctest.Wait()
			if _, ok := m.SealingKey(); ok {
				t.Fatal("stale result completed during restart pause was published")
			}
			if n := calls.Load(); n != 1 {
				t.Fatalf("document mint calls at restart = %d, want 1", n)
			}

			// 4m59s after restart: still no second mint.
			time.Sleep(4*time.Minute + 59*time.Second)
			synctest.Wait()
			if n := calls.Load(); n != 1 {
				t.Fatalf("second mint started early at 4m59s after restart: calls=%d", n)
			}

			// At 5m00s after restart: second mint runs and publishes.
			time.Sleep(time.Second)
			synctest.Wait()
			if n := calls.Load(); n != 2 {
				t.Fatalf("second mint did not start at 5m00s after restart: calls=%d", n)
			}
			if _, ok := m.SealingKey(); !ok {
				t.Fatal("fresh mint at 5m00s did not publish")
			}
		})
	})

	t.Run("panic inside BuildDocument while applying result re-applies cleanly on restart", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			m := newFix3Manager(t, newMemStore(), l, ls, "r01-reapply")
			var tripCore atomic.Bool
			m.opts.Now = func() time.Time {
				if tripCore.Swap(false) {
					panic("clock fault inside BuildDocument")
				}
				return time.Now()
			}
			if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
				t.Fatalf("runStartAttempt = %v, want startDone", outcome)
			}
			m.fetchAndOfferLists(context.Background())
			if _, err := m.Keyring().Create(); err != nil {
				t.Fatal(err)
			}

			var calls atomic.Int32
			base := m.opts.Mint
			m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
				if aud == custody.AudienceSealingKey {
					calls.Add(1)
					tok, err := base(ctx, aud, b)
					// Skip the first m.now() read (pending.endAt) so the panic lands
					// inside custody.BuildDocument during applyPendingResult.
					return tok, err
				}
				return base(ctx, aud, b)
			}
			// Intercept m.now to arm tripCore right after pending.endAt is read
			// on the first document result application.
			origNow := m.now
			var armedOnce atomic.Bool
			m.now = func() time.Time {
				tNow := origNow()
				if m.tokensState.pendingResult != nil && !armedOnce.Swap(true) {
					tripCore.Store(true)
				}
				return tNow
			}

			ctx, cancel := context.WithCancel(context.Background())
			m.wg.Add(1)
			go m.runLoop(ctx, "tokens", m.tokensLoop)
			defer func() {
				cancel()
				m.wg.Wait()
			}()

			synctest.Wait()
			// During restart pause: nothing published yet and pendingResult retained.
			if _, ok := m.SealingKey(); ok {
				t.Fatal("answer published while in restart pause after BuildDocument panic")
			}

			// After 1-minute restart pause: pendingResult is re-applied and published
			// without starting a second mint.
			time.Sleep(time.Minute)
			synctest.Wait()
			body, ok := m.SealingKey()
			if !ok {
				t.Fatal("re-applied pending result was not published after restart")
			}
			verifySealingKeyEnvelope(t, l, []byte(body))
			if n := calls.Load(); n != 1 {
				t.Fatalf("document mint calls = %d, want 1", n)
			}
		})
	})
}

// R01: Canceling Run's context while tokensLoop is in its panic restart pause
// with a worker still running cancels the worker and holds Run until the
// worker's done channel closes.
func TestCancelDuringRestartPauseJoinsActiveWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		m := newFix3Manager(t, newMemStore(), l, ls, "r01-cancel-during-pause")
		if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
			t.Fatalf("runStartAttempt = %v, want startDone", outcome)
		}
		m.fetchAndOfferLists(context.Background())
		if _, err := m.Keyring().Create(); err != nil {
			t.Fatal(err)
		}

		originalNow := m.now
		var trip atomic.Bool
		mintStarted := make(chan struct{}, 1)
		releaseMint := make(chan struct{})
		var mintCtxCanceled atomic.Bool

		m.now = func() time.Time {
			if trip.Swap(false) {
				panic("single clock fault while worker runs")
			}
			return originalNow()
		}
		base := m.opts.Mint
		m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
			if aud == custody.AudienceSealingKey {
				mintStarted <- struct{}{}
				<-releaseMint
				mintCtxCanceled.Store(ctx.Err() != nil)
				return base(context.Background(), aud, b)
			}
			return base(ctx, aud, b)
		}

		ctx, cancel := context.WithCancel(context.Background())
		loopDone := make(chan struct{})
		m.wg.Add(1)
		go func() {
			defer close(loopDone)
			m.runLoop(ctx, "tokens", m.tokensLoop)
		}()

		<-mintStarted
		synctest.Wait()

		// Panic tokensLoop into its 1-minute restart pause without canceling the worker.
		trip.Store(true)
		m.wakeDoc()
		synctest.Wait()

		// Cancel Run's context during the restart pause: loop must NOT return
		// until the worker finishes, and the worker's context must be canceled.
		time.Sleep(10 * time.Second)
		cancel()
		synctest.Wait()
		select {
		case <-loopDone:
			t.Fatal("tokens supervisor returned during restart pause before active worker exited")
		default:
		}

		close(releaseMint)
		<-loopDone
		if !mintCtxCanceled.Load() {
			t.Fatal("worker context was not canceled on Run cancellation during restart pause")
		}
		if _, ok := m.SealingKey(); ok {
			t.Fatal("answer remained published after cancellation during restart pause")
		}
	})
}

// =============================================================================
// R06: Every abnormal or shutdown exit of tokensLoop clears the published
// answer immediately so nothing stays published during a restart pause.
// =============================================================================

// R06: A panic immediately before the 55-minute token withdrawal deadline or
// immediately before the last epoch's expiry clears the published answer at
// the instant of the panic and keeps SealingKey empty until a restarted loop
// publishes again.
func TestPanicRestartWithdrawsExpiredAnswer(t *testing.T) {
	t.Run("55-minute withdrawal boundary", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			m := newFix3Manager(t, newMemStore(), l, ls, "r06-55m")
			if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
				t.Fatalf("runStartAttempt = %v, want startDone", outcome)
			}
			m.fetchAndOfferLists(context.Background())
			if _, err := m.Keyring().Create(); err != nil {
				t.Fatal(err)
			}

			var trip atomic.Bool
			baseNow := m.now
			m.now = func() time.Time {
				if trip.Swap(false) {
					panic("single clock fault")
				}
				return baseNow()
			}

			ctx, cancel := context.WithCancel(context.Background())
			m.wg.Add(1)
			go m.runLoop(ctx, "tokens", m.tokensLoop)
			defer func() {
				cancel()
				m.wg.Wait()
			}()

			synctest.Wait()
			if _, ok := m.SealingKey(); !ok {
				t.Fatal("initial publication missing")
			}
			first := m.tokensState.docIssuedAt

			// Prevent subsequent document mints so the initial answer ages to 54m59s.
			l.mu.Lock()
			l.failDocMint = true
			l.mu.Unlock()

			time.Sleep(time.Until(first.Add(54*time.Minute + 59*time.Second)))
			synctest.Wait()
			if _, ok := m.SealingKey(); !ok {
				t.Fatal("answer cleared before 54m59s panic")
			}

			trip.Store(true)
			m.wakeDoc()
			synctest.Wait()
			// From the instant of the panic, SealingKey must give nothing.
			if _, ok := m.SealingKey(); ok {
				t.Fatal("answer stayed published at the instant of panic")
			}

			time.Sleep(2 * time.Second)
			synctest.Wait()
			if _, ok := m.SealingKey(); ok {
				t.Fatal("answer still published at age 55m01s during one-minute panic restart delay")
			}

			// Still nothing at 55m58s (just before the 1-minute restart completes).
			time.Sleep(57 * time.Second)
			synctest.Wait()
			if _, ok := m.SealingKey(); ok {
				t.Fatal("answer appeared before restart completed")
			}

			// Re-enable minting and let the restarted loop publish a fresh answer.
			l.mu.Lock()
			l.failDocMint = false
			l.mu.Unlock()
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if _, ok := m.SealingKey(); !ok {
				t.Fatal("restarted loop did not publish a fresh answer once minting recovered")
			}
		})
	})

	t.Run("last epoch expiry boundary", func(t *testing.T) {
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

			m := newFix3Manager(t, s, l, ls, "r06-epoch-expiry")
			m.opts.Now = v.Now
			if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
				t.Fatalf("runStartAttempt = %v, want startDone", outcome)
			}
			m.fetchAndOfferLists(context.Background())

			rec, err := m.Keyring().Create()
			if err != nil {
				t.Fatal(err)
			}

			// Jump to 10 seconds before the last epoch expires and publish a fresh list.
			openAt := time.Unix(rec.OpenNotAfter, 0)
			v.Jump(openAt.Sub(v.Now()) - 10*time.Second)
			ls.publish(digest)
			m.fetchAndOfferLists(context.Background())

			var trip atomic.Bool
			baseNow := m.now
			m.now = func() time.Time {
				if trip.Swap(false) {
					panic("single clock fault before last epoch expiry")
				}
				return baseNow()
			}

			ctx, cancel := context.WithCancel(context.Background())
			m.wg.Add(1)
			go m.runLoop(ctx, "tokens", m.tokensLoop)
			defer func() {
				cancel()
				m.wg.Wait()
			}()

			synctest.Wait()
			if _, ok := m.SealingKey(); !ok {
				t.Fatal("setup: open_only answer not published 10s before expiry")
			}

			// Advance to 1s before open_not_after, then trigger a clock panic.
			time.Sleep(9 * time.Second)
			synctest.Wait()
			if _, ok := m.SealingKey(); !ok {
				t.Fatal("setup: answer cleared before panic at open_not_after - 1s")
			}

			trip.Store(true)
			m.wakeDoc()
			synctest.Wait()
			if _, ok := m.SealingKey(); ok {
				t.Fatal("answer stayed published at the instant of panic before last epoch expiry")
			}

			// Cross open_not_after during the 1-minute restart pause.
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if _, ok := m.SealingKey(); ok {
				t.Fatal("answer still published after last epoch expiry during panic restart delay")
			}

			// Finish restart pause: keyring is now empty, so SealingKey stays empty.
			time.Sleep(60 * time.Second)
			synctest.Wait()
			if _, ok := m.SealingKey(); ok {
				t.Fatal("answer published after restart with no remaining epoch")
			}
		})
	})
}

// =============================================================================
// R07: An empty keyring does not erase a failed mint's backoff or retry floor,
// and a past retry time while empty does not cause a tight wake loop.
// =============================================================================

// R07: A failed document mint just before the last epoch expires retains its
// backoff and retry floor when a replacement epoch arrives, and a past retry
// time while the keyring stays empty does not spin the loop.
func TestFailedMintBackoffSurvivesEmptyKeyring(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := &virtualClock{}
		l := newTestLauncher()
		l.nowFn = v.Now
		ls := newTestListPublisher()
		ls.nowFn = v.Now
		ls.publish(testDigest("v1"))
		m := newFix3Manager(t, newMemStore(), l, ls, "r07-empty-backoff")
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

		base := m.opts.Mint
		var calls atomic.Int32
		m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
			if aud == custody.AudienceSealingKey && calls.Add(1) == 1 {
				return nil, context.DeadlineExceeded
			}
			return base(ctx, aud, b)
		}

		ctx, cancel := context.WithCancel(context.Background())
		m.wg.Add(1)
		go m.runLoop(ctx, "tokens", m.tokensLoop)
		defer func() {
			cancel()
			m.wg.Wait()
		}()

		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatalf("first failed doc mint missing: calls=%d", calls.Load())
		}

		// Last epoch expires at +1s; create replacement epoch at +2s.
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if _, err := m.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		m.wakeDoc()
		synctest.Wait()
		if n := calls.Load(); n != 1 {
			t.Fatalf("%d document attempts within 2s of failure after last-epoch expiry and replacement; want 1", n)
		}

		// Still only 1 attempt at 4s after failure.
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if n := calls.Load(); n != 1 {
			t.Fatalf("%d document attempts within 4s of failure; want 1", n)
		}

		// At 5s after failure: retry runs and publishes.
		time.Sleep(time.Second)
		synctest.Wait()
		if n := calls.Load(); n != 2 {
			t.Fatalf("document attempts at 5s = %d, want 2", n)
		}
		if _, ok := m.SealingKey(); !ok {
			t.Fatal("replacement epoch not published after backoff elapsed")
		}
	})

	t.Run("past retry deadline while keyring stays empty does not spin", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := &virtualClock{}
			l := newTestLauncher()
			l.nowFn = v.Now
			ls := newTestListPublisher()
			ls.nowFn = v.Now
			ls.publish(testDigest("v1"))
			m := newFix3Manager(t, newMemStore(), l, ls, "r07-no-spin")
			var nowReads atomic.Int64
			m.opts.Now = func() time.Time {
				nowReads.Add(1)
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
			v.Jump(time.Unix(rec.OpenNotAfter, 0).Sub(v.Now()) - time.Second)
			ls.publish(testDigest("v1"))
			m.fetchAndOfferLists(context.Background())

			base := m.opts.Mint
			m.opts.Mint = func(ctx context.Context, aud string, b [32]byte) ([]byte, error) {
				if aud == custody.AudienceSealingKey {
					return nil, errors.New("temporary failure")
				}
				return base(ctx, aud, b)
			}

			ctx, cancel := context.WithCancel(context.Background())
			m.wg.Add(1)
			go m.runLoop(ctx, "tokens", m.tokensLoop)
			defer func() {
				cancel()
				m.wg.Wait()
			}()

			synctest.Wait()
			// Move past both epoch expiry (+1s) and retry deadline (+5s), then
			// stay empty for 45 seconds (3 docCheckInterval ticks).
			time.Sleep(6 * time.Second)
			synctest.Wait()
			readsBefore := nowReads.Load()
			time.Sleep(45 * time.Second)
			synctest.Wait()
			delta := nowReads.Load() - readsBefore
			// At 15s check cadence (~4 reads per iteration), 45s takes ~12 reads.
			if delta > 40 {
				t.Fatalf("tokensLoop spun with past docRetryAfter while empty: %d clock reads in 45s", delta)
			}
		})
	})
}
