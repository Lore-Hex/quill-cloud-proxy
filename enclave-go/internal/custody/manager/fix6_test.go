package manager

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// =============================================================================
// R08: Installation decides token age and live-epoch deadline at one clock
// reading. If either fails, nothing is installed, any published answer is
// cleared before the next loop pass, the result is dropped, and the mint
// still counts against the five-minute launcher budget.
// =============================================================================

// TestExpiryBetweenSnapshotAndInstall adapts the round-four probe: the last
// epoch expires between BuildDocument's snapshot read and the installation
// clock read inside applyPendingResult. The published answer is observed
// between the installation step and the loop's next withdrawal pass, and must
// be absent.
func TestExpiryBetweenSnapshotAndInstall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := &virtualClock{}
		l := newTestLauncher()
		l.nowFn = v.Now
		ls := newTestListPublisher()
		ls.nowFn = v.Now
		digest := testDigest("v1")
		ls.publish(digest)

		m := newFix3Manager(t, newMemStore(), l, ls, "r08-snapshot-to-install")

		var (
			expiry              time.Time
			watching            atomic.Bool
			readsAfterRelease   atomic.Int32
			crossed             atomic.Bool
			observedBetweenPass atomic.Bool
			observedExpired     atomic.Bool
		)
		// Share Options.Now between core and manager. Once the mint worker is
		// released while tokensLoop is waiting on resCh:
		//   read 1: pending.endAt = m.now()
		//   read 2: custody.BuildDocument inside applyPendingResult (at expiry-1s)
		//   read 3: installNow := m.now() inside applyPendingResult (steps to expiry)
		//   read 4: now := m.now() at the top of the next tokensLoop iteration,
		//           between applyPendingResult and the next pass's withdrawal.
		m.opts.Now = func() time.Time {
			if watching.Load() {
				n := readsAfterRelease.Add(1)
				switch n {
				case 3:
					v.Jump(time.Second)
					crossed.Store(true)
				case 4:
					observedBetweenPass.Store(true)
					if _, ok := m.SealingKey(); ok {
						observedExpired.Store(true)
					}
					watching.Store(false)
				}
			}
			at := v.Now()
			if !expiry.IsZero() && !at.Before(expiry) {
				if _, ok := m.SealingKey(); ok {
					observedExpired.Store(true)
				}
			}
			return at
		}

		mintStarted := make(chan struct{}, 1)
		releaseMint := make(chan struct{})
		baseMint := m.opts.Mint
		var docCalls atomic.Int32
		m.opts.Mint = func(ctx context.Context, aud string, binding [32]byte) ([]byte, error) {
			if aud == custody.AudienceSealingKey {
				if docCalls.Add(1) == 1 {
					mintStarted <- struct{}{}
					<-releaseMint
				}
			}
			return baseMint(ctx, aud, binding)
		}

		if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
			t.Fatalf("runStartAttempt = %v, want startDone", outcome)
		}
		m.fetchAndOfferLists(context.Background())
		rec, err := m.Keyring().Create()
		if err != nil {
			t.Fatal(err)
		}

		expiry = time.Unix(rec.OpenNotAfter, 0)
		v.Jump(expiry.Sub(v.Now()) - time.Second)
		ls.publish(digest)
		m.fetchAndOfferLists(context.Background())

		ctx, cancel := context.WithCancel(context.Background())
		m.wg.Add(1)
		go m.runLoop(ctx, "tokens", m.tokensLoop)
		defer func() {
			cancel()
			m.wg.Wait()
		}()

		<-mintStarted
		synctest.Wait()
		watching.Store(true)
		close(releaseMint)
		synctest.Wait()

		if !crossed.Load() {
			t.Fatal("fixture did not cross expiry at installation clock read")
		}
		if !observedBetweenPass.Load() {
			t.Fatal("fixture did not observe published answer between installation and next pass")
		}
		if observedExpired.Load() {
			t.Fatal("answer was published at or after last-epoch expiry")
		}
		if _, ok := m.SealingKey(); ok {
			t.Fatal("expired answer remained published after settling")
		}
	})
}

// TestInstallLastEpochBoundary checks the exact open_not_after boundary at the
// installation clock reading: installed at 1s before, refused (with any prior
// published answer cleared before the next pass and the 5-minute budget still
// charged) at and 1s after.
func TestInstallLastEpochBoundary(t *testing.T) {
	cases := []struct {
		name        string
		offset      time.Duration // relative to expiry at installNow
		wantInstall bool
	}{
		{name: "1s_before", offset: -time.Second, wantInstall: true},
		{name: "at_expiry", offset: 0, wantInstall: false},
		{name: "1s_after", offset: time.Second, wantInstall: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v := &virtualClock{}
				l := newTestLauncher()
				l.nowFn = v.Now
				ls := newTestListPublisher()
				ls.nowFn = v.Now
				digest := testDigest("v1")
				ls.publish(digest)

				m := newFix3Manager(t, newMemStore(), l, ls, "r08-epoch-"+tc.name)

				var (
					expiry              time.Time
					watching            atomic.Bool
					readsAfterRelease   atomic.Int32
					mintEndTime         atomic.Int64
					observedBetweenPass atomic.Bool
					observedOK          atomic.Bool
					observedBody        atomic.Value
				)
				m.opts.Now = func() time.Time {
					if watching.Load() {
						switch readsAfterRelease.Add(1) {
						case 1:
							// pending.endAt = m.now()
							at := v.Now()
							mintEndTime.Store(at.UnixNano())
							return at
						case 3:
							// installNow := m.now(): jump to expiry + tc.offset.
							target := expiry.Add(tc.offset)
							if d := target.Sub(v.Now()); d > 0 {
								v.Jump(d)
							}
						case 4:
							// Top of next tokensLoop pass, before any withdrawal check.
							body, ok := m.SealingKey()
							observedOK.Store(ok)
							observedBody.Store(body)
							observedBetweenPass.Store(true)
							watching.Store(false)
						}
					}
					return v.Now()
				}

				mint2Started := make(chan struct{}, 1)
				releaseMint2 := make(chan struct{})
				baseMint := m.opts.Mint
				var docCalls atomic.Int32
				m.opts.Mint = func(ctx context.Context, aud string, binding [32]byte) ([]byte, error) {
					if aud == custody.AudienceSealingKey {
						if docCalls.Add(1) == 2 {
							mint2Started <- struct{}{}
							<-releaseMint2
						}
					}
					return baseMint(ctx, aud, binding)
				}

				if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
					t.Fatalf("runStartAttempt = %v, want startDone", outcome)
				}
				m.fetchAndOfferLists(context.Background())
				rec, err := m.Keyring().Create()
				if err != nil {
					t.Fatal(err)
				}

				// Publish an initial answer at expiry-35m so a previously
				// published answer exists when the 30m refresh mint runs.
				expiry = time.Unix(rec.OpenNotAfter, 0)
				v.Jump(expiry.Sub(v.Now()) - 35*time.Minute)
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
				body1, ok := m.SealingKey()
				if !ok {
					t.Fatal("initial publication missing at expiry-35m")
				}

				// Sleep 30m to trigger refresh mint 2 at expiry-5m.
				time.Sleep(30 * time.Minute)
				<-mint2Started
				synctest.Wait()

				// Advance to expiry-5s (mint 1 is still published and unexpired).
				v.Jump(expiry.Sub(v.Now()) - 5*time.Second)
				if _, ok := m.SealingKey(); !ok {
					t.Fatal("prior published answer disappeared before mint 2 application")
				}

				watching.Store(true)
				close(releaseMint2)
				synctest.Wait()

				if !observedBetweenPass.Load() {
					t.Fatal("did not observe published answer between installation and next loop pass")
				}
				gotOK := observedOK.Load()
				gotBody, _ := observedBody.Load().(string)

				if tc.wantInstall {
					if !gotOK {
						t.Fatal("answer was not installed 1s before open_not_after")
					}
					if gotBody == body1 {
						t.Fatal("prior answer remained instead of installing fresh refresh answer")
					}
					verifySealingKeyEnvelope(t, l, []byte(gotBody))
					if _, ok := m.SealingKey(); !ok {
						t.Fatal("installed answer disappeared before open_not_after")
					}
					return
				}

				if gotOK {
					t.Fatalf("answer remained published or was installed at %s (before next loop pass)", tc.name)
				}
				if _, ok := m.SealingKey(); ok {
					t.Fatalf("answer published after settling at %s", tc.name)
				}

				// The dropped mint still counts against the five-minute budget:
				// create a fresh epoch and verify no third mint starts before
				// mintEnd + 5m, and that it starts at mintEnd + 5m.
				ls.publish(digest)
				m.fetchAndOfferLists(context.Background())
				if _, err := m.Keyring().Create(); err != nil {
					t.Fatal(err)
				}
				m.wakeDoc()
				synctest.Wait()

				mintEnd := time.Unix(0, mintEndTime.Load())
				until4m59 := mintEnd.Add(5*time.Minute - time.Second).Sub(v.Now())
				if until4m59 > 0 {
					time.Sleep(until4m59)
					synctest.Wait()
				}
				if n := docCalls.Load(); n != 2 {
					t.Fatalf("docCalls at mintEnd+4m59s = %d, want 2 (dropped mint must charge 5m budget)", n)
				}

				time.Sleep(time.Second)
				synctest.Wait()
				if n := docCalls.Load(); n != 3 {
					t.Fatalf("docCalls at mintEnd+5m00s = %d, want 3", n)
				}
				if _, ok := m.SealingKey(); !ok {
					t.Fatal("replacement mint at mintEnd+5m00s did not publish")
				}
			})
		})
	}
}

// TestInstallLastEpochUsesLatest verifies that when a document names multiple
// epochs, installation stays allowed until the latest open_not_after is
// reached and is refused at that latest deadline.
func TestInstallLastEpochUsesLatest(t *testing.T) {
	cases := []struct {
		name        string
		atSecond    bool // false: jump to first epoch's expiry (second still live); true: jump to second epoch's expiry
		wantInstall bool
	}{
		{name: "first_expired_second_live", atSecond: false, wantInstall: true},
		{name: "latest_expired", atSecond: true, wantInstall: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v := &virtualClock{}
				l := newTestLauncher()
				l.nowFn = v.Now
				ls := newTestListPublisher()
				ls.nowFn = v.Now
				digest := testDigest("v1")
				ls.publish(digest)

				m := newFix3Manager(t, newMemStore(), l, ls, "r08-multi-"+tc.name)

				var (
					targetTime          time.Time
					watching            atomic.Bool
					readsAfterRelease   atomic.Int32
					observedBetweenPass atomic.Bool
					observedOK          atomic.Bool
					observedBody        atomic.Value
				)
				m.opts.Now = func() time.Time {
					if watching.Load() {
						switch readsAfterRelease.Add(1) {
						case 3:
							if d := targetTime.Sub(v.Now()); d > 0 {
								v.Jump(d)
							}
						case 4:
							body, ok := m.SealingKey()
							observedOK.Store(ok)
							observedBody.Store(body)
							observedBetweenPass.Store(true)
							watching.Store(false)
						}
					}
					return v.Now()
				}

				mintStarted := make(chan struct{}, 1)
				releaseMint := make(chan struct{})
				baseMint := m.opts.Mint
				var docCalls atomic.Int32
				m.opts.Mint = func(ctx context.Context, aud string, binding [32]byte) ([]byte, error) {
					if aud == custody.AudienceSealingKey && docCalls.Add(1) == 1 {
						mintStarted <- struct{}{}
						<-releaseMint
					}
					return baseMint(ctx, aud, binding)
				}

				if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
					t.Fatalf("runStartAttempt = %v, want startDone", outcome)
				}
				m.fetchAndOfferLists(context.Background())

				rec1, err := m.Keyring().Create()
				if err != nil {
					t.Fatal(err)
				}
				v.Jump(10 * time.Second)
				rec2, err := m.Keyring().Create()
				if err != nil {
					t.Fatal(err)
				}

				expiry1 := time.Unix(rec1.OpenNotAfter, 0)
				expiry2 := time.Unix(rec2.OpenNotAfter, 0)
				if !expiry2.After(expiry1) {
					t.Fatalf("expected expiry2 (%v) > expiry1 (%v)", expiry2, expiry1)
				}
				if tc.atSecond {
					targetTime = expiry2
				} else {
					targetTime = expiry1
				}

				// Start 2s before expiry1 so both epochs are in the snapshot.
				v.Jump(expiry1.Sub(v.Now()) - 2*time.Second)
				ls.publish(digest)
				m.fetchAndOfferLists(context.Background())

				ctx, cancel := context.WithCancel(context.Background())
				m.wg.Add(1)
				go m.runLoop(ctx, "tokens", m.tokensLoop)
				defer func() {
					cancel()
					m.wg.Wait()
				}()

				<-mintStarted
				synctest.Wait()
				watching.Store(true)
				close(releaseMint)
				synctest.Wait()

				if !observedBetweenPass.Load() {
					t.Fatal("did not observe published answer between installation and next pass")
				}
				gotOK := observedOK.Load()
				if gotOK != tc.wantInstall {
					t.Fatalf("observed installed = %v, want %v", gotOK, tc.wantInstall)
				}
				if tc.wantInstall {
					gotBody, _ := observedBody.Load().(string)
					verifySealingKeyEnvelope(t, l, []byte(gotBody))
				}
			})
		})
	}
}

// TestInstallTokenAgeBoundary checks the 55-minute token-age rule at the same
// installation clock reading: installed at 54m59s, refused (with any prior
// published answer cleared before the next loop pass and the 5-minute budget
// still charged) at 55m00s and 55m01s.
func TestInstallTokenAgeBoundary(t *testing.T) {
	cases := []struct {
		name        string
		age         time.Duration
		wantInstall bool
	}{
		{name: "54m59s", age: 54*time.Minute + 59*time.Second, wantInstall: true},
		{name: "55m00s", age: 55 * time.Minute, wantInstall: false},
		{name: "55m01s", age: 55*time.Minute + time.Second, wantInstall: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v := &virtualClock{}
				l := newTestLauncher()
				l.nowFn = v.Now
				ls := newTestListPublisher()
				ls.nowFn = v.Now
				digest := testDigest("v1")
				ls.publish(digest)

				m := newFix3Manager(t, newMemStore(), l, ls, "r08-age-"+tc.name)

				var (
					mint2Start          atomic.Int64
					mint2End            atomic.Int64
					watching            atomic.Bool
					readsAfterRelease   atomic.Int32
					observedBetweenPass atomic.Bool
					observedOK          atomic.Bool
					observedBody        atomic.Value
				)
				m.opts.Now = func() time.Time {
					if watching.Load() {
						switch readsAfterRelease.Add(1) {
						case 1:
							// pending.endAt = m.now()
							at := v.Now()
							mint2End.Store(at.UnixNano())
							return at
						case 3:
							// installNow := m.now(): jump to mint2Start + tc.age.
							target := time.Unix(0, mint2Start.Load()).Add(tc.age)
							if d := target.Sub(v.Now()); d > 0 {
								v.Jump(d)
							}
						case 4:
							// Top of next tokensLoop pass, before any withdrawal check.
							body, ok := m.SealingKey()
							observedOK.Store(ok)
							observedBody.Store(body)
							observedBetweenPass.Store(true)
							watching.Store(false)
						}
					}
					return v.Now()
				}

				mint2Started := make(chan struct{}, 1)
				releaseMint2 := make(chan struct{})
				baseMint := m.opts.Mint
				var docCalls atomic.Int32
				m.opts.Mint = func(ctx context.Context, aud string, binding [32]byte) ([]byte, error) {
					if aud == custody.AudienceSealingKey {
						if docCalls.Add(1) == 2 {
							mint2Start.Store(v.Now().UnixNano())
							mint2Started <- struct{}{}
							<-releaseMint2
						}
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
				// Advance past the 30-minute advertise hold so the epoch is
				// already advertised before mint 1; advancing another 55m
				// during mint 2 then keeps the document content unchanged.
				v.Jump(31 * time.Minute)

				ctx, cancel := context.WithCancel(context.Background())
				m.wg.Add(1)
				go m.runLoop(ctx, "tokens", m.tokensLoop)
				defer func() {
					cancel()
					m.wg.Wait()
				}()

				// Mint 1 publishes initial answer body1.
				synctest.Wait()
				body1, ok := m.SealingKey()
				if !ok {
					t.Fatal("initial publication missing")
				}

				// Sleep 30m to trigger refresh mint 2 while body1 stays published.
				time.Sleep(30 * time.Minute)
				<-mint2Started
				synctest.Wait()

				// Advance virtual clock to 54m58s after mint 2 started while
				// tokensLoop stays parked in select (body1 is still published).
				v.Jump(54*time.Minute + 58*time.Second)
				if _, ok := m.SealingKey(); !ok {
					t.Fatal("prior published answer disappeared before mint 2 application")
				}

				watching.Store(true)
				close(releaseMint2)
				synctest.Wait()

				if !observedBetweenPass.Load() {
					t.Fatal("did not observe published answer between installation and next loop pass")
				}
				gotOK := observedOK.Load()
				gotBody, _ := observedBody.Load().(string)

				if tc.wantInstall {
					if !gotOK {
						t.Fatal("answer was not installed at token age 54m59s")
					}
					if gotBody == body1 {
						t.Fatal("prior answer remained instead of installing mint 2 answer")
					}
					verifySealingKeyEnvelope(t, l, []byte(gotBody))
					if _, ok := m.SealingKey(); !ok {
						t.Fatal("installed answer disappeared at age 54m59s")
					}
					return
				}

				if gotOK {
					t.Fatalf("answer remained published or was installed at age %s (before next loop pass)", tc.name)
				}
				if _, ok := m.SealingKey(); ok {
					t.Fatalf("answer published after settling at age %s", tc.name)
				}

				// The dropped mint still counts against the five-minute budget.
				endAt := time.Unix(0, mint2End.Load())
				until4m59 := endAt.Add(5*time.Minute - time.Second).Sub(v.Now())
				if until4m59 > 0 {
					time.Sleep(until4m59)
					synctest.Wait()
				}
				if n := docCalls.Load(); n != 2 {
					t.Fatalf("docCalls at mintEnd+4m59s = %d, want 2 (dropped mint must charge 5m budget)", n)
				}

				time.Sleep(time.Second)
				synctest.Wait()
				if n := docCalls.Load(); n != 3 {
					t.Fatalf("docCalls at mintEnd+5m00s = %d, want 3", n)
				}
				if _, ok := m.SealingKey(); !ok {
					t.Fatal("replacement mint at mintEnd+5m00s did not publish")
				}
			})
		})
	}
}
