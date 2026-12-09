package manager

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// =============================================================================
// R10: The published answer carries its own fixed withdrawal time, pass
// decisions use the single top-of-loop clock reading, the wake schedule always
// includes that stored withdrawal time while an answer is published, and the
// sleep timer duration is computed from a fresh reading taken after all pass
// work (repeating at once when delay <= 0).
// =============================================================================

// TestPeriodicExpiryBetweenReads covers the round-five periodic expiry probe
// at every clock reading position of a periodic pass (read 1 top, read 2
// BuildDocument, read 3 Public, read 4 fresh sleep). Once any reading of the
// pass crosses the last epoch's open_not_after, the answer must already be
// withdrawn when the loop parks, without advancing the clock first.
func TestPeriodicExpiryBetweenReads(t *testing.T) {
	for _, jumpRead := range []int32{1, 2, 3, 4} {
		t.Run(fmt.Sprintf("read_%d", jumpRead), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v := &virtualClock{}
				l := newTestLauncher()
				l.nowFn = v.Now
				ls := newTestListPublisher()
				ls.nowFn = v.Now
				digest := testDigest("v1")
				ls.publish(digest)

				m := newFix3Manager(t, newMemStore(), l, ls, fmt.Sprintf("r10-expiry-%d", jumpRead))
				var (
					armed   atomic.Bool
					reads   atomic.Int32
					crossed atomic.Bool
				)
				m.opts.Now = func() time.Time {
					if armed.Load() && reads.Add(1) == jumpRead {
						v.Jump(time.Second)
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

// TestPeriodicTokenAgeBetweenReads covers the round-five periodic token-age
// probe at every clock reading position of a periodic pass (read 1 top, read 2
// BuildDocument, read 3 Public, read 4 fresh sleep). Once any reading of the
// pass crosses the 55-minute withdrawal age, the answer must already be
// withdrawn when the loop parks, without advancing the clock first.
func TestPeriodicTokenAgeBetweenReads(t *testing.T) {
	for _, jumpRead := range []int32{1, 2, 3, 4} {
		t.Run(fmt.Sprintf("read_%d", jumpRead), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v := &virtualClock{}
				l := newTestLauncher()
				l.nowFn = v.Now
				ls := newTestListPublisher()
				ls.nowFn = v.Now
				ls.publish(testDigest("v1"))

				m := newFix3Manager(t, newMemStore(), l, ls, fmt.Sprintf("r10-age-%d", jumpRead))
				var (
					armed   atomic.Bool
					reads   atomic.Int32
					crossed atomic.Bool
				)
				m.opts.Now = func() time.Time {
					if armed.Load() && reads.Add(1) == jumpRead {
						v.Jump(time.Second)
						crossed.Store(true)
					}
					return v.Now()
				}

				baseMint := m.opts.Mint
				var docCalls atomic.Int32
				m.opts.Mint = func(ctx context.Context, aud string, binding [32]byte) ([]byte, error) {
					if aud == custody.AudienceSealingKey && docCalls.Add(1) > 1 {
						return nil, fmt.Errorf("mint failure")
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
				v.Jump(31 * time.Minute)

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

				v.Jump(docTokenWithdrawAge - time.Second)
				m.wakeDoc()
				synctest.Wait()
				if _, ok := m.SealingKey(); !ok {
					t.Fatal("withdrawn early")
				}

				t0 := time.Now()
				armed.Store(true)
				m.wakeDoc()
				synctest.Wait()

				if !crossed.Load() {
					t.Fatalf("did not cross age deadline (reads=%d)", reads.Load())
				}
				if elapsed := time.Since(t0); elapsed != 0 {
					t.Fatalf("elapsed virtual time = %v, want 0", elapsed)
				}
				if _, ok := m.SealingKey(); ok {
					t.Fatalf("expired token still served after periodic pass parked (reads=%d)", reads.Load())
				}
			})
		})
	}
}

// TestPeriodicDeadlineReadSweep sweeps a step clock that returns deadline-1s
// for its first k readings of a periodic pass and deadline from reading k+1
// onward, for every k from 0 up to the measured reading count of a pass
// (without hard-coding that count), once for last-epoch expiry and once for
// the 55-minute token-age limit.
func TestPeriodicDeadlineReadSweep(t *testing.T) {
	type deadlineKind int
	const (
		kindEpochExpiry deadlineKind = iota
		kindTokenAge
	)

	setupAtOneSecondBefore := func(
		t *testing.T,
		kind deadlineKind,
		label string,
		clockWrap func(v *virtualClock, deadline *atomic.Int64) func() time.Time,
	) (m *Manager, v *virtualClock, deadline time.Time, cleanup func()) {
		t.Helper()
		v = &virtualClock{}
		l := newTestLauncher()
		l.nowFn = v.Now
		ls := newTestListPublisher()
		ls.nowFn = v.Now
		digest := testDigest("v1")
		ls.publish(digest)

		m = newFix3Manager(t, newMemStore(), l, ls, label)
		var deadlineNano atomic.Int64
		m.opts.Now = clockWrap(v, &deadlineNano)

		if kind == kindTokenAge {
			baseMint := m.opts.Mint
			var docCalls atomic.Int32
			m.opts.Mint = func(ctx context.Context, aud string, binding [32]byte) ([]byte, error) {
				if aud == custody.AudienceSealingKey && docCalls.Add(1) > 1 {
					return nil, fmt.Errorf("mint failure")
				}
				return baseMint(ctx, aud, binding)
			}
		}

		if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
			t.Fatalf("runStartAttempt = %v, want startDone", outcome)
		}
		m.fetchAndOfferLists(context.Background())
		rec, err := m.Keyring().Create()
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cleanup = func() {
			cancel()
			m.wg.Wait()
		}

		switch kind {
		case kindEpochExpiry:
			deadline = time.Unix(rec.OpenNotAfter, 0)
			deadlineNano.Store(deadline.UnixNano())
			v.Jump(deadline.Sub(v.Now()) - time.Second)
			ls.publish(digest)
			m.fetchAndOfferLists(context.Background())

			m.wg.Add(1)
			go m.runLoop(ctx, "tokens", m.tokensLoop)
			synctest.Wait()
			if _, ok := m.SealingKey(); !ok {
				cleanup()
				t.Fatal("setup: no initial publication before epoch expiry")
			}

		case kindTokenAge:
			v.Jump(31 * time.Minute)
			m.wg.Add(1)
			go m.runLoop(ctx, "tokens", m.tokensLoop)
			synctest.Wait()
			if _, ok := m.SealingKey(); !ok {
				cleanup()
				t.Fatal("setup: no initial publication before token age")
			}
			deadline = m.tokensState.docIssuedAt.Add(docTokenWithdrawAge)
			deadlineNano.Store(deadline.UnixNano())
			v.Jump(deadline.Sub(v.Now()) - time.Second)
			m.wakeDoc()
			synctest.Wait()
			if _, ok := m.SealingKey(); !ok {
				cleanup()
				t.Fatal("setup: answer withdrawn before 55m deadline")
			}
		}

		return m, v, deadline, cleanup
	}

	kinds := []struct {
		name string
		kind deadlineKind
	}{
		{name: "last_epoch_expiry", kind: kindEpochExpiry},
		{name: "token_age_55m", kind: kindTokenAge},
	}

	for _, tc := range kinds {
		t.Run(tc.name, func(t *testing.T) {
			// Measure how many clock readings one periodic pass really makes
			// without hard-coding the number.
			var measuredReads int
			synctest.Test(t, func(t *testing.T) {
				var armed atomic.Bool
				var reads atomic.Int32
				m, _, _, cleanup := setupAtOneSecondBefore(t, tc.kind, "r10-measure-"+tc.name,
					func(v *virtualClock, _ *atomic.Int64) func() time.Time {
						return func() time.Time {
							if armed.Load() {
								reads.Add(1)
							}
							return v.Now()
						}
					})
				defer cleanup()

				armed.Store(true)
				m.wakeDoc()
				synctest.Wait()
				measuredReads = int(reads.Load())
			})
			if measuredReads == 0 {
				t.Fatalf("%s: measured 0 clock readings in one periodic pass", tc.name)
			}

			for k := 0; k <= measuredReads; k++ {
				t.Run(fmt.Sprintf("k_%d_of_%d", k, measuredReads), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						var (
							armed       atomic.Bool
							reads       atomic.Int32
							sawDeadline atomic.Bool
						)
						m, _, deadline, cleanup := setupAtOneSecondBefore(t, tc.kind,
							fmt.Sprintf("r10-sweep-%s-%d", tc.name, k),
							func(v *virtualClock, deadlineNano *atomic.Int64) func() time.Time {
								return func() time.Time {
									cur := v.Now()
									if armed.Load() {
										r := int(reads.Add(1))
										dl := time.Unix(0, deadlineNano.Load())
										if r > k && cur.Before(dl) {
											cur = dl
										}
										if !cur.Before(dl) {
											sawDeadline.Store(true)
										}
									}
									return cur
								}
							})
						defer cleanup()

						t0 := time.Now()
						_ = deadline

						armed.Store(true)
						m.wakeDoc()
						synctest.Wait()

						readsAtPark := reads.Load()
						_, publishedAtPark := m.SealingKey()

						if k < measuredReads {
							if !sawDeadline.Load() {
								t.Fatalf("k=%d: no reading reached deadline (reads=%d)", k, readsAtPark)
							}
							if publishedAtPark {
								t.Fatalf("k=%d: answer still published after pass parked despite a reading at or after deadline (reads=%d)", k, readsAtPark)
							}
							if elapsed := time.Since(t0); elapsed != 0 {
								t.Fatalf("k=%d: elapsed virtual time = %v, want 0", k, elapsed)
							}
						} else {
							// Every reading of the pass returned deadline-1s; the
							// answer stays published until the stored 1s deadline
							// wake fires and withdraws it.
							if sawDeadline.Load() {
								t.Fatalf("k=%d: unexpected deadline reading before park (reads=%d)", k, readsAtPark)
							}
							if !publishedAtPark {
								t.Fatalf("k=%d: answer withdrawn before any reading reached deadline", k)
							}
							time.Sleep(time.Second)
							synctest.Wait()
							if reads.Load() <= readsAtPark {
								t.Fatalf("k=%d: loop did not wake by deadline (reads stayed %d)", k, readsAtPark)
							}
							if _, ok := m.SealingKey(); ok {
								t.Fatalf("k=%d: answer still published after deadline wake", k)
							}
						}

						// Advance to deadline + 1s (t0 + 2s): the answer must be
						// gone in every case.
						if rem := time.Until(t0.Add(2 * time.Second)); rem > 0 {
							time.Sleep(rem)
							synctest.Wait()
						}
						if _, ok := m.SealingKey(); ok {
							t.Fatalf("k=%d: answer still published at deadline + 1s", k)
						}
					})
				})
			}
		})
	}
}

// TestWithdrawalUsesStoredDeadlineNotNewerEpoch verifies that once an answer
// is published, adding a second epoch with a later open_not_after while the
// five-minute launcher budget blocks a new mint does not postpone withdrawal
// of the published answer past its own stored withdrawal time.
func TestWithdrawalUsesStoredDeadlineNotNewerEpoch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := &virtualClock{}
		l := newTestLauncher()
		l.nowFn = v.Now
		ls := newTestListPublisher()
		ls.nowFn = v.Now
		digest := testDigest("v1")
		ls.publish(digest)

		m := newFix3Manager(t, newMemStore(), l, ls, "r10-newer-epoch")
		m.opts.Now = v.Now
		var docCalls atomic.Int32
		baseMint := m.opts.Mint
		m.opts.Mint = func(ctx context.Context, aud string, binding [32]byte) ([]byte, error) {
			if aud == custody.AudienceSealingKey {
				docCalls.Add(1)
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
		expiry1 := time.Unix(rec1.OpenNotAfter, 0)

		// Jump to 10s before rec1 expires so the 5-minute budget after mint 1
		// extends well past expiry1.
		v.Jump(expiry1.Sub(v.Now()) - 10*time.Second)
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
			t.Fatal("initial answer for E1 not published")
		}
		env1 := verifySealingKeyEnvelope(t, l, []byte(body1))
		_, _, openOnly1 := documentEpochIDs(t, env1.Document)
		if !slices.Equal(openOnly1, []string{rec1.EpochID.String()}) {
			t.Fatalf("initial answer open_only = %v, want [%s]", openOnly1, rec1.EpochID)
		}
		if got := docCalls.Load(); got != 1 {
			t.Fatalf("docCalls after initial publish = %d, want 1", got)
		}

		// Add a second epoch whose open_not_after is ~42 days after expiry1
		// while the 5-minute budget prevents minting a replacement document.
		rec2, err := m.Keyring().Create()
		if err != nil {
			t.Fatal(err)
		}
		if rec2.OpenNotAfter <= rec1.OpenNotAfter {
			t.Fatalf("expected E2 open_not_after (%d) > E1 (%d)", rec2.OpenNotAfter, rec1.OpenNotAfter)
		}
		m.wakeDoc()
		synctest.Wait()

		// At expiry1 - 1s: body1 is still published and no second mint ran.
		time.Sleep(9 * time.Second)
		synctest.Wait()
		if body, ok := m.SealingKey(); !ok || body != body1 {
			t.Fatal("body1 did not remain published until expiry1 - 1s")
		}
		if got := docCalls.Load(); got != 1 {
			t.Fatalf("docCalls before 5m budget = %d, want 1", got)
		}

		// At exact expiry1: even though the keyring holds live E2 (so
		// BuildDocument succeeds), body1 must be withdrawn at its stored time.
		time.Sleep(time.Second)
		synctest.Wait()
		if _, ok := m.SealingKey(); ok {
			t.Fatal("published answer for E1 was not withdrawn at its stored deadline after E2 was added")
		}
		if !m.Keyring().Has(rec2.EpochID) {
			t.Fatal("setup: E2 unexpectedly not live")
		}
		if got := docCalls.Load(); got != 1 {
			t.Fatalf("docCalls at expiry1 (within 5m budget) = %d, want 1", got)
		}

		// Once the 5-minute budget elapses (4m50s after expiry1), a new answer
		// naming E2 is minted and published.
		time.Sleep(4*time.Minute + 50*time.Second)
		synctest.Wait()
		body2, ok := m.SealingKey()
		if !ok {
			t.Fatal("replacement answer for E2 not published after 5m budget")
		}
		env2 := verifySealingKeyEnvelope(t, l, []byte(body2))
		_, pend2, _ := documentEpochIDs(t, env2.Document)
		if !slices.Equal(pend2, []string{rec2.EpochID.String()}) {
			t.Fatalf("replacement answer pending = %v, want [%s]", pend2, rec2.EpochID)
		}
	})
}

// TestTokensPassTwoManagerClockReadings verifies that a periodic pass of
// tokensLoop makes exactly two manager clock readings (m.now): the first at
// the top of the pass for all decisions, and the second at the end solely to
// turn the chosen wake time into a sleep delay. Returning a far-later time
// only for that second reading changes no decision of the pass (neither
// withdrawing the published answer nor starting a mint) and makes the next
// pass start at once with zero sleep.
func TestTokensPassTwoManagerClockReadings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := &virtualClock{}
		l := newTestLauncher()
		l.nowFn = v.Now
		ls := newTestListPublisher()
		ls.nowFn = v.Now
		ls.publish(testDigest("v1"))

		m := newFix3Manager(t, newMemStore(), l, ls, "r10-two-reads")
		m.opts.Now = v.Now
		baseMint := m.opts.Mint
		var (
			docCalls  atomic.Int32
			peerCalls atomic.Int32
		)
		m.opts.Mint = func(ctx context.Context, aud string, binding [32]byte) ([]byte, error) {
			switch aud {
			case custody.AudienceSealingKey:
				if docCalls.Add(1) > 1 {
					return nil, fmt.Errorf("mint failure")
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
		v.Jump(31 * time.Minute)

		var (
			armed               atomic.Bool
			farLaterSecondRead  atomic.Bool
			managerReads        atomic.Int32
			t0Nano              atomic.Int64
			publishedAtPass2Top atomic.Bool
			docCallsAtPass2Top  atomic.Int32
			peerCallsAtPass2Top atomic.Int32
			pass2ElapsedNano    atomic.Int64
		)
		baseNow := m.now
		m.now = func() time.Time {
			if armed.Load() {
				n := managerReads.Add(1)
				if farLaterSecondRead.Load() {
					switch n {
					case 2:
						// Far past withdrawal, refresh, backoff, budget and
						// peer refresh — only for this pass's sleep reading.
						return baseNow().Add(24 * time.Hour)
					case 3:
						// Top of the immediately repeated next pass, before it
						// makes any decisions of its own.
						_, ok := m.SealingKey()
						publishedAtPass2Top.Store(ok)
						docCallsAtPass2Top.Store(docCalls.Load())
						peerCallsAtPass2Top.Store(peerCalls.Load())
						pass2ElapsedNano.Store(time.Now().UnixNano() - t0Nano.Load())
					}
				}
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
			t.Fatal("no initial publication")
		}
		deadline := m.tokensState.docIssuedAt.Add(docTokenWithdrawAge)

		v.Jump(deadline.Sub(v.Now()) - time.Second)
		m.wakeDoc()
		synctest.Wait()
		if _, ok := m.SealingKey(); !ok {
			t.Fatal("withdrawn early")
		}

		// Part 1: one ordinary periodic pass makes exactly two manager readings
		// (top decision reading and end-of-pass sleep reading).
		docCallsBefore := docCalls.Load()
		peerCallsBefore := peerCalls.Load()
		armed.Store(true)
		m.wakeDoc()
		synctest.Wait()
		armed.Store(false)

		if got := managerReads.Load(); got != 2 {
			t.Fatalf("manager clock reads in one periodic pass = %d, want 2", got)
		}
		if _, ok := m.SealingKey(); !ok {
			t.Fatal("answer was withdrawn during a pass at deadline-1s")
		}
		if docCalls.Load() != docCallsBefore || peerCalls.Load() != peerCallsBefore {
			t.Fatalf("unexpected mint during ordinary pass: doc=%d (want %d) peer=%d (want %d)",
				docCalls.Load(), docCallsBefore, peerCalls.Load(), peerCallsBefore)
		}

		// Part 2: returning a far-later time only on the pass's second manager
		// reading changes no decision of pass 1 (answer stays published, no
		// mint starts) and makes pass 2 start at once with zero sleep.
		managerReads.Store(0)
		t0Nano.Store(time.Now().UnixNano())
		farLaterSecondRead.Store(true)
		armed.Store(true)
		m.wakeDoc()
		synctest.Wait()
		armed.Store(false)
		farLaterSecondRead.Store(false)

		if got := managerReads.Load(); got != 4 {
			t.Fatalf("manager clock reads across immediate repeat = %d, want 4 (2 in pass 1 + 2 in pass 2)", got)
		}
		if got := time.Duration(pass2ElapsedNano.Load()); got != 0 {
			t.Fatalf("pass 2 started after %v, want 0 (immediate repeat)", got)
		}
		if !publishedAtPass2Top.Load() {
			t.Fatal("pass 1 withdrew the published answer using its fresh sleep reading")
		}
		if docCallsAtPass2Top.Load() != docCallsBefore || peerCallsAtPass2Top.Load() != peerCallsBefore {
			t.Fatalf("pass 1 started a mint using its fresh sleep reading: doc=%d (want %d) peer=%d (want %d)",
				docCallsAtPass2Top.Load(), docCallsBefore, peerCallsAtPass2Top.Load(), peerCallsBefore)
		}
		if _, ok := m.SealingKey(); !ok {
			t.Fatal("answer was withdrawn when only pass 1's sleep reading was far later")
		}

		// Advancing 1s fires the stored withdrawal wake and withdraws cleanly.
		time.Sleep(time.Second)
		synctest.Wait()
		if _, ok := m.SealingKey(); ok {
			t.Fatal("answer was not withdrawn when the 1s stored deadline wake fired")
		}
	})
}

// TestInstallStoredDeadlineFromDocumentNotKeyring verifies that when an answer
// is installed, its stored withdrawal time comes from the retained document
// being installed (not from the keyring), even if the keyring gains a newer
// epoch right at installation time.
func TestInstallStoredDeadlineFromDocumentNotKeyring(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := &virtualClock{}
		l := newTestLauncher()
		l.nowFn = v.Now
		ls := newTestListPublisher()
		ls.nowFn = v.Now
		digest := testDigest("v1")
		ls.publish(digest)

		m := newFix3Manager(t, newMemStore(), l, ls, "r10-install-doc-deadline")

		var (
			watching          atomic.Bool
			inCreate          atomic.Bool
			readsAfterRelease atomic.Int32
			createdAtInstall  atomic.Bool
			createErr         atomic.Value
			publishedAtRead4  atomic.Bool
		)
		m.opts.Now = func() time.Time {
			if watching.Load() && !inCreate.Load() {
				switch readsAfterRelease.Add(1) {
				case 3:
					// Read 1 is pending.endAt, read 2 is BuildDocument, read 3
					// is installNow (no custody or keyring lock is held here).
					// Add a second epoch with a much later open_not_after; the
					// installed document names only E1, so its stored deadline
					// must still be E1's open_not_after.
					inCreate.Store(true)
					_, err := m.Keyring().Create()
					inCreate.Store(false)
					if err != nil {
						createErr.Store(err)
					} else {
						createdAtInstall.Store(true)
					}
				case 4:
					// Top of the next tokensLoop pass immediately after install.
					if _, ok := m.SealingKey(); ok {
						publishedAtRead4.Store(true)
					}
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
		expiry1 := time.Unix(rec1.OpenNotAfter, 0)
		v.Jump(expiry1.Sub(v.Now()) - 10*time.Second)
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

		if errVal := createErr.Load(); errVal != nil {
			t.Fatalf("Create E2 at install: %v", errVal)
		}
		if !createdAtInstall.Load() {
			t.Fatal("fixture did not create E2 during installation")
		}
		if !publishedAtRead4.Load() {
			t.Fatal("answer was not installed at read 3 (unexpected extra clock read before install)")
		}
		if _, ok := m.SealingKey(); !ok {
			t.Fatal("installed answer missing at expiry1 - 10s")
		}

		// Advance 9s to expiry1 - 1s: still published.
		time.Sleep(9 * time.Second)
		synctest.Wait()
		if _, ok := m.SealingKey(); !ok {
			t.Fatal("answer withdrawn before E1 expiry")
		}

		// Advance 1s to expiry1: withdrawn at E1's open_not_after, NOT E2's.
		time.Sleep(time.Second)
		synctest.Wait()
		if _, ok := m.SealingKey(); ok {
			t.Fatal("answer naming only E1 stayed published past E1 expiry after E2 existed in keyring at install")
		}
	})
}
