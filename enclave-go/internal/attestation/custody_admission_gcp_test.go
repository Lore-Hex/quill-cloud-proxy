//go:build cloud_gcp

package attestation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestRefusedBurstNeverRegisters(t *testing.T) {
	q := newTokenQueue(4, time.Minute, time.Minute)
	// Five real callers wait behind an occupied launcher slot.
	q.active <- struct{}{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	admitted := make(chan error, 5)
	for range 5 {
		go func() { _, err := q.mint(ctx, nil); admitted <- err }()
	}
	waitFor(t, "five registered callers", func() bool {
		q.mu.Lock()
		defer q.mu.Unlock()
		return len(q.public) == 5
	})

	// The reviewer's probe: hold only the existing queue-full logger. Every
	// refused caller must remain outside the registry even before it returns.
	oldLog := log.Writer()
	release := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		once.Do(func() { close(entered) })
		<-release
		return len(p), nil
	}))
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer func() { unblock(); log.SetOutput(oldLog) }()
	const burst = 256
	done := make(chan error, burst)
	var began atomic.Int32
	for range burst {
		go func() {
			began.Add(1)
			_, err := q.mint(t.Context(), nil)
			done <- err
		}()
	}
	<-entered
	// Observe throughout the refused burst, including while the log is held.
	for i := 0; i < 1000 || began.Load() != burst; i++ {
		q.mu.Lock()
		n := len(q.public)
		places := len(q.admitted)
		q.mu.Unlock()
		if n > places || n != 5 {
			t.Errorf("registry=%d admitted=%d during refused burst", n, places)
			break
		}
		runtime.Gosched()
	}
	unblock()
	for range burst {
		if err := <-done; !errors.Is(err, ErrIssuerUnavailable) {
			t.Errorf("refusal: %v", err)
		}
	}
	cancel()
	for range 5 {
		if err := <-admitted; !errors.Is(err, context.Canceled) {
			t.Errorf("admitted cancellation: %v", err)
		}
	}
	<-q.active
	idle(t, q)
	if len(q.public) != 0 {
		t.Fatal("registry leaked")
	}
}

// This is the original full-queue branch on main, including its time read,
// context check, channel select, log, and wrapped error. Comparing allocations
// in the same process avoids pinning compiler-dependent byte counts.
func refuseLikeMain(ctx context.Context, admitted chan struct{}) error {
	_ = time.Now()
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case admitted <- struct{}{}:
		panic("benchmark queue must be full")
	default:
		log.Printf("attestation.gcp_issuer outcome=queue_full")
		return fmt.Errorf("%w: queue full", ErrIssuerUnavailable)
	}
}

func TestLauncherStartsWithCustodyDisabled(t *testing.T) {
	if launcherTokens.custodyEnabled.Load() || launcherTokens.public != nil || launcherTokens.changed != nil {
		t.Fatal("the process-wide queue initialized custody while the compiled mode is off")
	}
}

func TestCustodyOffPublicPathDoesNotTouchFairness(t *testing.T) {
	quietLog(t)
	q := newPublicTokenQueue(4, time.Minute, time.Minute)
	old := requestToken
	defer func() { requestToken = old }()
	requestToken = func(_ context.Context, body []byte) ([]byte, error) { return body, nil }

	// Holding the fairness lock cannot delay either minting or cancellation
	// with custody off. Nil registry/channel also catch accidental access.
	q.mu.Lock()
	var unlockOnce sync.Once
	unlock := func() { unlockOnce.Do(q.mu.Unlock) }
	defer unlock()
	done := make(chan error, 1)
	go func() { _, err := q.mint(t.Context(), nil); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		unlock()
		<-done
		t.Fatal("custody-off mint waited for fairness lock")
	}
	q.active <- struct{}{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _, err := q.mint(ctx, nil); done <- err }()
	waitFor(t, "off caller admitted", func() bool { return len(q.admitted) == 1 })
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		unlock()
		<-done
		t.Fatal("cancellation waited for fairness lock")
	}
	<-q.active
	if q.public != nil || q.changed != nil || q.custodyEpoch.Load() != 0 || q.publicMinting != 0 {
		t.Fatal("custody-off path touched fairness state")
	}

}

func TestCustodyMintRequiresActivation(t *testing.T) {
	q := newPublicTokenQueue(4, time.Second, time.Second)
	var calls int
	useLauncher(t, q, func(_ context.Context, body []byte) ([]byte, error) {
		calls++
		return body, nil
	})
	mints := []func() ([]byte, error){
		func() ([]byte, error) { return MintBoundToken(t.Context(), wantPeerAudience, testBinding(1)) },
		func() ([]byte, error) { return MintBoundToken(t.Context(), wantSealingAudience, testBinding(2)) },
		func() ([]byte, error) { return MintCustodyOIDCToken(t.Context(), "drop") },
	}
	for _, mint := range mints {
		if token, err := mint(); err == nil || token != nil || errors.Is(err, ErrBoundTokenBusy) || errors.Is(err, ErrIssuerUnavailable) {
			t.Fatalf("unconfigured custody mint = %q, %v", token, err)
		}
	}
	if calls != 0 || q.public != nil || q.changed != nil {
		t.Fatal("unconfigured custody mint reached launcher or initialized state")
	}
	EnableCustodyMints()
	registry, changed := q.public, q.changed
	EnableCustodyMints() // repeated startup cannot erase existing state
	if q.changed != changed || len(q.public) != len(registry) {
		t.Fatal("activation reset state")
	}
	for _, mint := range mints {
		if _, err := mint(); err != nil {
			t.Fatal(err)
		}
	}
	if calls != len(mints) {
		t.Fatalf("launcher calls=%d", calls)
	}
	idle(t, q)
}

// Pause custody after eligibility and acquisition but before its marking pass.
// Err is called first at entry, then again after acquiring the active slot.
type pauseCustodyStart struct {
	context.Context
	calls int
	pause <-chan struct{}
}

func (c *pauseCustodyStart) Err() error {
	c.calls++
	if c.calls == 2 {
		<-c.pause
	}
	return c.Context.Err()
}

func TestAdmissionRegistrationHasNoCustodyGap(t *testing.T) {
	for _, when := range []string{"starts-and-finishes-in-gap", "running-on-arrival", "finishes-before-registration"} {
		t.Run(when, func(t *testing.T) {
			inBubble(t, func(t *testing.T) {
				q := newTokenQueue(4, time.Minute, time.Minute)
				register := make(chan struct{})
				oldHook := afterAdmissionForTest
				afterAdmissionForTest = func() { <-register }
				defer func() { afterAdmissionForTest = oldHook }()
				startCustody := make(chan struct{})
				finishCustody := make(chan struct{})
				var order []string
				setLauncher(q, func(_ context.Context, body []byte) ([]byte, error) {
					order = append(order, string(body))
					if string(body) == "C1" {
						<-finishCustody
					}
					return body, nil
				})
				first, public, second := make(chan error, 1), make(chan error, 1), make(chan error, 1)
				go func() {
					_, err := q.mintInternal(&pauseCustodyStart{Context: t.Context(), pause: startCustody}, []byte("C1"))
					first <- err
				}()
				synctest.Wait()
				if when != "starts-and-finishes-in-gap" {
					close(startCustody)
					synctest.Wait()
				}
				go func() { _, err := q.mint(t.Context(), []byte("P")); public <- err }()
				synctest.Wait()
				if len(q.admitted) != 1 || len(q.public) != 0 {
					t.Fatal("caller did not pause between admission and registration")
				}
				if when == "starts-and-finishes-in-gap" {
					close(startCustody)
					synctest.Wait()
				}
				if when == "running-on-arrival" {
					close(register)
					synctest.Wait()
					for _, charged := range q.public {
						if !charged {
							t.Error("arrival during running custody was not charged")
						}
					}
				}
				close(finishCustody)
				if err := <-first; err != nil {
					t.Fatal(err)
				}
				if when != "running-on-arrival" {
					q.active <- struct{}{} // hold public before its own mint to inspect its charge
				}
				go func() { _, err := q.mintInternal(t.Context(), []byte("C2")); second <- err }()
				synctest.Wait()
				if when != "running-on-arrival" {
					if !slices.Equal(order, []string{"C1"}) {
						t.Errorf("second custody passed pending registration: %v", order)
					}
					close(register)
					synctest.Wait()
					if len(q.public) != 1 {
						t.Error("pending caller did not register")
					}
					for _, charged := range q.public {
						if !charged {
							t.Error("custody mint in admission/registration gap was not charged")
						}
					}
					<-q.active
				}
				if err := <-public; err != nil {
					t.Fatal(err)
				}
				if err := <-second; err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(order, []string{"C1", "P", "C2"}) {
					t.Fatalf("caller waited through two custody mints: %v", order)
				}
				idle(t, q)
			})
		})
	}
}

func TestCustodyCancellationDoesNotWaitForRunningIssuer(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		q := newTokenQueue(4, time.Minute, time.Minute)
		release := make(chan struct{})
		setLauncher(q, func(_ context.Context, body []byte) ([]byte, error) { <-release; return body, nil })
		issuer := make(chan error, 1)
		go func() { _, err := q.mintInternal(t.Context(), nil); issuer <- err }()
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { _, err := q.mint(ctx, nil); done <- err }()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		default:
			t.Error("public cancellation waited for running issuer")
		}
		close(release)
		if err := <-issuer; err != nil {
			t.Fatal(err)
		}
		idle(t, q)
	})
}

func BenchmarkPublicRefusal(b *testing.B) {
	oldLog := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(oldLog)
	for _, mode := range []string{"main", "off", "on"} {
		b.Run(mode, func(b *testing.B) {
			q := newPublicTokenQueue(4, time.Second, time.Second)
			if mode == "on" {
				q.enableCustody()
			}
			for range cap(q.admitted) {
				q.admitted <- struct{}{}
			}
			ctx := b.Context()
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if mode == "main" {
						_ = refuseLikeMain(ctx, q.admitted)
					} else {
						_, _ = q.mint(ctx, nil)
					}
				}
			})
		})
	}
}

func BenchmarkPublicMint(b *testing.B) {
	oldLog, oldLauncher := log.Writer(), requestToken
	log.SetOutput(io.Discard)
	requestToken = func(_ context.Context, body []byte) ([]byte, error) { return body, nil }
	defer func() { log.SetOutput(oldLog); requestToken = oldLauncher }()
	for _, enabled := range []bool{false, true} {
		b.Run(fmt.Sprintf("custody=%t", enabled), func(b *testing.B) {
			q := newPublicTokenQueue(4, time.Second, time.Second)
			if enabled {
				q.enableCustody()
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, err := q.mint(b.Context(), nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestExpiredLenderAndWaiterDoNotHideFreshArrival(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		q := productionQueue()
		launcher := &fakeLauncher{took: func(call launcherCall) time.Duration {
			if call.internal() {
				return 14 * time.Second
			}
			return time.Second
		}}
		setLauncher(q, launcher.mint)
		done := make(chan error, 2)
		go func() { _, err := publicMint(t.Context(), "P0"); done <- err }()
		synctest.Wait()
		expired := make(chan error, 2)
		for i := range 2 {
			go func() {
				ctx, cancel := context.WithTimeout(t.Context(), time.Duration(10+i)*time.Second)
				defer cancel()
				_, err := publicMint(ctx, fmt.Sprintf("expired%d", i))
				expired <- err
			}()
			synctest.Wait()
		}
		custody := make(chan error, 1)
		go func() {
			for _, audience := range []string{wantPeerAudience, wantSealingAudience} {
				if _, err := MintBoundToken(t.Context(), audience, testBinding(1)); err != nil {
					custody <- err
					return
				}
			}
			custody <- nil
		}()
		time.Sleep(12 * time.Second)
		for range 2 {
			if err := <-expired; !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
		}
		go func() { _, err := publicMint(t.Context(), "fresh"); done <- err }()
		synctest.Wait()
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		if err := <-custody; err != nil {
			t.Fatal(err)
		}
		calls := launcher.seen()
		if len(calls) != 4 || !calls[0].from("P0") || !calls[1].internal() || !calls[2].from("fresh") || !calls[3].internal() {
			t.Fatalf("fresh arrival must precede the second custody mint: %+v", calls)
		}
		if calls[2].started.Sub(calls[0].started) != 15*time.Second {
			t.Fatalf("fresh arrival did not start when the 14-second loan ended: %+v", calls)
		}
		idle(t, q)
	})
}

func TestContinuingArrivalsDoNotEnlargeChargedCohort(t *testing.T) {
	quietLog(t)
	inBubble(t, func(t *testing.T) {
		q := productionQueue()
		launcher := &fakeLauncher{took: func(call launcherCall) time.Duration {
			if call.internal() {
				return time.Second
			}
			return 2 * time.Second
		}}
		setLauncher(q, launcher.mint)
		start := time.Now()
		first := make(chan error, 1)
		go func() { _, err := MintBoundToken(t.Context(), wantPeerAudience, testBinding(1)); first <- err }()
		synctest.Wait()
		cohort := make(chan error, 5)
		for i := range 5 {
			go func() { _, err := publicMint(t.Context(), fmt.Sprintf("cohort%d", i)); cohort <- err }()
			synctest.Wait()
		}
		if err := <-first; err != nil {
			t.Fatal(err)
		}
		second := make(chan error, 1)
		go func() { _, err := MintBoundToken(t.Context(), wantSealingAudience, testBinding(2)); second <- err }()
		arrivals := make(chan error, 30)
		for i := range 30 {
			time.Sleep(500 * time.Millisecond)
			go func() { _, err := publicMint(t.Context(), fmt.Sprintf("new%d", i)); arrivals <- err }()
			synctest.Wait()
		}
		for range 5 {
			if err := <-cohort; err != nil {
				t.Fatal(err)
			}
		}
		for range 30 {
			if err := <-arrivals; err != nil && !errors.Is(err, ErrIssuerUnavailable) {
				t.Fatal(err)
			}
		}
		if err := <-second; err != nil {
			t.Fatal(err)
		}
		var custodyCalls []launcherCall
		for _, call := range launcher.seen() {
			if call.internal() {
				custodyCalls = append(custodyCalls, call)
			}
		}
		if len(custodyCalls) != 2 || custodyCalls[1].started.Sub(start) != 11*time.Second {
			t.Fatalf("second custody must start 10s after the first ends despite 30 arrivals: %+v", custodyCalls)
		}
		idle(t, q)
	})
}

func TestActivationWaitsForEarlierOrdinaryMint(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		q := newPublicTokenQueue(4, time.Minute, time.Minute)
		release := make(chan struct{})
		var order []string
		setLauncher(q, func(_ context.Context, body []byte) ([]byte, error) {
			order = append(order, string(body))
			if string(body) == "boot" {
				<-release
			}
			return body, nil
		})
		public, custody := make(chan error, 1), make(chan error, 1)
		go func() { _, err := q.mint(t.Context(), []byte("boot")); public <- err }()
		synctest.Wait()
		EnableCustodyMints()
		go func() { _, err := q.mintInternal(t.Context(), []byte("custody")); custody <- err }()
		synctest.Wait()
		close(release)
		if err := <-public; err != nil {
			t.Fatal(err)
		}
		if err := <-custody; err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(order, []string{"boot", "custody"}) {
			t.Fatalf("activation with a boot-time credential mint: %v", order)
		}
		idle(t, q)
	})
}
