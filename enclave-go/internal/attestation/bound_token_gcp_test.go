//go:build cloud_gcp

package attestation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The two custody audiences, written out. The tests below use these and not
// the package's constants, so a changed constant fails them.
const (
	wantPeerAudience    = "trustedrouter-custody-peer-v1"
	wantSealingAudience = "trustedrouter-sealing-key-v1"
)

// useLauncher gives one test its own launcher queue and its own launcher.
func useLauncher(t *testing.T, queue *tokenQueue, launcher func(context.Context, []byte) ([]byte, error)) {
	t.Helper()
	oldQueue, oldLauncher := launcherTokens, requestToken
	setLauncher(queue, launcher)
	t.Cleanup(func() { launcherTokens, requestToken = oldQueue, oldLauncher })
}

func setLauncher(queue *tokenQueue, launcher func(context.Context, []byte) ([]byte, error)) {
	launcherTokens, requestToken = queue, launcher
}

// inBubble runs body in a synctest bubble, where time is a clock the test
// moves and every wait in this file is exact. The body installs its queue and
// launcher with setLauncher; the package's own are put back only when every
// goroutine of the bubble has ended, so that a caller still running after a
// failed check never meets the real launcher.
func inBubble(t *testing.T, body func(t *testing.T)) {
	t.Helper()
	oldQueue, oldLauncher := launcherTokens, requestToken
	defer func() { launcherTokens, requestToken = oldQueue, oldLauncher }()
	synctest.Test(t, func(t *testing.T) {
		// A body that stops at a failed check leaves its callers waiting on
		// the bubble's clock. Ten minutes of that clock lets every wait in
		// this file run out, so the failure is reported as a failure and
		// not as goroutines left behind.
		defer time.Sleep(10 * time.Minute)
		body(t)
	})
}

// productionQueue is a fresh queue with the limits the real one has.
func productionQueue() *tokenQueue {
	return newTokenQueue(cap(launcherTokens.admitted)-1, launcherTokens.waitTimeout, launcherTokens.mintTimeout)
}

// idle fails the test if the queue still holds a slot of any kind.
func idle(t *testing.T, queue *tokenQueue) {
	t.Helper()
	if len(queue.admitted) != 0 || len(queue.active) != 0 || len(queue.internal) != 0 {
		t.Fatalf("slots left behind: admitted=%d active=%d internal=%d", len(queue.admitted), len(queue.active), len(queue.internal))
	}
}

// launcherCall is one request a fake launcher received.
type launcherCall struct {
	audience string
	nonces   []string
	started  time.Time
}

func (c launcherCall) internal() bool {
	return c.audience == wantPeerAudience || c.audience == wantSealingAudience
}

// fakeLauncher takes a set time for each mint, honours its context, and
// writes down what it was asked and how many mints ran at once.
type fakeLauncher struct {
	took func(call launcherCall) time.Duration

	mu      sync.Mutex
	calls   []launcherCall
	running int
	most    int
}

func (l *fakeLauncher) mint(ctx context.Context, body []byte) ([]byte, error) {
	var request struct {
		Audience string   `json:"audience"`
		Nonces   []string `json:"nonces"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		return nil, err
	}
	call := launcherCall{audience: request.Audience, nonces: request.Nonces, started: time.Now()}
	l.mu.Lock()
	l.calls = append(l.calls, call)
	l.running++
	l.most = max(l.most, l.running)
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.running--
		l.mu.Unlock()
	}()
	select {
	case <-time.After(l.took(call)):
		return append([]byte("signed:"), body...), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *fakeLauncher) seen() []launcherCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.calls)
}

func (l *fakeLauncher) mostAtOnce() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.most
}

// publicMint is what the public /attestation route does. Its caller is told
// apart afterwards by the nonce, which the launcher sees as hex.
func publicMint(ctx context.Context, caller string) ([]byte, error) {
	return GetContext(ctx, []byte("leaf"), []byte("devices"), []byte(caller), nil, nil)
}

func (c launcherCall) from(caller string) bool {
	return !c.internal() && len(c.nonces) > 0 && c.nonces[len(c.nonces)-1] == hex.EncodeToString([]byte(caller))
}

func testBinding(seed byte) (binding [32]byte) {
	for i := range binding {
		binding[i] = seed + byte(i)
	}
	return binding
}

func TestMintBoundTokenSendsOneAudienceAndOneNonce(t *testing.T) {
	var sent []byte
	useLauncher(t, productionQueue(), func(_ context.Context, body []byte) ([]byte, error) {
		sent = bytes.Clone(body)
		return []byte("launcher-answer"), nil
	})
	for _, audience := range []string{wantPeerAudience, wantSealingAudience} {
		for _, binding := range [][32]byte{{}, testBinding(0x00), testBinding(0xe1), sha256.Sum256([]byte(audience))} {
			sent = nil
			token, err := MintBoundToken(t.Context(), audience, binding)
			if err != nil {
				t.Fatalf("MintBoundToken(%q): %v", audience, err)
			}
			if string(token) != "launcher-answer" {
				t.Fatalf("token = %q, want the launcher's answer untouched", token)
			}
			nonce := fmt.Sprintf("%064x", binding[:])
			if want := `{"audience":"` + audience + `","token_type":"OIDC","nonces":["` + nonce + `"]}`; string(sent) != want {
				t.Fatalf("request = %s\nwant      %s", sent, want)
			}
			// The same through a plain map: a decoder built from the
			// production struct would follow a renamed field.
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(sent, &fields); err != nil || len(fields) != 3 {
				t.Fatalf("request %s does not have exactly three fields (%v)", sent, err)
			}
			var nonces []string
			if err := json.Unmarshal(fields["nonces"], &nonces); err != nil || len(nonces) != 1 || nonces[0] != nonce {
				t.Fatalf("nonces = %s, want exactly the binding in lowercase hex", fields["nonces"])
			}
			if len(nonce) != 64 || strings.ToLower(nonce) != nonce {
				t.Fatalf("nonce %q is not 64 lowercase hex digits", nonce)
			}
		}
	}
	idle(t, launcherTokens)
}

func TestMintBoundTokenRefusesEveryOtherAudienceWithoutALauncherCall(t *testing.T) {
	var calls atomic.Int32
	useLauncher(t, productionQueue(), func(context.Context, []byte) ([]byte, error) {
		calls.Add(1)
		return []byte("launcher-answer"), nil
	})
	for _, audience := range []string{
		"",
		" ",
		"quill-cloud",
		"https://sts.googleapis.com",
		"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/provider",
		strings.ToUpper(wantPeerAudience),
		strings.ToUpper(wantSealingAudience),
		"Trustedrouter-Custody-Peer-V1",
		"Trustedrouter-Sealing-Key-V1",
		" " + wantPeerAudience,
		wantPeerAudience + " ",
		wantSealingAudience + "\n",
		"\t" + wantSealingAudience,
		"trustedrouter-custody peer-v1",
		wantPeerAudience + "\x00",
		wantPeerAudience + "x",
		wantPeerAudience[:len(wantPeerAudience)-1],
		wantSealingAudience[1:],
		"trustedrouter-custody-peer-v2",
		"trustedrouter-sealing-key-v2",
		"trustedrouter-custody-peer",
		"trustedrouter-sealing-key",
		wantPeerAudience + "," + wantSealingAudience,
		wantPeerAudience + " " + wantSealingAudience,
		`["` + wantPeerAudience + `"]`,
		"trustedrouter\u2010custody\u2010peer\u2010v1", // hyphens that are not ASCII
	} {
		token, err := MintBoundToken(t.Context(), audience, testBinding(1))
		if err == nil || token != nil {
			t.Fatalf("MintBoundToken(%q) = %q, %v; want a refusal", audience, token, err)
		}
		if errors.Is(err, ErrIssuerUnavailable) || errors.Is(err, ErrBoundTokenBusy) {
			t.Fatalf("MintBoundToken(%q) reported a refused audience as %v", audience, err)
		}
	}
	// A canceled context does not get an unknown audience any further.
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := MintBoundToken(canceled, "quill-cloud", testBinding(1)); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("a refused audience with a canceled context: %v, want the audience refusal", err)
	}
	// A caller that had already given up is told so, and not that the issuer
	// is unavailable: nothing was asked of it.
	if _, err := MintBoundToken(canceled, wantPeerAudience, testBinding(1)); !errors.Is(err, context.Canceled) || errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("a custody audience with a canceled context: %v", err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("the launcher was asked %d times", got)
	}
	idle(t, launcherTokens)
}

func TestPublicAttestationRequestsNeverCarryACustodyAudience(t *testing.T) {
	// Everything a caller of the public route can influence goes into the
	// nonce list, hex-encoded. The audience is fixed, and there are always
	// at least two nonces of the gateway's own in front, so such a token can
	// be neither a custody audience's nor a single-nonce one.
	quietLog(t)
	binding := testBinding(7)
	influence := [][]byte{
		nil, {}, []byte(wantPeerAudience), []byte(wantSealingAudience), binding[:],
		[]byte(`","audience":"` + wantPeerAudience), []byte(`"],"audience":"` + wantSealingAudience + `","x":["`),
	}
	rng := rand.New(rand.NewPCG(0x5ea1ed, 0x20261208)) // #nosec G404 -- fixed test inputs, not a secret.
	for range 40 {
		random := make([]byte, 1+rng.IntN(48))
		for i := range random {
			random[i] = byte(rng.Uint32())
		}
		influence = append(influence, random)
	}
	var sent []byte
	useLauncher(t, productionQueue(), func(_ context.Context, body []byte) ([]byte, error) {
		sent = bytes.Clone(body)
		return []byte("launcher-answer"), nil
	})
	check := func(what string, audience string, nonces []string) {
		t.Helper()
		if audience != "quill-cloud" || audience == wantPeerAudience || audience == wantSealingAudience {
			t.Fatalf("%s: audience = %q, want quill-cloud", what, audience)
		}
		if len(nonces) < 2 {
			t.Fatalf("%s: %d nonces, want the gateway's own two at least", what, len(nonces))
		}
	}
	receiptKey := sha256.Sum256([]byte("receipt key"))
	for i, nonce := range influence {
		for _, channelBinding := range [][]byte{nil, binding[:], influence[(i+1)%len(influence)]} {
			for _, receiptKeyFP := range [][]byte{nil, receiptKey[:]} {
				request, err := buildTokenRequest(nonce, nonce, nonce, channelBinding, receiptKeyFP)
				if err != nil {
					t.Fatalf("buildTokenRequest: %v", err)
				}
				check("buildTokenRequest", request.Audience, request.Nonces)

				// And as the launcher receives it, through the public entry.
				if _, err := GetContext(t.Context(), nonce, nonce, nonce, channelBinding, receiptKeyFP); err != nil {
					t.Fatalf("GetContext: %v", err)
				}
				var wire struct {
					Audience string   `json:"audience"`
					Nonces   []string `json:"nonces"`
				}
				if err := json.Unmarshal(sent, &wire); err != nil {
					t.Fatalf("request %s: %v", sent, err)
				}
				check("GetContext", wire.Audience, wire.Nonces)
			}
		}
	}
}

func TestBoundMintWithAFreeLauncherMintsAtOnceWithinTheMintLimit(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		queue := productionQueue()
		var limit time.Duration
		setLauncher(queue, func(ctx context.Context, body []byte) ([]byte, error) {
			deadline, bounded := ctx.Deadline()
			if !bounded {
				t.Error("the launcher call has no deadline")
			}
			limit = time.Until(deadline)
			return body, nil
		})
		start := time.Now()
		if _, err := MintBoundToken(t.Context(), wantPeerAudience, testBinding(1)); err != nil {
			t.Fatalf("MintBoundToken: %v", err)
		}
		if waited := time.Since(start); waited != 0 {
			t.Fatalf("waited %s for a free launcher", waited)
		}
		if limit != queue.mintTimeout || limit != 30*time.Second {
			t.Fatalf("the launcher call was given %s, want the 30s every mint gets", limit)
		}
		idle(t, queue)

		// A launcher that never answers is given up on after that limit, not
		// after the 90 seconds the whole call may take.
		requestToken = func(ctx context.Context, _ []byte) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		start = time.Now()
		token, err := MintBoundToken(t.Context(), wantSealingAudience, testBinding(2))
		if token != nil || !errors.Is(err, ErrIssuerUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a launcher that never answers: %q, %v", token, err)
		}
		if waited := time.Since(start); waited != 30*time.Second {
			t.Fatalf("gave up after %s, want 30s", waited)
		}
		idle(t, queue)
	})
}

func TestBoundMintDefaultsToNinetySecondsOverall(t *testing.T) {
	for _, tc := range []struct {
		name     string
		deadline time.Duration // zero: the caller sets none
		want     time.Duration
	}{
		{"no deadline of the caller's", 0, 90 * time.Second},
		{"a shorter deadline of the caller's", 5 * time.Second, 5 * time.Second},
		{"a longer deadline of the caller's", 200 * time.Second, 200 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T) {
				queue := productionQueue()
				setLauncher(queue, func(context.Context, []byte) ([]byte, error) {
					t.Error("the launcher was asked while its slot was taken")
					return nil, nil
				})
				queue.active <- struct{}{} // a mint that never ends
				ctx := t.Context()
				if tc.deadline != 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.deadline)
					defer cancel()
				}
				start := time.Now()
				token, err := MintBoundToken(ctx, wantPeerAudience, testBinding(1))
				if token != nil || !errors.Is(err, ErrIssuerUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("MintBoundToken = %q, %v", token, err)
				}
				if waited := time.Since(start); waited != tc.want {
					t.Fatalf("gave up after %s, want %s", waited, tc.want)
				}
				if len(queue.internal) != 0 || len(queue.admitted) != 0 {
					t.Fatal("the bound mint left a slot behind")
				}
			})
		})
	}
}

func TestBoundTokenIsServedNextBehindAFullPublicQueue(t *testing.T) {
	// Public callers arrive every 100 ms, far more than a launcher that takes
	// 700 ms a mint can serve, so the public queue is full throughout. A
	// custody mint that arrives in the middle of it starts as soon as the
	// mint in progress ends; the four public callers already waiting each
	// wait one mint more, in their old order.
	inBubble(t, func(t *testing.T) {
		const mintTakes = 700 * time.Millisecond
		launcher := &fakeLauncher{took: func(launcherCall) time.Duration { return mintTakes }}
		queue := productionQueue()
		setLauncher(queue, launcher.mint)
		start := time.Now()

		type publicCall struct {
			caller            string
			arrived, finished time.Time
			err               error
		}
		var mu sync.Mutex
		var public []*publicCall
		var callers sync.WaitGroup
		arrive := func(caller string) {
			call := &publicCall{caller: caller, arrived: time.Now()}
			mu.Lock()
			public = append(public, call)
			mu.Unlock()
			callers.Go(func() {
				_, err := publicMint(t.Context(), caller)
				mu.Lock()
				call.finished, call.err = time.Now(), err
				mu.Unlock()
			})
		}
		// One caller at 0, then one every 100 ms from 37 ms on: no arrival
		// falls on the instant a mint ends, so the run has one order only.
		arrive("public-first")
		callers.Go(func() {
			time.Sleep(37 * time.Millisecond)
			for i := range 100 {
				arrive(fmt.Sprintf("public-%03d", i))
				time.Sleep(100 * time.Millisecond)
			}
		})

		time.Sleep(3050 * time.Millisecond)
		synctest.Wait()
		if len(queue.admitted) != cap(queue.admitted) || len(queue.active) != 1 {
			t.Fatalf("the public queue is not full when the custody mint arrives: admitted=%d active=%d", len(queue.admitted), len(queue.active))
		}
		arrived := time.Now()
		token, err := MintBoundToken(t.Context(), wantPeerAudience, testBinding(9))
		returned := time.Now()
		if err != nil || !bytes.HasPrefix(token, []byte("signed:")) {
			t.Fatalf("MintBoundToken = %q, %v", token, err)
		}
		callers.Wait()

		calls := launcher.seen()
		at := slices.IndexFunc(calls, launcherCall.internal)
		if at < 1 {
			t.Fatalf("the custody mint is launcher call %d", at)
		}
		// The mint in progress when it arrived, then the custody mint: no
		// public mint started in between.
		inProgress := calls[at-1]
		if inProgress.started.After(arrived) {
			t.Fatalf("a public mint started %s after the custody mint arrived and before it was served", inProgress.started.Sub(arrived))
		}
		if got, want := calls[at].started, inProgress.started.Add(mintTakes); !got.Equal(want) {
			t.Fatalf("the custody mint started at +%s, want +%s: the moment the mint in progress ended", got.Sub(start), want.Sub(start))
		}
		if got, want := returned.Sub(arrived), inProgress.started.Add(2*mintTakes).Sub(arrived); got != want {
			t.Fatalf("the custody mint took %s from arrival, want %s: the rest of one mint and its own", got, want)
		}

		// The public callers that were waiting at that moment come next, in
		// the order they arrived, one mint later than they would have.
		var waiting []string
		refusedMeanwhile := 0
		for _, call := range public {
			started := slices.IndexFunc(calls, func(c launcherCall) bool { return c.from(call.caller) })
			switch {
			case call.err == nil && started < 0:
				t.Fatalf("%s succeeded without a launcher call", call.caller)
			case call.err == nil:
				if wait := calls[started].started.Sub(call.arrived); wait > queue.waitTimeout {
					t.Fatalf("%s waited %s for the launcher, more than its limit", call.caller, wait)
				}
				if call.arrived.Before(arrived) && calls[started].started.After(arrived) {
					waiting = append(waiting, call.caller)
				}
			default:
				// Refused at the door, at once, as a full queue always was.
				if !errors.Is(call.err, ErrIssuerUnavailable) || errors.Is(call.err, context.DeadlineExceeded) || !call.finished.Equal(call.arrived) || started >= 0 {
					t.Fatalf("%s: %v after %s", call.caller, call.err, call.finished.Sub(call.arrived))
				}
				if !call.arrived.Before(arrived) && call.arrived.Before(calls[at].started) {
					refusedMeanwhile++
				}
			}
		}
		if len(waiting) != cap(queue.admitted)-1 {
			t.Fatalf("%d public callers were waiting when the custody mint arrived, want a full queue of %d", len(waiting), cap(queue.admitted)-1)
		}
		for i, caller := range waiting {
			next := calls[at+1+i]
			if !next.from(caller) {
				t.Fatalf("launcher call %d after the custody mint is not %s, who was number %d in line", i+1, caller, i+1)
			}
			if want := calls[at].started.Add(time.Duration(i+1) * mintTakes); !next.started.Equal(want) {
				t.Fatalf("%s started at +%s, want +%s", caller, next.started.Sub(start), want.Sub(start))
			}
		}
		if refusedMeanwhile == 0 {
			t.Fatal("no public caller was turned away while the custody mint waited: the queue was not full")
		}
		if most := launcher.mostAtOnce(); most != 1 {
			t.Fatalf("%d mints ran at once", most)
		}
		idle(t, queue)
	})
}

func TestPublicCallerThatGivesUpItsTurnKeepsItsOwnWaitLimit(t *testing.T) {
	for _, tc := range []struct {
		name         string
		custodyTakes time.Duration
		wantErr      bool
		wantWait     time.Duration // of the public caller that gave up its turn
		wantOrder    string
	}{
		// 10 s behind the first mint, 1 s for the custody mint, then its own 10 s.
		{"a quick custody mint", time.Second, false, 20500 * time.Millisecond, "public-0 custody public-1"},
		// Its 15 s run out while the custody mint, which it let go first, is
		// still running. It never reaches the launcher.
		{"a slow custody mint", 10 * time.Second, true, 15 * time.Second, "public-0 custody"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T) {
				launcher := &fakeLauncher{took: func(call launcherCall) time.Duration {
					if call.internal() {
						return tc.custodyTakes
					}
					return 10 * time.Second
				}}
				queue := productionQueue()
				setLauncher(queue, launcher.mint)

				first := make(chan error, 1)
				go func() { _, err := publicMint(t.Context(), "public-0"); first <- err }()
				time.Sleep(500 * time.Millisecond)
				type outcome struct {
					err    error
					waited time.Duration
				}
				second := make(chan outcome, 1)
				go func() {
					began := time.Now()
					_, err := publicMint(t.Context(), "public-1")
					second <- outcome{err, time.Since(began)}
				}()
				time.Sleep(500 * time.Millisecond)
				custody := make(chan error, 1)
				go func() { _, err := MintBoundToken(t.Context(), wantSealingAudience, testBinding(3)); custody <- err }()

				if err := <-first; err != nil {
					t.Fatalf("the mint in progress: %v", err)
				}
				got := <-second
				if got.waited != tc.wantWait {
					t.Fatalf("the caller that gave up its turn returned after %s, want %s", got.waited, tc.wantWait)
				}
				if tc.wantErr {
					// The error a caller gets behind any slow mint: nothing new.
					if !errors.Is(got.err, ErrIssuerUnavailable) || !errors.Is(got.err, context.DeadlineExceeded) || errors.Is(got.err, ErrBoundTokenBusy) {
						t.Fatalf("the caller that gave up its turn: %v", got.err)
					}
				} else if got.err != nil {
					t.Fatalf("the caller that gave up its turn: %v", got.err)
				}
				if err := <-custody; err != nil {
					t.Fatalf("the custody mint: %v", err)
				}
				var order []string
				for _, call := range launcher.seen() {
					switch {
					case call.internal():
						order = append(order, "custody")
					case call.from("public-0"):
						order = append(order, "public-0")
					case call.from("public-1"):
						order = append(order, "public-1")
					}
				}
				if strings.Join(order, " ") != tc.wantOrder {
					t.Fatalf("launcher calls = %v, want %s", order, tc.wantOrder)
				}
				if most := launcher.mostAtOnce(); most != 1 {
					t.Fatalf("%d mints ran at once", most)
				}
				synctest.Wait()
				idle(t, queue)
				// The slot the custody mint ended with is free for the next caller.
				began := time.Now()
				if _, err := publicMint(t.Context(), "public-2"); err != nil || time.Since(began) != 10*time.Second {
					t.Fatalf("the next public caller: %v after %s", err, time.Since(began))
				}
			})
		})
	}
}

func TestPublicCallerWaitsForARunningBoundMint(t *testing.T) {
	for _, tc := range []struct {
		name         string
		custodyTakes time.Duration
		wantErr      bool
		wantWait     time.Duration
	}{
		{"a mint that ends inside the caller's wait limit", 5 * time.Second, false, 4*time.Second + 700*time.Millisecond},
		{"a mint that outlasts the caller's wait limit", 20 * time.Second, true, 15 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T) {
				launcher := &fakeLauncher{took: func(call launcherCall) time.Duration {
					if call.internal() {
						return tc.custodyTakes
					}
					return 700 * time.Millisecond
				}}
				queue := productionQueue()
				setLauncher(queue, launcher.mint)
				custody := make(chan error, 1)
				go func() { _, err := MintBoundToken(t.Context(), wantPeerAudience, testBinding(4)); custody <- err }()
				time.Sleep(time.Second)

				began := time.Now()
				_, err := publicMint(t.Context(), "public-0")
				if waited := time.Since(began); waited != tc.wantWait {
					t.Fatalf("the public caller returned after %s, want %s", waited, tc.wantWait)
				}
				if tc.wantErr != (err != nil) || (err != nil && (!errors.Is(err, ErrIssuerUnavailable) || !errors.Is(err, context.DeadlineExceeded))) {
					t.Fatalf("the public caller: %v", err)
				}
				if err := <-custody; err != nil {
					t.Fatalf("the custody mint: %v", err)
				}
				if most := launcher.mostAtOnce(); most != 1 {
					t.Fatalf("%d mints ran at once", most)
				}
				idle(t, queue)
			})
		})
	}
}

func TestSecondConcurrentBoundMintIsRefusedAsBusy(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		launcher := &fakeLauncher{took: func(launcherCall) time.Duration { return 10 * time.Second }}
		queue := productionQueue()
		setLauncher(queue, launcher.mint)
		busy := func(when string) {
			t.Helper()
			began := time.Now()
			token, err := MintBoundToken(t.Context(), wantSealingAudience, testBinding(6))
			if token != nil || !errors.Is(err, ErrBoundTokenBusy) || errors.Is(err, ErrIssuerUnavailable) {
				t.Fatalf("a second bound mint %s: %q, %v; want busy", when, token, err)
			}
			if waited := time.Since(began); waited != 0 {
				t.Fatalf("a second bound mint %s was refused after %s, want at once", when, waited)
			}
		}

		// A public mint is in progress, so the first bound mint has to wait.
		public := make(chan error, 1)
		go func() { _, err := publicMint(t.Context(), "public-0"); public <- err }()
		synctest.Wait()
		first := make(chan error, 1)
		go func() { _, err := MintBoundToken(t.Context(), wantPeerAudience, testBinding(5)); first <- err }()
		synctest.Wait()
		busy("while the first waits")
		time.Sleep(15 * time.Second) // the public mint is over; the first bound mint runs
		busy("while the first runs")
		if err := <-public; err != nil {
			t.Fatalf("the public mint: %v", err)
		}
		if err := <-first; err != nil {
			t.Fatalf("the first bound mint: %v", err)
		}
		// Only one of them ever counted against the launcher.
		internal := 0
		for _, call := range launcher.seen() {
			if call.internal() {
				internal++
			}
		}
		if internal != 1 || len(launcher.seen()) != 2 {
			t.Fatalf("launcher calls = %d, of them %d bound; want 2 and 1", len(launcher.seen()), internal)
		}
		idle(t, queue)
		// Afterwards the lane is free again.
		if _, err := MintBoundToken(t.Context(), wantSealingAudience, testBinding(6)); err != nil {
			t.Fatalf("a bound mint after the first ended: %v", err)
		}
		idle(t, queue)
	})
}

func TestBoundMintCanceledWhileWaitingMakesNoLauncherCall(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		launcher := &fakeLauncher{took: func(launcherCall) time.Duration { return 10 * time.Second }}
		queue := productionQueue()
		setLauncher(queue, launcher.mint)
		public := make(chan error, 2)
		go func() { _, err := publicMint(t.Context(), "public-0"); public <- err }()
		synctest.Wait()
		go func() { _, err := publicMint(t.Context(), "public-1"); public <- err }()
		synctest.Wait()

		ctx, cancel := context.WithCancel(t.Context())
		custody := make(chan error, 1)
		began := time.Now()
		go func() { _, err := MintBoundToken(ctx, wantPeerAudience, testBinding(5)); custody <- err }()
		time.Sleep(2 * time.Second)
		cancel()
		err := <-custody
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrIssuerUnavailable) {
			t.Fatalf("the canceled bound mint: %v", err)
		}
		if waited := time.Since(began); waited != 2*time.Second {
			t.Fatalf("the canceled bound mint returned after %s, want 2s", waited)
		}
		if len(queue.internal) != 0 {
			t.Fatal("the canceled bound mint still holds the lane")
		}
		// The public callers go on as if it had never come.
		for range 2 {
			if err := <-public; err != nil {
				t.Fatalf("a public mint: %v", err)
			}
		}
		if waited := time.Since(began); waited != 20*time.Second {
			t.Fatalf("the two public mints ended after %s, want 20s", waited)
		}
		for _, call := range launcher.seen() {
			if call.internal() {
				t.Fatal("the launcher was asked for the canceled bound mint")
			}
		}
		if got := len(launcher.seen()); got != 2 {
			t.Fatalf("launcher calls = %d, want the two public ones", got)
		}
		idle(t, queue)
	})
}

// lateCancel is a context that reports cancellation only when asked the
// second time: after the wait for the slot, not before it. Its Done channel
// never closes, so the wait itself cannot see it.
type lateCancel struct {
	context.Context
	asked atomic.Int32
}

func (c *lateCancel) Done() <-chan struct{} { return nil }

func (c *lateCancel) Err() error {
	if c.asked.Add(1) == 1 {
		return nil
	}
	return context.Canceled
}

func TestBoundMintCanceledAsItIsGivenTheSlotLeaksNothing(t *testing.T) {
	// The public caller at the head of the line gives its turn to a bound
	// mint whose context ends at that very moment. The bound mint must not
	// reach the launcher, and the slot must go back: both public callers
	// proceed.
	inBubble(t, func(t *testing.T) {
		launcher := &fakeLauncher{took: func(launcherCall) time.Duration { return 4 * time.Second }}
		queue := productionQueue()
		setLauncher(queue, launcher.mint)
		public := make(chan error, 3)
		for i := range 3 {
			go func() { _, err := publicMint(t.Context(), fmt.Sprintf("public-%d", i)); public <- err }()
			synctest.Wait()
		}
		custody := make(chan error, 1)
		go func() {
			_, err := queue.mintInternal(&lateCancel{Context: t.Context()}, []byte(`{"audience":"`+wantPeerAudience+`"}`))
			custody <- err
		}()
		began := time.Now()
		err := <-custody
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrIssuerUnavailable) {
			t.Fatalf("the bound mint: %v", err)
		}
		if waited := time.Since(began); waited != 4*time.Second {
			t.Fatalf("the bound mint returned after %s, want 4s: when the mint in progress ended", waited)
		}
		for range 3 {
			if err := <-public; err != nil {
				t.Fatalf("a public mint: %v", err)
			}
		}
		if waited := time.Since(began); waited != 12*time.Second {
			t.Fatalf("the three public mints ended after %s, want 12s", waited)
		}
		// Each public caller reached the launcher once, and nobody else did.
		// (Their order is not checked: a bound mint that ends the instant it
		// begins can return the slot before the caller that gave it up has
		// started to wait for it, and then that caller queues again.)
		calls := launcher.seen()
		for i := range 3 {
			caller := fmt.Sprintf("public-%d", i)
			if n := len(slices.DeleteFunc(slices.Clone(calls), func(c launcherCall) bool { return !c.from(caller) })); n != 1 {
				t.Fatalf("%s reached the launcher %d times, want once", caller, n)
			}
		}
		if len(calls) != 3 {
			t.Fatalf("launcher calls = %d, want the three public ones", len(calls))
		}
		if most := launcher.mostAtOnce(); most != 1 {
			t.Fatalf("%d mints ran at once", most)
		}
		idle(t, queue)
	})

	// The same moment reached by the clock: the bound mint's deadline is the
	// instant the mint in progress ends. Either may win; nothing may leak and
	// no public caller may be left behind either way.
	t.Run("a deadline at the instant the slot frees", func(t *testing.T) {
		inBubble(t, func(t *testing.T) {
			launcher := &fakeLauncher{took: func(launcherCall) time.Duration { return 4 * time.Second }}
			queue := productionQueue()
			setLauncher(queue, launcher.mint)
			public := make(chan error, 3)
			for i := range 3 {
				go func() { _, err := publicMint(t.Context(), fmt.Sprintf("public-%d", i)); public <- err }()
				synctest.Wait()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			token, err := MintBoundToken(ctx, wantPeerAudience, testBinding(5))
			if token != nil || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrIssuerUnavailable) {
				t.Fatalf("the bound mint: %q, %v", token, err)
			}
			for range 3 {
				if err := <-public; err != nil {
					t.Fatalf("a public mint: %v", err)
				}
			}
			if most := launcher.mostAtOnce(); most != 1 {
				t.Fatalf("%d mints ran at once", most)
			}
			idle(t, queue)
		})
	})
}

func TestBoundMintLogLinesNameTheLaneAndNothingElse(t *testing.T) {
	var mu sync.Mutex
	var lines bytes.Buffer
	oldOutput, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return lines.Write(p)
	}))
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(oldOutput)
		log.SetFlags(oldFlags)
	})
	logged := func() []string {
		mu.Lock()
		defer mu.Unlock()
		defer lines.Reset()
		return strings.Split(strings.TrimSuffix(lines.String(), "\n"), "\n")
	}

	binding := testBinding(0x40)
	nonce := hex.EncodeToString(binding[:])
	const answer = "launcher-answer-to-keep-out-of-logs"
	inBubble(t, func(t *testing.T) {
		queue := productionQueue()
		setLauncher(queue, func(context.Context, []byte) ([]byte, error) {
			time.Sleep(250 * time.Millisecond)
			return []byte(answer), nil
		})
		check := func(want ...string) {
			t.Helper()
			got := logged()
			if !slices.Equal(got, want) {
				t.Fatalf("log lines = %q\nwant        %q", got, want)
			}
		}

		if _, err := MintBoundToken(t.Context(), wantPeerAudience, binding); err != nil {
			t.Fatal(err)
		}
		check("attestation.gcp_issuer outcome=ok queue_ms=0 issuer_ms=250 lane=internal")

		// Busy, behind a bound mint that waits for a public one.
		public := make(chan error, 1)
		go func() { _, err := publicMint(t.Context(), "public-0"); public <- err }()
		synctest.Wait()
		first := make(chan error, 1)
		go func() { _, err := MintBoundToken(t.Context(), wantSealingAudience, binding); first <- err }()
		synctest.Wait()
		if _, err := MintBoundToken(t.Context(), wantPeerAudience, binding); !errors.Is(err, ErrBoundTokenBusy) {
			t.Fatal(err)
		}
		check("attestation.gcp_issuer outcome=busy lane=internal")
		if err := <-public; err != nil {
			t.Fatal(err)
		}
		if err := <-first; err != nil {
			t.Fatal(err)
		}
		// The public line is the one it always was: no lane on it.
		check("attestation.gcp_issuer outcome=ok queue_ms=0 issuer_ms=250",
			"attestation.gcp_issuer outcome=ok queue_ms=250 issuer_ms=250 lane=internal")

		// Out of time while waiting.
		queue.active <- struct{}{}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		if _, err := MintBoundToken(ctx, wantPeerAudience, binding); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		check("attestation.gcp_issuer outcome=queue_timeout queue_ms=3000 lane=internal")
		<-queue.active

		// A launcher that fails, one that never answers, and a canceled caller.
		requestToken = func(context.Context, []byte) ([]byte, error) {
			time.Sleep(40 * time.Millisecond)
			return nil, errors.New("launcher said: " + wantPeerAudience + " " + nonce)
		}
		if _, err := MintBoundToken(t.Context(), wantPeerAudience, binding); !errors.Is(err, ErrIssuerUnavailable) {
			t.Fatal(err)
		}
		check("attestation.gcp_issuer outcome=issuer_error queue_ms=0 issuer_ms=40 lane=internal")
		requestToken = func(ctx context.Context, _ []byte) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if _, err := MintBoundToken(t.Context(), wantPeerAudience, binding); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		check("attestation.gcp_issuer outcome=issuer_timeout queue_ms=0 issuer_ms=30000 lane=internal")
		canceling, cancelNow := context.WithCancel(t.Context())
		go func() {
			time.Sleep(time.Second)
			cancelNow()
		}()
		if _, err := MintBoundToken(canceling, wantPeerAudience, binding); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		check("attestation.gcp_issuer outcome=canceled queue_ms=0 issuer_ms=1000 lane=internal")
		idle(t, queue)
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// quietLog drops the launcher queue's log lines for a test that mints many
// times.
func quietLog(t *testing.T) {
	t.Helper()
	old := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(old) })
}

func TestLauncherLanesNeverMintTwoAtOnceUnderLoad(t *testing.T) {
	// Real goroutines and a launcher that answers at once: the orders in
	// which callers meet are left to the scheduler. Whatever they are, one
	// mint runs at a time, every bound mint is served, every answer goes to
	// its own caller, and no slot is left behind.
	quietLog(t)
	queue := newTokenQueue(4, 30*time.Second, 30*time.Second)
	var running, overlaps, mints atomic.Int32
	useLauncher(t, queue, func(_ context.Context, body []byte) ([]byte, error) {
		if running.Add(1) != 1 {
			overlaps.Add(1)
		}
		mints.Add(1)
		runtime.Gosched()
		running.Add(-1)
		return bytes.Clone(body), nil
	})
	const rounds = 300
	var callers sync.WaitGroup
	var turnedAway atomic.Int32
	for worker := range 8 {
		callers.Go(func() {
			for round := range rounds {
				caller := fmt.Sprintf("public-%d-%d", worker, round)
				token, err := publicMint(t.Context(), caller)
				if err != nil {
					if !errors.Is(err, ErrIssuerUnavailable) {
						t.Errorf("%s: %v", caller, err)
					}
					turnedAway.Add(1)
					continue
				}
				if !bytes.Contains(token, []byte(hex.EncodeToString([]byte(caller)))) {
					t.Errorf("%s was given another caller's answer", caller)
				}
			}
		})
	}
	callers.Go(func() {
		for round := range rounds {
			binding := sha256.Sum256(fmt.Append(nil, "binding ", round))
			token, err := MintBoundToken(t.Context(), wantPeerAudience, binding)
			if err != nil {
				t.Errorf("bound mint %d: %v", round, err)
				return
			}
			if !bytes.Contains(token, []byte(hex.EncodeToString(binding[:]))) {
				t.Errorf("bound mint %d was given another caller's answer", round)
			}
		}
	})
	callers.Wait()
	if overlaps.Load() != 0 {
		t.Fatalf("%d mints started while another was running", overlaps.Load())
	}
	if got, want := mints.Load(), int32(8*rounds+rounds)-turnedAway.Load(); got != want {
		t.Fatalf("launcher calls = %d, want %d", got, want)
	}
	idle(t, queue)
}

func TestPublicLenderMintsBetweenSequentialBoundMints(t *testing.T) {
	// Public mints take 1 s and custody mints 8 s. P0 is minting, P1 waits,
	// and custody asks for two tokens in a row. P1 lends its slot to the first
	// custody mint, receives the slot straight back at 9 s, and mints before
	// the second custody mint starts; P1 never lends the returned slot again.
	inBubble(t, func(t *testing.T) {
		launcher := &fakeLauncher{took: func(call launcherCall) time.Duration {
			if call.internal() {
				return 8 * time.Second
			}
			return time.Second
		}}
		queue := productionQueue()
		setLauncher(queue, launcher.mint)
		start := time.Now()

		public := make([]chan error, 2)
		for i := range 2 {
			public[i] = make(chan error, 1)
			go func() { _, err := publicMint(t.Context(), fmt.Sprintf("public-%d", i)); public[i] <- err }()
			synctest.Wait()
		}
		for _, aud := range []string{wantPeerAudience, wantSealingAudience} {
			if _, err := MintBoundToken(t.Context(), aud, testBinding(1)); err != nil {
				t.Fatalf("custody %s: %v", aud, err)
			}
		}
		for i, ch := range public {
			if err := <-ch; err != nil {
				t.Fatalf("public-%d: %v", i, err)
			}
		}

		calls := launcher.seen()
		if len(calls) != 4 {
			t.Fatalf("launcher calls = %d, want 4", len(calls))
		}
		if !calls[0].from("public-0") || !calls[1].internal() || !calls[2].from("public-1") || !calls[3].internal() {
			t.Fatalf("unexpected call order: %+v", calls)
		}
		if got, want := calls[2].started.Sub(start), 9*time.Second; got != want {
			t.Fatalf("public-1 started at +%s, want +%s", got, want)
		}
		if most := launcher.mostAtOnce(); most != 1 {
			t.Fatalf("%d mints ran at once", most)
		}
		idle(t, queue)
	})
}

func TestHandbackWaitsForLenderBeforeReleasingSlot(t *testing.T) {
	t.Run("lender held before its wait", func(t *testing.T) {
		oldAfterYield := afterYieldForTest
		defer func() { afterYieldForTest = oldAfterYield }()

		inBubble(t, func(t *testing.T) {
			lent := make(chan struct{}, 1)
			resumeLender := make(chan struct{})
			var resumeOnce sync.Once
			resume := func() { resumeOnce.Do(func() { close(resumeLender) }) }
			defer resume()
			afterYieldForTest = func() {
				lent <- struct{}{}
				<-resumeLender
			}
			launcher := &fakeLauncher{took: func(launcherCall) time.Duration { return 8 * time.Second }}
			queue := productionQueue()
			setLauncher(queue, launcher.mint)
			start := time.Now()

			results := make([]chan error, 3)
			for i := range 3 {
				results[i] = make(chan error, 1)
				go func() { _, err := publicMint(t.Context(), fmt.Sprintf("public-%d", i)); results[i] <- err }()
				synctest.Wait()
			}
			custody := make(chan error, 1)
			go func() {
				_, err := queue.mintInternal(&lateCancel{Context: t.Context()}, []byte(`{"audience":"`+wantPeerAudience+`"}`))
				custody <- err
			}()

			// Wait until P0 ends at 8 s and P1 has lent the slot and paused
			// right before its select; custody then cancels and enters endInternal.
			<-lent
			synctest.Wait()

			select {
			case err := <-custody:
				t.Fatalf("custody finished before the lender resumed: %v", err)
			default:
			}
			if len(queue.active) != 1 || len(queue.internal) != 1 {
				t.Fatalf("slot or internal lane released early: active=%d internal=%d", len(queue.active), len(queue.internal))
			}
			if _, err := MintBoundToken(t.Context(), wantSealingAudience, testBinding(2)); !errors.Is(err, ErrBoundTokenBusy) {
				t.Fatalf("second custody mint while hand-back pending = %v, want ErrBoundTokenBusy", err)
			}
			if got := len(launcher.seen()); got != 1 {
				t.Fatalf("another caller reached the launcher while lender was held: %d calls", got)
			}

			resume()
			if err := <-custody; !errors.Is(err, context.Canceled) || !errors.Is(err, ErrIssuerUnavailable) {
				t.Fatalf("custody result: %v", err)
			}
			if err := <-results[0]; err != nil {
				t.Fatalf("public-0: %v", err)
			}
			if err := <-results[1]; err != nil {
				t.Fatalf("public-1 lost its slot: %v", err)
			}
			if err := <-results[2]; !errors.Is(err, ErrIssuerUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("public-2: %v, want queue timeout behind public-1", err)
			}

			calls := launcher.seen()
			if len(calls) != 2 || !calls[0].from("public-0") || !calls[1].from("public-1") {
				t.Fatalf("unexpected launcher calls: %+v", calls)
			}
			if got, want := calls[1].started.Sub(start), 8*time.Second; got != want {
				t.Fatalf("public-1 started at +%s, want +%s", got, want)
			}
			if most := launcher.mostAtOnce(); most != 1 {
				t.Fatalf("%d mints ran at once", most)
			}
			idle(t, queue)
		})
	})

	t.Run("immediate custody cancellation without hook", func(t *testing.T) {
		inBubble(t, func(t *testing.T) {
			launcher := &fakeLauncher{took: func(launcherCall) time.Duration { return 8 * time.Second }}
			queue := productionQueue()
			setLauncher(queue, launcher.mint)

			results := make([]chan error, 3)
			for i := range 3 {
				results[i] = make(chan error, 1)
				go func() { _, err := publicMint(t.Context(), fmt.Sprintf("public-%d", i)); results[i] <- err }()
				synctest.Wait()
			}
			_, err := queue.mintInternal(&lateCancel{Context: t.Context()}, []byte(`{"audience":"`+wantPeerAudience+`"}`))
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("custody result: %v", err)
			}
			for i, ch := range results {
				err := <-ch
				if i < 2 && err != nil {
					t.Errorf("public-%d lost its token: %v", i, err)
				}
			}
			calls := launcher.seen()
			if len(calls) < 2 || !calls[0].from("public-0") || !calls[1].from("public-1") {
				t.Fatalf("unexpected launcher calls: %+v", calls)
			}
			if most := launcher.mostAtOnce(); most != 1 {
				t.Fatalf("%d mints ran at once", most)
			}
			idle(t, queue)
		})
	})

	t.Run("endInternal holds slot until lender receives or gives up", func(t *testing.T) {
		inBubble(t, func(t *testing.T) {
			queue := newTokenQueue(4, 15*time.Second, 30*time.Second)

			// Live lender that is not receiving yet: slot stays held until it receives.
			queue.active <- struct{}{}
			waitCtx, cancelWait := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancelWait()
			loan := slotLoan{back: make(chan struct{}), done: waitCtx.Done()}
			done := make(chan struct{})
			go func() {
				queue.endInternal(loan)
				close(done)
			}()
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("endInternal returned before the lender received or timed out")
			default:
			}
			if len(queue.active) != 1 {
				t.Fatal("live lender's reserved slot was released before it resumed")
			}
			<-loan.back
			<-done
			if len(queue.active) != 1 {
				t.Fatal("slot was released even though the lender took it back")
			}
			<-queue.active

			// Lender whose wait runs out without receiving: slot is released then.
			queue.active <- struct{}{}
			waitCtx2, cancelWait2 := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancelWait2()
			loan2 := slotLoan{back: make(chan struct{}), done: waitCtx2.Done()}
			done2 := make(chan struct{})
			began := time.Now()
			go func() {
				queue.endInternal(loan2)
				close(done2)
			}()
			synctest.Wait()
			if len(queue.active) != 1 {
				t.Fatal("slot was released before lender's wait ended")
			}
			<-done2
			if waited := time.Since(began); waited != 5*time.Second {
				t.Fatalf("endInternal released after %s, want 5s", waited)
			}
			idle(t, queue)
		})
	})
}

func TestLenderWaitTimeoutReleasesSlotAfterBoundMint(t *testing.T) {
	t.Run("while custody mint is running", func(t *testing.T) {
		inBubble(t, func(t *testing.T) {
			launcher := &fakeLauncher{took: func(call launcherCall) time.Duration {
				if call.internal() {
					return 12 * time.Second
				}
				return 6 * time.Second
			}}
			queue := productionQueue()
			setLauncher(queue, launcher.mint)

			p0 := make(chan error, 1)
			go func() { _, err := publicMint(t.Context(), "public-0"); p0 <- err }()
			synctest.Wait()
			p1 := make(chan error, 1)
			go func() { _, err := publicMint(t.Context(), "public-1"); p1 <- err }()
			synctest.Wait()
			custody := make(chan error, 1)
			go func() { _, err := MintBoundToken(t.Context(), wantPeerAudience, testBinding(7)); custody <- err }()

			if err := <-p0; err != nil {
				t.Fatalf("public-0: %v", err)
			}
			err := <-p1
			if !errors.Is(err, ErrIssuerUnavailable) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrBoundTokenBusy) {
				t.Fatalf("public-1: %v, want queue timeout", err)
			}
			if err := <-custody; err != nil {
				t.Fatalf("custody: %v", err)
			}
			synctest.Wait()
			idle(t, queue)

			// The slot is free again afterwards.
			began := time.Now()
			if _, err := publicMint(t.Context(), "public-2"); err != nil || time.Since(began) != 6*time.Second {
				t.Fatalf("follow-up public mint: %v after %s", err, time.Since(began))
			}
			if most := launcher.mostAtOnce(); most != 1 {
				t.Fatalf("%d mints ran at once", most)
			}
			idle(t, queue)
		})
	})

	t.Run("while lender is held past its wait limit", func(t *testing.T) {
		oldAfterYield := afterYieldForTest
		defer func() { afterYieldForTest = oldAfterYield }()

		inBubble(t, func(t *testing.T) {
			lent := make(chan struct{}, 1)
			resumeLender := make(chan struct{})
			var resumeOnce sync.Once
			resume := func() { resumeOnce.Do(func() { close(resumeLender) }) }
			defer resume()
			afterYieldForTest = func() {
				lent <- struct{}{}
				<-resumeLender
			}
			launcher := &fakeLauncher{took: func(launcherCall) time.Duration { return 6 * time.Second }}
			queue := productionQueue()
			setLauncher(queue, launcher.mint)
			start := time.Now()

			p0 := make(chan error, 1)
			go func() { _, err := publicMint(t.Context(), "public-0"); p0 <- err }()
			synctest.Wait()
			p1 := make(chan error, 1)
			go func() { _, err := publicMint(t.Context(), "public-1"); p1 <- err }()
			synctest.Wait()
			custody := make(chan error, 1)
			go func() {
				_, err := queue.mintInternal(&lateCancel{Context: t.Context()}, []byte(`{"audience":"`+wantPeerAudience+`"}`))
				custody <- err
			}()

			<-lent
			// Do not resume P1 yet: custody must unblock at P1's 15 s wait limit
			// and release both active and internal.
			if err := <-custody; !errors.Is(err, context.Canceled) {
				t.Fatalf("custody: %v", err)
			}
			if got, want := time.Since(start), 15*time.Second; got != want {
				t.Fatalf("custody unblocked at +%s, want +%s", got, want)
			}
			if err := <-p0; err != nil {
				t.Fatalf("public-0: %v", err)
			}
			if len(queue.active) != 0 || len(queue.internal) != 0 {
				t.Fatalf("slots left behind after lender deadline: active=%d internal=%d", len(queue.active), len(queue.internal))
			}

			// Resume P1 after endInternal already released the slot: P1 must see
			// waitCtx.Done() and never touch active.
			resume()
			if err := <-p1; !errors.Is(err, ErrIssuerUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("public-1: %v, want queue timeout", err)
			}
			idle(t, queue)

			// Follow-up mint succeeds cleanly.
			if _, err := publicMint(t.Context(), "public-2"); err != nil {
				t.Fatalf("follow-up public mint: %v", err)
			}
			idle(t, queue)
		})
	})
}

func TestLenderWaitEndingAtHandbackLeaksNothing(t *testing.T) {
	t.Run("exact deadline at hand-back", func(t *testing.T) {
		inBubble(t, func(t *testing.T) {
			launcher := &fakeLauncher{took: func(call launcherCall) time.Duration {
				if call.internal() {
					return 10 * time.Second
				}
				return 5 * time.Second
			}}
			queue := productionQueue()
			setLauncher(queue, launcher.mint)

			p0 := make(chan error, 1)
			go func() { _, err := publicMint(t.Context(), "public-0"); p0 <- err }()
			synctest.Wait()
			p1 := make(chan error, 1)
			go func() { _, err := publicMint(t.Context(), "public-1"); p1 <- err }()
			synctest.Wait()
			// Custody starts at 5 s and ends at 15 s: the exact instant P1's
			// 15 s wait limit expires.
			custody := make(chan error, 1)
			go func() { _, err := MintBoundToken(t.Context(), wantSealingAudience, testBinding(8)); custody <- err }()

			if err := <-p0; err != nil {
				t.Fatalf("public-0: %v", err)
			}
			if err := <-custody; err != nil {
				t.Fatalf("custody: %v", err)
			}
			// Either outcome is valid when the deadline and hand-back fall on
			// the same instant: P1 either wins the slot and mints or times out.
			// Neither may leak a slot or overlap another mint.
			if err := <-p1; err != nil && (!errors.Is(err, ErrIssuerUnavailable) || !errors.Is(err, context.DeadlineExceeded)) {
				t.Fatalf("public-1: unexpected error %v", err)
			}
			synctest.Wait()
			if most := launcher.mostAtOnce(); most != 1 {
				t.Fatalf("%d mints ran at once", most)
			}
			idle(t, queue)

			if _, err := publicMint(t.Context(), "public-2"); err != nil {
				t.Fatalf("follow-up public mint: %v", err)
			}
			idle(t, queue)
		})
	})

	t.Run("caller cancellation racing hand-back", func(t *testing.T) {
		quietLog(t)
		oldQueue, oldLauncher := launcherTokens, requestToken
		defer func() { setLauncher(oldQueue, oldLauncher) }()
		const rounds = 50
		for round := range rounds {
			queue := newTokenQueue(4, 15*time.Second, 30*time.Second)
			var running, overlaps atomic.Int32
			p0Started := make(chan struct{})
			releaseP0 := make(chan struct{})
			custodyStarted := make(chan struct{})
			releaseCustody := make(chan struct{})

			setLauncher(queue, func(ctx context.Context, body []byte) ([]byte, error) {
				if running.Add(1) != 1 {
					overlaps.Add(1)
				}
				defer running.Add(-1)
				switch {
				case bytes.Contains(body, []byte(hex.EncodeToString([]byte("public-0")))):
					close(p0Started)
					<-releaseP0
				case bytes.Contains(body, []byte(wantPeerAudience)):
					close(custodyStarted)
					<-releaseCustody
				}
				return bytes.Clone(body), nil
			})

			p0 := make(chan error, 1)
			go func() { _, err := publicMint(t.Context(), "public-0"); p0 <- err }()
			<-p0Started

			ctx1, cancel1 := context.WithCancel(t.Context())
			p1 := make(chan error, 1)
			go func() { _, err := publicMint(ctx1, "public-1"); p1 <- err }()
			waitFor(t, "public-1 admitted", func() bool { return len(queue.admitted) == 2 })
			runtime.Gosched()

			custody := make(chan error, 1)
			go func() {
				_, err := MintBoundToken(t.Context(), wantPeerAudience, testBinding(byte(round)))
				custody <- err
			}()
			waitFor(t, "custody waiting", func() bool { return len(queue.internal) == 1 })

			close(releaseP0)
			<-custodyStarted

			// Race the lender's cancellation directly against custody finishing.
			if round%2 == 0 {
				go cancel1()
				close(releaseCustody)
			} else {
				go close(releaseCustody)
				cancel1()
			}

			if err := <-p0; err != nil {
				t.Fatalf("round %d public-0: %v", round, err)
			}
			if err := <-custody; err != nil {
				t.Fatalf("round %d custody: %v", round, err)
			}
			if err := <-p1; err != nil && (!errors.Is(err, ErrIssuerUnavailable) || !errors.Is(err, context.Canceled)) {
				t.Fatalf("round %d public-1: unexpected error %v", round, err)
			}
			if overlaps.Load() != 0 {
				t.Fatalf("round %d: %d overlapping mints", round, overlaps.Load())
			}
			idle(t, queue)

			// Confirm the slot is free afterwards.
			if _, err := publicMint(t.Context(), "public-after"); err != nil {
				t.Fatalf("round %d follow-up public mint: %v", round, err)
			}
			idle(t, queue)
		}
	})
}
