//go:build cloud_gcp

package attestation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestTwoPublicWaitersBetweenSequentialCustodyMints(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		launcher := &fakeLauncher{took: func(c launcherCall) time.Duration {
			if c.internal() {
				return 8 * time.Second
			}
			return time.Second
		}}
		q := productionQueue()
		setLauncher(q, launcher.mint)
		start := time.Now()
		done := make(chan error, 3)
		for i := range 3 {
			go func() { _, err := publicMint(t.Context(), fmt.Sprintf("P%d", i)); done <- err }()
			synctest.Wait()
		}
		for _, aud := range []string{wantPeerAudience, wantSealingAudience} {
			if _, err := MintBoundToken(t.Context(), aud, testBinding(1)); err != nil {
				t.Fatal(err)
			}
		}
		for range 3 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		calls := launcher.seen()
		if len(calls) != 5 || !calls[2].from("P1") || !calls[3].from("P2") || calls[3].started.Sub(start) != 10*time.Second {
			t.Fatalf("second public waiter must start at 10s after one custody mint: %+v", calls)
		}
		idle(t, q)
	})
}

func TestDropCredentialAndBoundMintShareCustodyBudget(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		launcher := &fakeLauncher{took: func(c launcherCall) time.Duration {
			if c.internal() || c.audience == "drop" {
				return 5 * time.Second
			}
			return time.Second
		}}
		q := productionQueue()
		setLauncher(q, launcher.mint)
		start := time.Now()
		done := make(chan error, 3)
		go func() { _, err := publicMint(t.Context(), "P0"); done <- err }()
		synctest.Wait()
		go func() {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			_, err := MintCustodyOIDCToken(ctx, "drop")
			done <- err
		}()
		synctest.Wait()
		go func() { _, err := publicMint(t.Context(), "P1"); done <- err }()
		synctest.Wait()
		if len(q.admitted) != 2 {
			t.Errorf("drop took public admission: %d", len(q.admitted))
		}
		// The single custody lane refuses overlapping work; retry it once the drop
		// returns, just as the manager would after a busy result/back-off.
		if _, err := MintBoundToken(t.Context(), wantPeerAudience, testBinding(1)); !errors.Is(err, ErrBoundTokenBusy) {
			t.Errorf("overlap: %v", err)
		}
		time.Sleep(6500 * time.Millisecond)
		synctest.Wait()
		if _, err := MintBoundToken(t.Context(), wantPeerAudience, testBinding(1)); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		calls := launcher.seen()
		if len(calls) != 4 || !calls[2].from("P1") || calls[2].started.Sub(start) != 6*time.Second {
			t.Fatalf("public must finish by 7s: %+v", calls)
		}
		idle(t, q)
	})
}

// Enumerate all arrival orders of two public callers and the three custody
// kinds. Four completion policies place arrivals both during running custody
// mints and behind public work. Channels, not equal-time timers, advance each
// mint. The oracle counts actual custody starts plus any running on arrival.
func TestCustodyBudgetAcrossArrivalOrders(t *testing.T) {
	quietLog(t)
	var visit func([]string, []string)
	visit = func(order, rest []string) {
		if len(rest) > 0 {
			for i, name := range rest {
				visit(append(slices.Clone(order), name), append(slices.Clone(rest[:i]), rest[i+1:]...))
			}
			return
		}
		for policy := range 4 {
			t.Run(fmt.Sprintf("%v/%d", order, policy), func(t *testing.T) {
				inBubble(t, func(t *testing.T) {
					q := productionQueue()
					waiting := map[string]int{}
					running := ""
					release := make(chan struct{})
					done := make(chan error, 5)
					var starts []string
					custodyOutstanding := false
					setLauncher(q, func(ctx context.Context, body []byte) ([]byte, error) {
						var req tokenRequest
						if err := json.Unmarshal(body, &req); err != nil {
							return nil, err
						}
						name := req.Audience
						if running != "" {
							t.Errorf("overlap: %s and %s", running, name)
						}
						running = name
						starts = append(starts, name)
						if name[0] == 'P' {
							if waiting[name] > 1 {
								t.Errorf("%s waited through %d custody mints", name, waiting[name])
							}
							delete(waiting, name)
						} else {
							for p := range waiting {
								waiting[p]++
							}
						}
						select {
						case <-release:
						case <-ctx.Done():
							return nil, ctx.Err()
						}
						running = ""
						return body, nil
					})
					finish := func() {
						if running == "" {
							t.Fatal("no mint to finish")
						}
						release <- struct{}{}
						synctest.Wait()
					}
					for _, name := range order {
						isPublic := name[0] == 'P'
						if !isPublic {
							for custodyOutstanding {
								finish()
							}
						} // due work retries serially
						if isPublic {
							waiting[name] = 0
							if running != "" && running[0] != 'P' {
								waiting[name] = 1
							}
						} else {
							custodyOutstanding = true
						}
						go func() {
							var err error
							switch name {
							case "peer":
								_, err = MintBoundToken(t.Context(), wantPeerAudience, testBinding(1))
							case "document":
								_, err = MintBoundToken(t.Context(), wantSealingAudience, testBinding(2))
							case "drop":
								_, err = MintCustodyOIDCToken(t.Context(), "drop")
							default:
								_, err = MintOIDCToken(t.Context(), name)
							}
							if !isPublic {
								custodyOutstanding = false
							}
							done <- err
						}()
						synctest.Wait()
						if policy == 3 || policy == 1 && isPublic || policy == 2 && !isPublic {
							finish()
						}
					}
					for running != "" {
						finish()
					}
					for range 5 {
						if err := <-done; err != nil {
							t.Fatal(err)
						}
					}
					if len(starts) != 5 || len(waiting) != 0 {
						t.Fatalf("starts=%v waiting=%v", starts, waiting)
					}
					var gotPublic []string
					for _, name := range starts {
						if name[0] == 'P' {
							gotPublic = append(gotPublic, name)
						}
					}
					var wantPublic []string
					for _, name := range order {
						if name[0] == 'P' {
							wantPublic = append(wantPublic, name)
						}
					}
					if !slices.Equal(gotPublic, wantPublic) {
						t.Fatalf("public order %v want %v", gotPublic, wantPublic)
					}
					idle(t, q)
				})
			})
		}
	}
	visit(nil, []string{"P1", "P2", "peer", "document", "drop"})
}

func TestCanceledCustodyQueueCallersLeavePublicOrder(t *testing.T) {
	for _, kind := range []string{"public", "peer", "document", "drop"} {
		t.Run(kind, func(t *testing.T) {
			inBubble(t, func(t *testing.T) {
				q := productionQueue()
				release := make(chan struct{})
				var order []string
				setLauncher(q, func(ctx context.Context, body []byte) ([]byte, error) {
					var req tokenRequest
					if err := json.Unmarshal(body, &req); err != nil {
						return nil, err
					}
					order = append(order, req.Audience)
					select {
					case <-release:
						return body, nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				})
				done := make(chan error, 4)
				go func() { _, err := MintCustodyOIDCToken(t.Context(), "first-drop"); done <- err }()
				synctest.Wait()
				go func() { _, err := MintOIDCToken(t.Context(), "P1"); done <- err }()
				synctest.Wait()
				ctx, cancel := context.WithCancel(t.Context())
				canceled := make(chan error, 1)
				launchCanceled := func() {
					go func() {
						var err error
						switch kind {
						case "public":
							_, err = MintOIDCToken(ctx, "cancel")
						case "peer":
							_, err = MintBoundToken(ctx, wantPeerAudience, testBinding(1))
						case "document":
							_, err = MintBoundToken(ctx, wantSealingAudience, testBinding(1))
						case "drop":
							_, err = MintCustodyOIDCToken(ctx, "cancel-drop")
						}
						canceled <- err
					}()
					synctest.Wait()
				}
				if kind == "public" {
					launchCanceled()
				}
				go func() { _, err := MintOIDCToken(t.Context(), "P2"); done <- err }()
				synctest.Wait()
				release <- struct{}{}
				synctest.Wait() // P1 is now minting; P2 has paid for custody.
				if kind != "public" {
					launchCanceled()
				}
				cancel()
				if err := <-canceled; !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled %s: %v", kind, err)
				}
				release <- struct{}{}
				synctest.Wait() // P2 must keep its place.
				release <- struct{}{}
				synctest.Wait()
				for range 3 {
					if err := <-done; err != nil {
						t.Fatal(err)
					}
				}
				if !slices.Equal(order, []string{"first-drop", "P1", "P2"}) {
					t.Fatalf("order=%v", order)
				}
				go func() { _, err := MintCustodyOIDCToken(t.Context(), "after"); done <- err }()
				synctest.Wait()
				release <- struct{}{}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				idle(t, q)
				q.mu.Lock()
				defer q.mu.Unlock()
				if len(q.public) != 0 || q.custodyRunning {
					t.Fatal("fairness state leaked")
				}
			})
		})
	}
}
