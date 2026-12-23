package batch

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// A worker's claim of a sealed job that is not finished writes its lease as
// the claim of a finished one does (writeSealedClaim): the job's operation
// holds the proposed lease while it is written, so that the write's send
// check refuses after the adapter's wait for the token once that lease is
// past; nothing of the proposed lease remains after a write that was
// refused or failed; and after a write that the store acknowledged, the
// operation holds the lease that the claim wrote until the work holds its
// own. The claiming worker reaches the store through the adapter and a
// front that keeps the requests sent, and finds the job in each state in
// which a claim writes a lease into a record that is not finished.
func TestSealedClaimWritesOnlyALiveLease(t *testing.T) {
	states := []struct {
		name string
		// ready brings the job to the state and returns the worker that
		// claims it, with its front and its tokens.
		ready func(t *testing.T, f *sealedFinishFixture) (*Service, *storeFront, *frontTokens)
		// expired is whether the claim finds the job past its deadline,
		// which the claim's write then takes to expiry (expireSealed).
		expired bool
	}{
		{
			"a job that no worker has taken",
			func(t *testing.T, f *sealedFinishFixture) (*Service, *storeFront, *frontTokens) {
				t.Helper()
				return f.newFrontWorker(t, "batch_worker_sealed_2")
			},
			false,
		},
		{
			"a job whose worker took it and left, its lease run out",
			func(t *testing.T, f *sealedFinishFixture) (*Service, *storeFront, *frontTokens) {
				t.Helper()
				if _, _, _, claimed, err := f.claim(t, f.service); err != nil || !claimed {
					t.Fatalf("the first worker's claim: %v %v", claimed, err)
				}
				second, front, tokens := f.newFrontWorker(t, "batch_worker_sealed_2")
				f.passTo(t, f.now()+int64(leasePast/time.Second), second)
				return second, front, tokens
			},
			false,
		},
		{
			"a job past its deadline that no worker has marked",
			func(t *testing.T, f *sealedFinishFixture) (*Service, *storeFront, *frontTokens) {
				t.Helper()
				second, front, tokens := f.newFrontWorker(t, "batch_worker_sealed_2")
				f.passTo(t, f.end()+sealedFinishGraceSeconds, second)
				return second, front, tokens
			},
			true,
		},
	}
	// ready is the state's job and worker, checked: the record is not
	// finished, and the claim finds it past its deadline or not as the
	// state says.
	ready := func(t *testing.T, state int) (*sealedFinishFixture, *Service, *storeFront, *frontTokens) {
		t.Helper()
		f := newSealedFinishFixture(t, 2)
		w, front, tokens := states[state].ready(t, f)
		record := f.record(t)
		if record.terminal() {
			t.Fatalf("the record is finished: %+v", record)
		}
		if expired := w.now().Unix() >= record.ExpiresAt; expired != states[state].expired {
			t.Fatalf("the job is past its deadline: %v, want %v", expired, states[state].expired)
		}
		return f, w, front, tokens
	}

	for i, state := range states {
		t.Run(state.name, func(t *testing.T) {
			t.Run("the service clock passes the proposed lease while the claim waits for its token", func(t *testing.T) {
				f, w, front, tokens := ready(t, i)
				record, at := f.data(t, f.name)
				var stepped atomic.Bool
				var mark atomic.Int64
				tokens.set(func() {
					if inTheWritesTokenWait() && stepped.CompareAndSwap(false, true) {
						f.serviceClock.advance(leasePast)
						mark.Store(int64(front.count()))
					}
				})
				_, op, _, claimed, err := f.claim(t, w)
				tokens.set(nil)
				if !stepped.Load() {
					t.Fatal("the claim did not wait for its token")
				}
				if claimed || !errors.Is(err, errLeaseLost) {
					t.Fatalf("the claim: %v %v, want the lease lost", claimed, err)
				}
				if sent := front.sent(int(mark.Load())); len(sent) != 0 {
					t.Fatalf("sent once the proposed lease was past: %q", sent)
				}
				requireClaimLeftRecord(t, f, op, record, at)
			})

			for _, c := range []struct {
				name   string
				status int
				// left is whether the claim leaves the job without an
				// error, as a claim that another write came before does.
				left bool
			}{
				{"the store refuses the claim's write", http.StatusPreconditionFailed, true},
				{"the claim's write fails", http.StatusServiceUnavailable, false},
			} {
				t.Run(c.name, func(t *testing.T) {
					f, w, front, _ := ready(t, i)
					record, at := f.data(t, f.name)
					var answered atomic.Bool
					front.setAnswer(func(_ context.Context, request string) int {
						if request == "write "+f.name && answered.CompareAndSwap(false, true) {
							return c.status
						}
						return 0
					})
					_, op, _, claimed, err := f.claim(t, w)
					front.setAnswer(nil)
					if !answered.Load() {
						t.Fatal("the claim was not written")
					}
					if claimed || (err == nil) != c.left {
						t.Fatalf("the claim: %v %v", claimed, err)
					}
					requireClaimLeftRecord(t, f, op, record, at)
				})
			}

			if state.expired {
				return
			}
			t.Run("the operation holds the lease that the claim wrote until the work holds its own", func(t *testing.T) {
				f, w, front, _ := ready(t, i)
				w.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
					<-ctx.Done()
					return ctx.Err()
				}
				j, op, generation, claimed, err := f.claim(t, w)
				if err != nil || !claimed {
					t.Fatalf("the claim: %v %v", claimed, err)
				}
				written := f.record(t)
				claimLease := leaseHeldBy(op)
				if claimLease == nil || claimLease.until != written.LeaseUntil || written.LeaseOwner != "batch_worker_sealed_2" {
					t.Fatalf("after the claim the operation holds %+v, want the lease written, %s until %d", claimLease, written.LeaseOwner, written.LeaseUntil)
				}
				var during atomic.Pointer[operationLease]
				var seen atomic.Bool
				front.setAnswer(func(_ context.Context, request string) int {
					if request == "write "+f.answerAt[0] && seen.CompareAndSwap(false, true) {
						during.Store(leaseHeldBy(op))
					}
					return 0
				})
				err = w.processAndFinishSealed(t.Context(), j, op, generation)
				front.setAnswer(nil)
				if err != nil {
					t.Fatalf("the work: %v", err)
				}
				workLease := during.Load()
				if !seen.Load() || workLease == nil || workLease == claimLease || workLease.until != claimLease.until {
					t.Fatalf("the work wrote its first answer under %+v, want its own lease until %d", workLease, claimLease.until)
				}
			})
			t.Run("once the lease that the claim wrote is past, its operation refuses every send", func(t *testing.T) {
				f, w, _, _ := ready(t, i)
				_, op, _, claimed, err := f.claim(t, w)
				if err != nil || !claimed {
					t.Fatalf("the claim: %v %v", claimed, err)
				}
				if err := op.check(); err != nil {
					t.Fatalf("the operation refuses while the lease is live: %v", err)
				}
				f.serviceClock.advance(leasePast)
				if err := op.check(); !errors.Is(err, errLeaseLost) {
					t.Fatalf("the operation's check once the claim's lease is past: %v, want the lease lost", err)
				}
			})
		})
	}
}

// requireClaimLeftRecord checks that a claim left the record as it was and
// that its operation holds no lease.
func requireClaimLeftRecord(t *testing.T, f *sealedFinishFixture, op *storageOperation, record []byte, at int64) {
	t.Helper()
	if data, now := f.data(t, f.name); now != at || !bytes.Equal(data, record) {
		t.Fatalf("the claim was written at %d over the record at %d", now, at)
	}
	if op == nil {
		t.Fatal("the claim has no operation")
	}
	if lease := leaseHeldBy(op); lease != nil {
		t.Fatalf("the operation still holds the proposed lease, until %d", lease.until)
	}
}

// leaseHeldBy is the lease that the operation holds, nil for none.
func leaseHeldBy(op *storageOperation) *operationLease {
	op.mu.Lock()
	defer op.mu.Unlock()
	return op.lease.Load()
}
