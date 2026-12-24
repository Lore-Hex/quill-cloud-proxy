package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The worker of a sealed Pool job keeps the boundary of the sealed create and
// of the managed finisher.
func TestSealedPoolWorkerKeepsTheHeldBoundary(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "storage_sealed_pool") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		requireHeldCreateBoundary(t, name, file)
		checked++
	}
	if checked < 2 {
		t.Fatalf("checked %d files", checked)
	}
}

// A worker takes a job that nobody holds, at or after the job's next attempt.
// The lease is a time of the service clock, which reads ahead here, and the
// next attempt one of the custody clock.
func TestSealedPoolClaimsOnlyAFreeJob(t *testing.T) {
	const custody = 1800000000
	service := custody + int64(sealedServiceAhead/time.Second)
	for name, c := range map[string]struct {
		owner       string
		until, next int64
		want        bool
	}{
		"nobody holds it":            {want: true},
		"another worker holds it":    {owner: "worker-b", until: service + 1},
		"another's lease is over":    {owner: "worker-b", until: service},
		"... for 59 seconds":         {owner: "worker-b", until: service - 59},
		"... for a minute":           {owner: "worker-b", until: service - 60, want: true},
		"its own lease":              {owner: "worker-a", until: service + 60, want: true},
		"before its next attempt":    {next: custody + 1},
		"at its next attempt":        {next: custody, want: true},
		"free, but not let go of it": {until: service + 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, func(aj *auctionJob) { aj.LeaseOwner, aj.LeaseUntil, aj.NextAttemptAt = c.owner, c.until, c.next })
			stored, aj := w.loaded(t, w.service)
			before := len(w.puts())
			lease, ok, err := w.service.claimAuctionJob(t.Context(), stored, aj)
			if err != nil || ok != c.want || ok != (lease != nil) {
				t.Fatalf("claim = %v, %v, want %v", ok, err, c.want)
			}
			if !c.want {
				if after := w.puts(); len(after) != before {
					t.Fatalf("wrote %q", after[before:])
				}
				return
			}
			now, held := w.loaded(t, w.service)
			if held.LeaseOwner != "worker-a" || held.LeaseUntil != service+120 || held.NextAttemptAt != 0 || lease.generation != now.Generation {
				t.Fatalf("record: owner %q until %d next %d", held.LeaseOwner, held.LeaseUntil, held.NextAttemptAt)
			}
			if err := aj.storage.check(); err != nil {
				t.Fatalf("the operation under the claim: %v", err)
			}
			w.serviceClock.advance(leasePast)
			if err := aj.storage.check(); !errors.Is(err, errLeaseLost) {
				t.Fatalf("the operation once the claim's lease is over: %v", err)
			}
		})
	}
}

// Two workers whose service clocks are up to a minute apart do not send for one
// job at the same time. The one whose heartbeat fails sends until its lease
// ends on its clock, and not from then on. The other one waits a minute longer
// than the lease, on its own clock: with a clock a minute ahead it takes the
// job in the second in which the first one stops, and with one a minute behind
// two minutes later. The look through the stored jobs waits as long as the claim.
func TestSealedPoolTakeoverWaitsForTheOtherClock(t *testing.T) {
	const lease = 120
	for _, ahead := range []int{-60, -9, 0, 9, 60} {
		t.Run(fmt.Sprintf("%d seconds ahead", ahead), func(t *testing.T) {
			w := newSealedPoolWork(t, sealedPoolRegistered)
			other := w.worker(t, "worker-b")
			other.now = func() time.Time { return w.serviceClock.now().Add(time.Duration(ahead) * time.Second) }
			first, ctx, _ := w.lease(t, w.service)
			send := storageContext(ctx, first.held)
			for second := 0; ; second++ {
				if sends := sendcheck.Check(send) == nil; sends != (second < lease) {
					t.Fatalf("the first worker may send after %d seconds: %t", second, sends)
				}
				stored, aj := w.loaded(t, other)
				due := other.sealedPoolJobDue(aj)
				_, takes, err := other.claimAuctionJob(t.Context(), stored, aj)
				if err != nil || takes != due || takes != (second == lease+60-ahead) {
					t.Fatalf("after %d seconds: due %t, taken %t, %v", second, due, takes, err)
				}
				if takes {
					return
				}
				w.wait(t, time.Second)
				if second+1 < lease {
					// The first worker's heartbeat goes on looking for a
					// marker: only its renewals fail.
					if err := first.held.clear.lookUnder(t.Context(), first.held.checkLease); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

// Of two workers that saw the same record one gets the job, and the other one
// is told so without an error. A claim that failed leaves its operation no
// lease.
func TestSealedPoolClaimIsForOne(t *testing.T) {
	w := newSealedPoolWork(t, nil)
	other := w.worker(t, "worker-b")
	storedA, a := w.loaded(t, w.service)
	storedB, b := w.loaded(t, other)
	if _, ok, err := w.service.claimAuctionJob(t.Context(), storedA, a); err != nil || !ok {
		t.Fatalf("the first claim: %v, %v", ok, err)
	}
	if lease, ok, err := other.claimAuctionJob(t.Context(), storedB, b); err != nil || ok || lease != nil {
		t.Fatalf("the second claim: %v, %v", ok, err)
	}
	if b.storage.lease.Load() != nil {
		t.Fatal("a claim that was refused left a lease")
	}

	w = newSealedPoolWork(t, nil)
	stored, aj := w.loaded(t, w.service)
	broken := errors.New("the store is not there")
	w.hooks.setBeforePut(func(string) error { return broken })
	if _, ok, err := w.service.claimAuctionJob(t.Context(), stored, aj); ok || !errors.Is(err, broken) {
		t.Fatalf("a claim without an answer: %v, %v", ok, err)
	}
	if aj.storage.lease.Load() != nil {
		t.Fatal("a claim without an answer left a lease")
	}
}

// The job's operation refuses everything once the lease that the worker holds
// is over, was lost or its work has ended, and a renewal moves the end.
func TestSealedPoolOperationHoldsTheLease(t *testing.T) {
	t.Run("the lease is over", func(t *testing.T) {
		w := newSealedPoolWork(t, nil)
		lease, ctx, _ := w.lease(t, w.service)
		if err := lease.held.check(); err != nil {
			t.Fatal(err)
		}
		w.serviceClock.advance(leasePast)
		if err := lease.held.check(); !errors.Is(err, errLeaseLost) {
			t.Fatalf("check = %v", err)
		}
		before := len(w.puts())
		if err := lease.update(ctx, nil); !errors.Is(err, errLeaseLost) || !lease.lost() {
			t.Fatalf("a renewal = %v, lost %v", err, lease.lost())
		}
		if err := lease.releaseAt(ctx, 0); !errors.Is(err, errLeaseLost) {
			t.Fatalf("a release = %v", err)
		}
		w.serviceClock.advance(-leasePast)
		if err := lease.held.check(); !errors.Is(err, errLeaseLost) {
			t.Fatalf("check after the clock went back = %v", err)
		}
		if after := w.puts(); len(after) != before {
			t.Fatalf("wrote %q", after[before:])
		}
	})
	t.Run("it was renewed", func(t *testing.T) {
		w := newSealedPoolWork(t, nil)
		lease, ctx, _ := w.lease(t, w.service)
		for range 3 {
			w.serviceClock.advance(100 * time.Second)
			if err := lease.update(ctx, nil); err != nil {
				t.Fatal(err)
			}
		}
		w.serviceClock.advance(119 * time.Second)
		if err := lease.held.check(); err != nil {
			t.Fatalf("check in the last second = %v", err)
		}
		w.serviceClock.advance(2 * time.Second)
		if err := lease.held.check(); !errors.Is(err, errLeaseLost) {
			t.Fatalf("check after the renewed lease = %v", err)
		}
	})
	t.Run("another worker has the job", func(t *testing.T) {
		w := newSealedPoolWork(t, nil)
		lease, ctx, _ := w.lease(t, w.service)
		w.writeRecord(t, w.record)
		if err := lease.update(ctx, nil); !errors.Is(err, errLeaseLost) || !lease.lost() {
			t.Fatalf("a renewal = %v, lost %v", err, lease.lost())
		}
		if err := lease.held.check(); !errors.Is(err, errLeaseLost) {
			t.Fatalf("check = %v", err)
		}
	})
	t.Run("its work has ended", func(t *testing.T) {
		w := newSealedPoolWork(t, nil)
		lease, _, cancel := w.lease(t, w.service)
		cancel()
		if err := lease.held.check(); !errors.Is(err, context.Canceled) {
			t.Fatalf("check = %v", err)
		}
	})
	t.Run("the renewal comes back too late", func(t *testing.T) {
		w := newSealedPoolWork(t, nil)
		lease, ctx, _ := w.lease(t, w.service)
		w.hooks.setAfterPut(func(name string) error {
			w.serviceClock.advance(leasePast)
			return nil
		})
		if err := lease.update(ctx, nil); !errors.Is(err, errLeaseLost) || !lease.lost() {
			t.Fatalf("a renewal = %v, lost %v", err, lease.lost())
		}
		if err := lease.held.check(); !errors.Is(err, errLeaseLost) {
			t.Fatalf("check = %v", err)
		}
	})
	t.Run("it was given back", func(t *testing.T) {
		w := newSealedPoolWork(t, nil)
		lease, ctx, _ := w.lease(t, w.service)
		if err := lease.releaseAt(ctx, 1800000060); err != nil {
			t.Fatal(err)
		}
		if err := lease.held.check(); !errors.Is(err, errLeaseLost) {
			t.Fatalf("check = %v", err)
		}
		_, aj := w.loaded(t, w.service)
		if aj.LeaseOwner != "" || aj.LeaseUntil != 0 || aj.NextAttemptAt != 1800000060 {
			t.Fatalf("record: owner %q until %d next %d", aj.LeaseOwner, aj.LeaseUntil, aj.NextAttemptAt)
		}
	})
}

// A write of the record that the store did not answer is made again. Whether
// it had landed is then seen by the record.
func TestSealedPoolRecordWriteWithoutAnAnswer(t *testing.T) {
	lost := errors.New("no answer")
	note := func(aj *auctionJob) { aj.CeilingPrice = 25 }

	t.Run("it had landed", func(t *testing.T) {
		w := newSealedPoolWork(t, sealedPoolRegistered)
		lease, ctx, _ := w.lease(t, w.service)
		var once atomic.Bool
		w.hooks.setAfterPut(func(string) error {
			if once.CompareAndSwap(false, true) {
				return lost
			}
			return nil
		})
		if err := lease.update(ctx, note); err != nil || lease.lost() {
			t.Fatalf("update = %v, lost %v", err, lease.lost())
		}
		stored, aj := w.loaded(t, w.service)
		if aj.CeilingPrice != 25 || lease.generation != stored.Generation {
			t.Fatalf("price %d, generation %d, want %d", aj.CeilingPrice, lease.generation, stored.Generation)
		}
		if err := lease.update(ctx, nil); err != nil {
			t.Fatalf("the next write: %v", err)
		}
	})
	t.Run("another write came first", func(t *testing.T) {
		w := newSealedPoolWork(t, sealedPoolRegistered)
		lease, ctx, _ := w.lease(t, w.service)
		var tries atomic.Int32
		w.hooks.setBeforePut(func(string) error {
			if tries.Add(1) > 1 {
				return nil
			}
			w.store.plant(w.name, 0)
			return lost
		})
		if err := lease.update(ctx, note); !errors.Is(err, errLeaseLost) || !lease.lost() {
			t.Fatalf("update = %v, lost %v", err, lease.lost())
		}
		if err := lease.held.check(); !errors.Is(err, errLeaseLost) {
			t.Fatalf("check = %v", err)
		}
	})
	for name, update := range map[string]func(*auctionJobLease, context.Context, func(*auctionJob)) error{
		"it never got there": func(l *auctionJobLease, ctx context.Context, change func(*auctionJob)) error {
			return l.update(ctx, change)
		},
		"it never got there, with an end": func(l *auctionJobLease, ctx context.Context, change func(*auctionJob)) error {
			return l.updateWhile(ctx, func() error { return nil }, change)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, sealedPoolRegistered)
			lease, ctx, _ := w.lease(t, w.service)
			var tries atomic.Int32
			w.hooks.setBeforePut(func(string) error { tries.Add(1); return lost })
			if err := update(lease, ctx, note); !errors.Is(err, lost) || lease.lost() || tries.Load() != 1+auctionWriteRepeats {
				t.Fatalf("update = %v after %d tries, lost %v", err, tries.Load(), lease.lost())
			}
			w.hooks.clearHooks()
			if err := lease.update(ctx, nil); err != nil {
				t.Fatal(err)
			}
			if _, aj := w.loaded(t, w.service); aj.CeilingPrice != 0 {
				t.Fatal("a later write carried the change that had failed")
			}
		})
	}
	t.Run("not once the lease is over", func(t *testing.T) {
		w := newSealedPoolWork(t, sealedPoolRegistered)
		lease, ctx, _ := w.lease(t, w.service)
		var tries atomic.Int32
		w.hooks.setBeforePut(func(string) error {
			tries.Add(1)
			w.serviceClock.advance(leasePast)
			return lost
		})
		if err := lease.update(ctx, note); err == nil || tries.Load() != 1 {
			t.Fatalf("update = %v after %d tries", err, tries.Load())
		}
	})
}

// Whatever a write of the record waits for, it is not sent once the lease, or
// what the change depends on, has ended meanwhile. The wait here is that of the
// store's adapter for its access token.
func TestSealedPoolRecordWritesDecideLast(t *testing.T) {
	late := errors.New("too late for this change")
	for name, c := range map[string]struct {
		write func(ctx context.Context, w *sealedPoolWork, svc *Service, lease *auctionJobLease) error
		claim bool
		// meanwhile happens in the wait. The lease's end is left out for the
		// change that has an end of its own.
		meanwhile func(w *sealedPoolWork)
		want      error
	}{
		"the claim": {claim: true, want: errLeaseLost},
		"a renewal": {want: errLeaseLost, write: func(ctx context.Context, _ *sealedPoolWork, _ *Service, lease *auctionJobLease) error {
			return lease.update(ctx, nil)
		}},
		"a release": {want: errLeaseLost, write: func(ctx context.Context, _ *sealedPoolWork, _ *Service, lease *auctionJobLease) error {
			return lease.releaseAt(ctx, 0)
		}},
		"a change with an end": {
			want:      late,
			meanwhile: func(w *sealedPoolWork) { w.clocks.advance(time.Minute) },
			write: func(ctx context.Context, w *sealedPoolWork, _ *Service, lease *auctionJobLease) error {
				end := w.custody() + 60
				return lease.updateWhile(ctx, func() error {
					if w.custody() >= end {
						return late
					}
					return nil
				}, func(aj *auctionJob) { aj.CeilingPrice = 25 })
			}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, sealedPoolRegistered)
			svc, front, tokens := w.frontWorker(t, "worker-b")
			var lease *auctionJobLease
			ctx := t.Context()
			if !c.claim {
				lease, ctx, _ = w.lease(t, svc)
			}
			stored, aj := w.loaded(t, svc)
			before := front.count()
			var once atomic.Bool
			tokens.set(func() {
				if !inTheWritesTokenWait() || !once.CompareAndSwap(false, true) {
					return
				}
				if c.meanwhile != nil {
					c.meanwhile(w)
				} else {
					w.serviceClock.advance(leasePast)
				}
			})
			var err error
			if c.claim {
				_, _, err = svc.claimAuctionJob(ctx, stored, aj)
			} else {
				err = c.write(ctx, w, svc, lease)
			}
			if !errors.Is(err, c.want) || !once.Load() {
				t.Fatalf("the write = %v, waited %v", err, once.Load())
			}
			if sent := front.sent(before); slices.Contains(sent, "write "+w.name) {
				t.Fatalf("sent %q", sent)
			}
			if after, _ := w.store.object(w.name); after.generation != stored.Generation {
				t.Fatal("the record changed")
			}
		})
	}
}

// Only the release is written across the hard end, and it names the end of the
// 45 seconds as the job's next attempt.
func TestSealedPoolReleaseCrossesTheHardEnd(t *testing.T) {
	for _, past := range []bool{false, true} {
		w := newSealedPoolWork(t, sealedPoolRegistered)
		w.waitTo(t, w.endBound()-30)
		lease, ctx, _ := w.lease(t, w.service)
		if notBefore, late := w.service.sealedFinishWindow(lease.held); notBefore != 0 || late {
			t.Fatalf("window before the hard end: %d, %v", notBefore, late)
		}
		w.wait(t, 30*time.Second)
		if err := lease.update(ctx, nil); !errors.Is(err, errHardEnd) || lease.lost() {
			t.Fatalf("a renewal at the hard end = %v, lost %v", err, lease.lost())
		}
		pass := &sealedPoolPass{service: w.service, op: lease.held, lease: lease}
		next := pass.nextAttempt(errHardEnd, w.clocks.clocks().Custody())
		if next != w.endBound()+45 {
			t.Fatalf("next attempt = %d", next)
		}
		before := w.generation(w.name)
		if past {
			w.serviceClock.advance(leasePast)
		}
		err := lease.releaseAt(ctx, next)
		if past {
			if !errors.Is(err, errLeaseLost) || w.generation(w.name) != before {
				t.Fatalf("a release after the lease = %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, aj := w.loaded(t, w.service); aj.NextAttemptAt != next || aj.LeaseOwner != "" {
			t.Fatalf("record: owner %q next %d", aj.LeaseOwner, aj.NextAttemptAt)
		}
		if err := lease.held.check(); !errors.Is(err, errHardEnd) {
			t.Fatalf("check after the release = %v", err)
		}
	}
}

// In the 45 seconds after the hard end a pass writes nothing, and after them
// any worker takes the job.
func TestSealedPoolPassKeepsOutOfTheGraceSeconds(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	for _, at := range []int64{0, 44} {
		w.waitTo(t, w.endBound()+at)
		before := len(w.puts())
		if _, aj := w.loaded(t, w.service); w.service.sealedPoolJobDue(aj) {
			t.Fatalf("due %d s after the hard end", at)
		}
		if err := w.pass(t, w.service); err != nil {
			t.Fatal(err)
		}
		if after := w.puts(); slices.Contains(after[before:], w.name) {
			t.Fatalf("wrote %q %d s after the hard end", after[before:], at)
		}
	}
	w.waitTo(t, w.endBound()+45)
	if _, aj := w.loaded(t, w.service); !w.service.sealedPoolJobDue(aj) {
		t.Fatal("not due 45 s after the hard end")
	}
	before := len(w.puts())
	_ = w.pass(t, w.service)
	if after := w.puts(); !slices.Contains(after[before:], w.name) {
		t.Fatal("no worker took the job")
	}
}

// Which jobs the look through the store starts a pass for.
func TestSealedPoolJobDue(t *testing.T) {
	const service = 1800000000 + int64(sealedServiceAhead/time.Second)
	ending := func(aj *auctionJob) {
		aj.Status, aj.Ending = StatusFinalizing, &sealedPoolEnding{Status: StatusExpired, Code: sealedNotRunCode}
	}
	registered := func(change func(*auctionJob)) func(*auctionJob) {
		return func(aj *auctionJob) {
			sealedPoolRegistered(aj)
			if change != nil {
				change(aj)
			}
		}
	}
	for name, c := range map[string]struct {
		change func(*auctionJob)
		at     func(w *sealedPoolWork) int64
		// due with the Pool's clients, and without them.
		due, alone bool
	}{
		"not registered":                      {due: true},
		"not registered in time":              {at: (*sealedPoolWork).registerBefore, due: true, alone: true},
		"registered":                          {change: registered(nil)},
		"registered, to be tried again":       {change: registered(func(aj *auctionJob) { aj.NextAttemptAt = 1 }), due: true},
		"registered, its next try to come":    {change: registered(func(aj *auctionJob) { aj.NextAttemptAt = 1800000001 })},
		"registered, its worker gone":         {change: registered(func(aj *auctionJob) { aj.LeaseOwner, aj.LeaseUntil = "gone", 1 }), due: true},
		"registered, a worker on it":          {change: registered(func(aj *auctionJob) { aj.LeaseOwner, aj.LeaseUntil = "worker-b", 1800000200 })},
		"registered, its own lease just over": {change: registered(func(aj *auctionJob) { aj.LeaseOwner, aj.LeaseUntil = "worker-a", service }), due: true},
		"registered, another's just over":     {change: registered(func(aj *auctionJob) { aj.LeaseOwner, aj.LeaseUntil = "worker-b", service })},
		"registered, its deadline is there":   {change: registered(nil), at: func(w *sealedPoolWork) int64 { return w.pool.ExpiresAt }, due: true},
		"registered, in the 45 seconds":       {change: registered(nil), at: func(w *sealedPoolWork) int64 { return w.endBound() + 44 }},
		"registered, after the 45 seconds":    {change: registered(nil), at: func(w *sealedPoolWork) int64 { return w.endBound() + 45 }, due: true, alone: true},
		"ending":                              {change: registered(ending), due: true, alone: true},
		"ending, never registered":            {change: ending, due: true, alone: true},
		"ending, its next attempt to come":    {change: registered(func(aj *auctionJob) { ending(aj); aj.NextAttemptAt = 1800000001 })},
		"not registered, after the hard end":  {at: func(w *sealedPoolWork) int64 { return w.endBound() + 45 }, due: true, alone: true},
		"not registered, a worker takes care": {change: func(aj *auctionJob) { aj.LeaseOwner, aj.LeaseUntil = "worker-b", 1800000200 }},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, c.change)
			alone := w.workerOn(t, "worker-alone", w.hooks, false)
			if c.at != nil {
				w.waitTo(t, c.at(w))
			}
			for svc, want := range map[*Service]bool{w.service: c.due, alone: c.alone} {
				if _, aj := w.loaded(t, svc); svc.sealedPoolJobDue(aj) != want {
					t.Errorf("due = %v, with clients %v", !want, svc == w.service)
				}
			}
		})
	}
}

// The three ways to a sealed job: its create's gateway starts it and does not
// wait for it, the scan starts it when it is due, and an order that the book
// lists as one with work is worked on where the list was read.
func TestSealedPoolJobIsTaken(t *testing.T) {
	taken := func(t *testing.T, w *sealedPoolWork, before int64) {
		t.Helper()
		if w.generation(w.name) == before {
			t.Fatal("no worker took the job")
		}
		if object, ok := w.store.object(w.name); ok {
			aj, err := w.service.loadAuctionJob(t.Context(), StoredObject{Name: w.name, Generation: object.generation, Data: object.data}, "")
			if err != nil || aj.LeaseOwner != "" {
				t.Fatalf("the job was not let go: %v, %q", err, aj.LeaseOwner)
			}
		}
	}
	t.Run("by its create", func(t *testing.T) {
		w := newSealedPoolWork(t, nil)
		stored, aj := w.loaded(t, w.service)
		w.service.startSealedPoolJob(stored, aj)
		w.service.waitAuctionWorkerIdle()
		if w.generation(w.name) != stored.Generation {
			t.Fatal("a worker that does not run yet took the job")
		}
		w.service.auctionWorker.setContext(t.Context())
		w.service.startSealedPoolJob(stored, aj)
		w.service.waitAuctionWorkerIdle()
		taken(t, w, stored.Generation)
	})
	t.Run("by the scan", func(t *testing.T) {
		w := newSealedPoolWork(t, nil)
		stored, _ := w.loaded(t, w.service)
		if !w.service.scanAuctionObject(t.Context(), ObjectMeta{Name: w.name, Generation: stored.Generation}) {
			t.Fatal("the scan could not start the job")
		}
		w.service.waitAuctionWorkerIdle()
		taken(t, w, stored.Generation)
	})
	t.Run("as an order with work", func(t *testing.T) {
		w := newSealedPoolWork(t, sealedPoolRegistered)
		stored, aj := w.loaded(t, w.service)
		w.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: aj.OrderID, BatchID: aj.ID})
		taken(t, w, stored.Generation)
	})
}

// A claim keeps every other member of the record, and an ordinary Pool job's
// lease is not joined to its operation.
func TestSealedPoolClaimKeepsTheRecord(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	_, before := w.loaded(t, w.service)
	lease, _, _ := w.lease(t, w.service)
	_, after := w.loaded(t, w.service)
	after.LeaseOwner, after.LeaseUntil = "", 0
	was, _ := json.Marshal(before)
	is, _ := json.Marshal(after)
	if string(was) != string(is) {
		t.Fatalf("the record changed:\n%s\n%s", was, is)
	}
	if lease.held != lease.job.storage {
		t.Fatal("the lease has no operation")
	}
}
