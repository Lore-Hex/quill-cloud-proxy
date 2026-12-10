package manager

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type timedDeleteStore struct {
	Store
	now      func() time.Time
	mu       sync.Mutex
	attempts []time.Time
}

func (s *timedDeleteStore) Delete(ctx context.Context, name string, gen int64) error {
	s.mu.Lock()
	s.attempts = append(s.attempts, s.now())
	s.mu.Unlock()
	return s.Store.Delete(ctx, name, gen)
}

func (s *timedDeleteStore) snapshot() []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.attempts)
}

func TestDeletionBudgetAfterPassPause(t *testing.T) {
	for _, kind := range []string{"retirement", "age"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v := &virtualClock{}
				m, store, _ := schedulingManager(t, v.Now)
				recorded := &timedDeleteStore{Store: store, now: v.Now}
				m.store = recorded
				for i := 0; i <= cleanupMaxDeletes; i++ {
					name := fmt.Sprintf("%s%d", prefixRequests, i)
					created := v.Now()
					if kind == "age" {
						created = created.Add(-2 * cleanupMaxAge)
					}
					gen := store.plant(name, nil, created, 0)
					if kind == "retirement" {
						m.enqueueDeletes([]pendingDelete{{name: name, generation: gen}})
					} else {
						m.cleanupState.agePass.active = true
						m.cleanupState.agePass.listed = true
						m.cleanupState.agePass.pending = append(m.cleanupState.agePass.pending, ObjectInfo{Name: name, Generation: gen})
					}
				}
				select {
				case <-m.deleteWakeCh:
				default:
				}
				// Hold the first pass for a second after taking its scheduling sample.
				// Reservation must use the later time, including for the first deletion.
				base := v.Now()
				reads := 0
				m.now = func() time.Time {
					at := v.Now()
					reads++
					if reads == 2 {
						v.Jump(time.Second)
					} // sweep initialization, then first pass
					return at
				}
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { defer close(done); m.cleanupLoop(ctx) }()
				defer func() { cancel(); <-done }()
				synctest.Wait()
				if got := len(recorded.snapshot()); got != cleanupMaxDeletes {
					t.Fatalf("initial attempts=%d, want 100", got)
				}
				time.Sleep(59 * time.Second) // t=60, only 59 seconds after the first attempt
				synctest.Wait()
				if got := len(recorded.snapshot()); got != cleanupMaxDeletes {
					t.Fatalf("%d deletions in 59 seconds, want at most 100", got)
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if got := len(recorded.snapshot()); got != cleanupMaxDeletes+1 {
					t.Fatalf("attempts at slot release=%d, want 101", got)
				}
				attempts := recorded.snapshot()
				if !attempts[0].Equal(base.Add(time.Second)) {
					t.Fatal("pause did not precede deletion")
				}
				for i := cleanupMaxDeletes; i < len(attempts); i++ {
					if attempts[i].Sub(attempts[i-cleanupMaxDeletes]) < deleteRateWindow {
						t.Fatal("more than 100 attempts in a rolling minute")
					}
				}
			})
		})
	}
}
