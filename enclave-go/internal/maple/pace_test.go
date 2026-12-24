package maple

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// turnsOfItems lets n items wait for a turn, one right after the other, and
// returns how long after start each got it, in the order in which they came.
func turnsOfItems(t *testing.T, p *Pace, n int, start time.Time) []time.Duration {
	t.Helper()
	got := make([]time.Duration, n)
	done := make(chan struct{})
	for i := range n {
		go func() {
			defer func() { done <- struct{}{} }()
			if err := p.Wait(t.Context()); err != nil {
				t.Errorf("item %d: %v", i, err)
			}
			got[i] = time.Since(start)
		}()
		synctest.Wait() // it has its turn or waits for it before the next one comes
	}
	for range n {
		<-done
	}
	return got
}

func count(p *Pace, n int) {
	for range n {
		p.Count()
	}
}

func repeated(parts ...any) (all []time.Duration) {
	for i := 0; i < len(parts); i += 2 {
		all = append(all, slices.Repeat([]time.Duration{parts[i+1].(time.Duration)}, parts[i].(int))...)
	}
	return all
}

// The items of a large batch open their sessions itemsInWindow at a time, in
// the order in which they came.
func TestPaceSpreadsTheItemsOfABatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		got := turnsOfItems(t, NewPace(), 2*itemsInWindow+3, time.Now())
		want := repeated(itemsInWindow, time.Duration(0), itemsInWindow, paceWindow, 3, 2*paceWindow)
		if !slices.Equal(got, want) {
			t.Fatalf("turns after %v, want %v", got, want)
		}
	})
}

// Items that have their turns one after the other leave the window again one by
// one, so that no window ever has more than itemsInWindow of them.
func TestPaceCountsInEveryWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, start := NewPace(), time.Now()
		var got []time.Duration
		for range 4 * itemsInWindow {
			if err := p.Wait(t.Context()); err != nil {
				t.Fatal(err)
			}
			got = append(got, time.Since(start))
			time.Sleep(time.Second)
		}
		for i := itemsInWindow; i < len(got); i++ {
			if apart := got[i] - got[i-itemsInWindow]; apart != paceWindow {
				t.Fatalf("turn %d came %s after turn %d, want %s", i, apart, i-itemsInWindow, paceWindow)
			}
		}
	})
}

// The requests that never wait take room from the items, so that both together
// stay within sessionsInWindow while there are no more than that.
func TestPaceLeavesRoomForOtherRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, start := NewPace(), time.Now()
		count(p, sessionsInWindow-2)
		time.Sleep(10 * time.Second)
		got := turnsOfItems(t, p, 3, start)
		if want := repeated(2, 10*time.Second, 1, paceWindow); !slices.Equal(got, want) {
			t.Fatalf("turns after %v, want %v", got, want)
		}
	})
}

// With one more of those requests than sessionsInWindow, the items stay back until
// a whole window after it. With exactly as many they go when the first one leaves.
func TestPaceKeepsItemsBackAfterTooMany(t *testing.T) {
	const later = 20 * time.Second
	for _, tc := range []struct {
		name         string
		first, after int // other requests at the start, and later
		want         time.Duration
	}{
		{"one too many", sessionsInWindow, 1, later + paceWindow},
		{"as many as fit", 1, sessionsInWindow - 1, paceWindow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, start := NewPace(), time.Now()
				count(p, tc.first)
				time.Sleep(later)
				count(p, tc.after)
				if got := turnsOfItems(t, p, 1, start); got[0] != tc.want {
					t.Fatalf("the item had its turn after %s, want %s", got[0], tc.want)
				}
			})
		})
	}
}

// An item whose time ends while it waits returns at once and takes no turn, be it
// the first of the line or one behind it, and holds up nobody.
func TestPaceEndsWithTheItemsTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, start := NewPace(), time.Now()
		turnsOfItems(t, p, itemsInWindow, start)

		first, behind := 10*time.Second, 5*time.Second
		ended := make(chan error, 2)
		for _, limit := range []time.Duration{first, behind} {
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			go func() { ended <- p.Wait(ctx) }()
			synctest.Wait()
		}
		for _, limit := range []time.Duration{behind, first} {
			if err := <-ended; !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != limit {
				t.Fatalf("after %s an item returned %v, want the one whose time ended after %s", time.Since(start), err, limit)
			}
		}
		got := turnsOfItems(t, p, itemsInWindow+1, start)
		if want := repeated(itemsInWindow, paceWindow, 1, 2*paceWindow); !slices.Equal(got, want) {
			t.Fatalf("the next items had their turns after %v, want %v", got, want)
		}
	})
}

func TestPaceOfAnItemWhoseTimeIsOver(t *testing.T) {
	p := NewPace()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range 100 { // either branch of a select may be taken
		if err := p.Wait(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("Wait = %v", err)
		}
	}
	if len(p.all) != 0 || len(p.items) != 0 {
		t.Fatalf("it took %d turns", len(p.all))
	}
}

// An item whose time is over by the time it has the lock takes no turn.
func TestPaceOfAnItemWhoseTimeEndsAtItsTurn(t *testing.T) {
	p := NewPace()
	for name, ask := range map[string]func(context.Context) error{"Wait": p.Wait, "Try": p.Try} {
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan error)
		p.mu.Lock()
		go func() { ended <- ask(ctx) }()
		time.Sleep(20 * time.Millisecond) // until it waits for the lock
		cancel()
		p.mu.Unlock()
		if err := <-ended; !errors.Is(err, context.Canceled) || len(p.all) != 0 {
			t.Fatalf("%s = %v, and %d turns were taken", name, err, len(p.all))
		}
	}
}

// Try takes a turn that is there and never waits for one.
func TestPaceTry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, start := NewPace(), time.Now()
		for i := range itemsInWindow {
			if err := p.Try(t.Context()); err != nil {
				t.Fatalf("item %d: %v", i, err)
			}
		}
		if err := p.Try(t.Context()); err != ErrCapacityExhausted || time.Since(start) != 0 {
			t.Fatalf("one more item: %v after %s", err, time.Since(start))
		}
		time.Sleep(paceWindow)
		if err := p.Try(t.Context()); err != nil {
			t.Fatalf("a whole window later: %v", err)
		}
	})
}

// The turns that items wait for are theirs, also in the moment in which they come.
func TestPaceTryGoesBeforeNoItemThatWaits(t *testing.T) {
	for range 50 { // in that moment either may run first
		synctest.Test(t, func(t *testing.T) {
			p, start := NewPace(), time.Now()
			turnsOfItems(t, p, itemsInWindow, start)
			waited := make(chan time.Duration, itemsInWindow)
			for range itemsInWindow {
				go func() {
					if err := p.Wait(t.Context()); err != nil {
						t.Error(err)
					}
					waited <- time.Since(start)
				}()
			}
			synctest.Wait()
			time.Sleep(paceWindow)
			for range itemsInWindow {
				_ = p.Try(t.Context())
			}
			for range itemsInWindow {
				if after := <-waited; after != paceWindow {
					t.Fatalf("an item that waited had its turn after %s, want %s", after, paceWindow)
				}
			}
		})
	}
}
