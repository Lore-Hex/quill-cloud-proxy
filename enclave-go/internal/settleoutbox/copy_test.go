package settleoutbox

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

var (
	errStall = errors.New("hold this try until its context ends")
	err503   = errors.New("gcs put status 503")
)

// copyFixture is a started writer in a bubble. script answers the nth try to
// write an authorization's object: nil stores it.
type copyFixture struct {
	*Writer
	store  *memoryStore
	script func(id string, try int) error
	began  time.Time

	mu     sync.Mutex
	tries  map[string]int
	events []string
}

func (f *copyFixture) Put(ctx context.Context, name string, data []byte, condition batch.PutCondition) (batch.StoredObject, error) {
	id := strings.Split(strings.TrimPrefix(name, ObjectPrefix), "/")[1]
	f.mu.Lock()
	f.tries[id]++
	try := f.tries[id]
	f.mu.Unlock()
	switch err := f.script(id, try); err {
	case nil:
		return f.store.Put(ctx, name, data, condition)
	case errStall:
		<-ctx.Done()
		return batch.StoredObject{}, ctx.Err()
	default:
		return batch.StoredObject{}, err
	}
}

func (f *copyFixture) logf(format string, args ...any) {
	event := strings.TrimPrefix(strings.SplitN(format, " ", 2)[0], "settle_outbox.")
	id := args[0].(string)
	if event == "written" {
		id = args[1].(string)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event+" "+id)
}

// expect waits until nothing more can happen without time passing, and compares.
func (f *copyFixture) expect(t *testing.T, step string, at time.Duration, pending int, tries map[string]int, events ...string) {
	t.Helper()
	synctest.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if got := time.Since(f.began); got != at {
		t.Errorf("%s: at %s, want %s", step, got, at)
	}
	if got := f.Pending(); got != pending {
		t.Errorf("%s: pending = %d, want %d", step, got, pending)
	}
	for id, want := range tries {
		if f.tries[id] != want {
			t.Errorf("%s: tries of %s = %d, want %d", step, id, f.tries[id], want)
		}
	}
	if !slices.Equal(f.events, events) {
		t.Errorf("%s: events = %q, want %q", step, f.events, events)
	}
}

func terminalOf(id string) trustedrouter.FrozenTerminal {
	return settleTerminal(`{"authorization_id":"` + id + `","actual_output_tokens":1}`)
}

// withCopies runs fn in a bubble. stop ends the writer's context.
func withCopies(t *testing.T, script func(id string, try int) error, fn func(t *testing.T, f *copyFixture, stop func())) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		f := &copyFixture{store: newMemoryStore(), script: script, began: time.Now(), tries: map[string]int{}}
		f.Writer = NewWriter(f, nil, f.logf)
		f.Start(ctx)
		fn(t, f, stop)
	})
}

func stallFor(stalled string) func(string, int) error {
	return func(id string, _ int) error {
		if id == stalled {
			return errStall
		}
		return nil
	}
}

func TestCopyIsWrittenAndSaysSo(t *testing.T) {
	withCopies(t, stallFor(""), func(t *testing.T, f *copyFixture, _ func()) {
		first := f.Copy(terminalOf("a"), 4)
		if err := f.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		again := f.Copy(terminalOf("a"), 5)
		f.expect(t, "both", 0, 0, map[string]int{"a": 2}, "written a", "written a")
		if !first.Drop() || !first.Drop() || !again.Drop() {
			t.Fatal("Drop of a copy that is in the store = false, want true")
		}
		data, _ := f.store.object(ObjectName(KindSettle, "a", terminalOf("a").Body))
		object, err := Decode(data)
		if err != nil || object.Reason != "first_failure" || object.Attempts != 4 || string(object.Body) != `{"authorization_id":"a","actual_output_tokens":1}` {
			t.Fatalf("object = %+v, %v", object, err)
		}
	})
}

func TestCopyIsGivenUpAfterThreeTries(t *testing.T) {
	withCopies(t, func(string, int) error { return err503 }, func(t *testing.T, f *copyFixture, _ func()) {
		c := f.Copy(terminalOf("a"), 1)
		if err := f.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.expect(t, "given up", 1500*time.Millisecond, 0, map[string]int{"a": 3}, "write_failed a", "write_failed a", "write_failed a", "lost a")
		if c.Drop() {
			t.Fatal("Drop of a copy that was never written = true, want false")
		}
	})
}

// A write that runs out of its 20 s is a failed one, not a dropped one.
func TestCopyThatTimesOutIsTriedAgain(t *testing.T) {
	withCopies(t, func(_ string, try int) error {
		if try == 1 {
			return errStall
		}
		return nil
	}, func(t *testing.T, f *copyFixture, _ func()) {
		c := f.Copy(terminalOf("a"), 1)
		if err := f.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.expect(t, "second try", 20500*time.Millisecond, 0, map[string]int{"a": 2}, "write_failed a", "written a")
		if !c.Drop() {
			t.Fatal("Drop = false, want true")
		}
	})
}

// Copies are written one at a time. Dropping one ends its write at once, or
// its wait for its turn, and is no failure.
func TestDropEndsACopyAtOnce(t *testing.T) {
	withCopies(t, stallFor("a"), func(t *testing.T, f *copyFixture, _ func()) {
		a := f.Copy(terminalOf("a"), 1)
		f.expect(t, "a is being written", 0, 1, map[string]int{"a": 1})
		b := f.Copy(terminalOf("b"), 1)
		synctest.Wait()
		f.Copy(terminalOf("c"), 1)
		f.expect(t, "b and c wait", 0, 3, map[string]int{"a": 1, "b": 0, "c": 0})
		if b.Drop() {
			t.Fatal("Drop of a copy in line = true, want false")
		}
		f.expect(t, "b is dropped", 0, 2, map[string]int{"a": 1, "b": 0, "c": 0})
		if a.Drop() {
			t.Fatal("Drop of a copy being written = true, want false")
		}
		f.expect(t, "a is dropped", 0, 0, map[string]int{"a": 1, "b": 0, "c": 1}, "written c")
	})
}

func TestDropEndsTheWaitBetweenTwoTries(t *testing.T) {
	withCopies(t, func(string, int) error { return err503 }, func(t *testing.T, f *copyFixture, _ func()) {
		c := f.Copy(terminalOf("a"), 1)
		f.expect(t, "first try", 0, 1, map[string]int{"a": 1}, "write_failed a")
		if c.Drop() {
			t.Fatal("Drop = true, want false")
		}
		f.expect(t, "dropped", 0, 0, map[string]int{"a": 1}, "write_failed a")
	})
}

func TestCopiesNeverHoldUpAnEntry(t *testing.T) {
	withCopies(t, stallFor("a"), func(t *testing.T, f *copyFixture, _ func()) {
		a := f.Copy(terminalOf("a"), 1)
		f.expect(t, "a is being written", 0, 1, map[string]int{"a": 1})
		if !f.Offer(Entry{Terminal: terminalOf("b"), Reason: "shutdown", Attempts: 1}) {
			t.Fatal("Offer refused")
		}
		f.expect(t, "b is written beside it", 0, 1, map[string]int{"a": 1, "b": 1}, "written b")
		// The flush waits for the copy too, for as long as it is given.
		flush, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := f.Flush(flush); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "1 entries still pending") {
			t.Fatalf("Flush = %v, want 1 entries still pending", err)
		}
		f.expect(t, "the flush ran out", 5*time.Second, 1, map[string]int{"a": 1}, "written b")
		a.Drop()
		f.expect(t, "a is dropped", 5*time.Second, 0, map[string]int{"a": 1}, "written b")
	})
}

type storeFunc func(ctx context.Context, name string, data []byte, condition batch.PutCondition) (batch.StoredObject, error)

func (f storeFunc) Put(ctx context.Context, name string, data []byte, condition batch.PutCondition) (batch.StoredObject, error) {
	return f(ctx, name, data, condition)
}

// An entry whose three tries have failed gets one more through the copies'
// client, for as long as a try may take. The next entry does not wait for it.
func TestAnEntryThatFailedHasALastTryBesideTheQueue(t *testing.T) {
	const failed = 1500 * time.Millisecond // of the third try
	for _, tc := range []struct {
		name  string
		token time.Duration // until the copies' client can write; 0 is never
		stops time.Duration // of the writer's context; 0 is never
		ends  time.Duration
		want  []string
	}{
		{"and is written", 10 * time.Second, 0, 10 * time.Second, []string{"written a"}},
		{"and is lost", 0, 0, failed + 20*time.Second, []string{"write_failed a", "lost a"}},
		{"cut short", 0, 10 * time.Second, 10 * time.Second, []string{"write_failed a", "lost a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := func(id string, _ int) error {
				if id == "a" {
					return err503
				}
				return nil
			}
			withCopies(t, script, func(t *testing.T, f *copyFixture, stop func()) {
				token, last := make(chan struct{}), 0
				f.CopyTo(storeFunc(func(ctx context.Context, name string, data []byte, condition batch.PutCondition) (batch.StoredObject, error) {
					last++
					select {
					case <-token:
						return f.store.Put(ctx, name, data, condition)
					case <-ctx.Done():
						return batch.StoredObject{}, ctx.Err()
					}
				}))
				for _, id := range []string{"a", "b"} {
					if !f.Offer(Entry{Terminal: terminalOf(id), Reason: "shutdown", Attempts: 1}) {
						t.Fatal("Offer refused")
					}
				}
				time.Sleep(failed)
				events := []string{"write_failed a", "write_failed a", "write_failed a", "written b"}
				f.expect(t, "b is written while a waits", failed, 1, map[string]int{"a": 3, "b": 1}, events...)
				if tc.token != 0 {
					time.AfterFunc(tc.token-failed, func() { close(token) })
				}
				if tc.stops != 0 {
					time.AfterFunc(tc.stops-failed, stop)
				}
				time.Sleep(tc.ends - failed - 1)
				f.expect(t, "a still waits", tc.ends-1, 1, map[string]int{"a": 3}, events...)
				time.Sleep(1)
				f.expect(t, "the last try ended", tc.ends, 0, map[string]int{"a": 3}, append(events, tc.want...)...)
				if last != 1 {
					t.Errorf("%d last tries, want 1", last)
				}
			})
		})
	}
}

func TestAFullQueueRefusesNoCopy(t *testing.T) {
	withCopies(t, stallFor("a"), func(t *testing.T, f *copyFixture, _ func()) {
		if !f.Offer(Entry{Terminal: terminalOf("a"), Reason: "shutdown"}) {
			t.Fatal("Offer refused")
		}
		f.expect(t, "a is being written", 0, 1, map[string]int{"a": 1})
		for range 4096 {
			if !f.Offer(Entry{Terminal: terminalOf("b"), Reason: "shutdown"}) {
				t.Fatal("Offer refused before the queue was full")
			}
		}
		if f.Offer(Entry{Terminal: terminalOf("c"), Reason: "shutdown"}) {
			t.Fatal("Offer accepted by a full queue")
		}
		c := f.Copy(terminalOf("c"), 1)
		f.expect(t, "c is written", 0, 4097, map[string]int{"a": 1, "b": 0, "c": 1}, "drop c", "written c")
		if !c.Drop() {
			t.Fatal("Drop = false, want true")
		}
	})
}

// When the writer's context ends, a copy ends without a word, since its job is
// still the caller's. An entry is lost, and that is logged.
func TestCopiesEndWithTheWriter(t *testing.T) {
	withCopies(t, func(string, int) error { return errStall }, func(t *testing.T, f *copyFixture, stop func()) {
		a := f.Copy(terminalOf("a"), 1)
		f.expect(t, "a is being written", 0, 1, map[string]int{"a": 1})
		b := f.Copy(terminalOf("b"), 1)
		f.Offer(Entry{Terminal: terminalOf("c"), Reason: "shutdown"})
		f.expect(t, "all under way", 0, 3, map[string]int{"a": 1, "b": 0, "c": 1})
		stop()
		f.expect(t, "stopped", 0, 0, map[string]int{"a": 1, "b": 0, "c": 1}, "write_failed c", "lost c")
		if a.Drop() || b.Drop() {
			t.Fatal("Drop = true, want false")
		}
	})
}

// The slot is free and the writer's context has ended: both are ready, and which
// one a copy sees first is chance, so this asks often enough.
func TestNoCopyStartsOnceTheWriterHasEnded(t *testing.T) {
	withCopies(t, stallFor(""), func(t *testing.T, f *copyFixture, stop func()) {
		stop()
		for range 100 {
			f.Copy(terminalOf("a"), 1)
		}
		f.expect(t, "a hundred copies", 0, 0, map[string]int{"a": 0})
	})
}

func TestNoWriterMakesNoCopy(t *testing.T) {
	var none *Writer
	for name, writer := range map[string]*Writer{"nil": none, "not started": NewWriter(newMemoryStore(), nil, nil)} {
		c := writer.Copy(terminalOf("a"), 1)
		if c != nil || c.Drop() || writer.Pending() != 0 {
			t.Errorf("%s writer: copy = %v, pending = %d", name, c, writer.Pending())
		}
	}
}
