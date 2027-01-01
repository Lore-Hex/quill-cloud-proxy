package settleoutbox

import (
	"context"
	"errors"
	"fmt"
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
	errStall = errors.New("hold this call until its context ends")
	errLate  = errors.New("do what is asked, and lose the answer")
	err503   = errors.New("gcs status 503")
)

// copyFixture is a started writer in a bubble, over one bucket that its entries
// and its copies reach by a client each. Either client's calls are answered by
// script, nil doing what is asked, and noted with the time they ended.
type copyFixture struct {
	*Writer
	bucket *sweepStore
	stop   func() // ends the writer's context
	began  time.Time

	mu     sync.Mutex
	events []string
}

type copyClient struct {
	*sweepStore
	f      *copyFixture
	name   string
	script func(call string) error
	mu     sync.Mutex
	calls  map[string]int
}

// answer is for the nth call of op for an authorization: "put a 1".
func (c *copyClient) answer(ctx context.Context, op, object string, do func() error) error {
	id := strings.Split(object, "/")[4]
	c.mu.Lock()
	c.calls[op+id]++
	call := fmt.Sprintf("%s %s %d", op, id, c.calls[op+id])
	c.mu.Unlock()
	var planned error
	if c.script != nil {
		planned = c.script(call)
	}
	var err error
	switch planned {
	case nil:
		err = do()
	case errStall:
		<-ctx.Done()
		err = ctx.Err()
	case errLate:
		if err = do(); err == nil {
			err = planned
		}
	default:
		err = planned
	}
	outcome := "ok"
	if err != nil {
		outcome = err.Error()
	}
	c.f.note(c.name + " " + call + ": " + outcome)
	return err
}

func (c *copyClient) Put(ctx context.Context, name string, data []byte, condition batch.PutCondition) (stored batch.StoredObject, err error) {
	err = c.answer(ctx, "put", name, func() (err error) {
		stored, err = c.sweepStore.Put(ctx, name, data, condition)
		return err
	})
	return stored, err
}

func (c *copyClient) Delete(ctx context.Context, name string, generation int64) error {
	return c.answer(ctx, "delete", name, func() error { return c.sweepStore.Delete(ctx, name, generation) })
}

func (f *copyFixture) note(event string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, time.Since(f.began).String()+" "+event)
}

func (f *copyFixture) logf(format string, args ...any) {
	if strings.HasPrefix(format, "settle_outbox.lost") || strings.HasPrefix(format, "settle_outbox.copy_left") ||
		strings.HasPrefix(format, "settle_outbox.copy_skipped") {
		f.note("log " + fmt.Sprintf(format, args...))
	}
}

// expect lets time pass, waits until nothing more can happen at that instant,
// and compares what has happened since the last call and what the bucket has.
func (f *copyFixture) expect(t *testing.T, step string, after time.Duration, events, objects []string) {
	t.Helper()
	time.Sleep(after)
	synctest.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.events, events) {
		t.Errorf("%s: events\n got %q\nwant %q", step, f.events, events)
	}
	f.events = nil
	var held []string
	for _, name := range f.bucket.names("trustedrouter-settle-outbox/v1/") {
		parts := strings.Split(name, "/")
		held = append(held, parts[2]+" "+parts[4])
	}
	if !slices.Equal(held, objects) {
		t.Errorf("%s: bucket has %q, want %q", step, held, objects)
	}
}

func (f *copyFixture) offer(t *testing.T, id string, c *Copy) {
	t.Helper()
	if !f.Offer(Entry{Terminal: terminalOf(id), Reason: "retry_exhausted", Attempts: 6, Copy: c}) {
		t.Fatal("Offer refused")
	}
}

func terminalOf(id string) trustedrouter.FrozenTerminal {
	return settleTerminal(`{"authorization_id":"` + id + `","actual_output_tokens":1}`)
}

// withCopies runs fn in a bubble.
func withCopies(t *testing.T, entries, copies func(call string) error, fn func(t *testing.T, f *copyFixture)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		f := &copyFixture{bucket: newSweepStore(), stop: stop, began: time.Now()}
		f.bucket.now = time.Now
		client := func(name string, script func(string) error) *copyClient {
			return &copyClient{sweepStore: f.bucket, f: f, name: name, script: script, calls: map[string]int{}}
		}
		f.Writer = NewWriter(client("entry", entries), nil, f.logf)
		f.CopyTo(client("copy", copies))
		f.Start(ctx)
		fn(t, f)
	})
}

// only answers the calls that start with prefix.
func only(prefix string, err error) func(string) error {
	return func(call string) error {
		if strings.HasPrefix(call, prefix) {
			return err
		}
		return nil
	}
}

func TestACopyIsWrittenAndRemovedOnceItIsNotNeeded(t *testing.T) {
	withCopies(t, nil, nil, func(t *testing.T, f *copyFixture) {
		c := f.Copy(terminalOf("a"), 4)
		f.expect(t, "copied", 0, []string{"0s copy put a 1: ok"}, []string{"copies a"})
		name := "trustedrouter-settle-outbox/v1/copies/" + strings.TrimPrefix(ObjectName(KindSettle, "a", terminalOf("a").Body), ObjectPrefix)
		data, _ := f.bucket.data(name)
		object, err := Decode(data)
		if err != nil || object.Reason != "first_failure" || object.Attempts != 4 || string(object.Body) != `{"authorization_id":"a","actual_output_tokens":1}` {
			t.Errorf("object = %+v, %v", object, err)
		}
		c.Drop()
		f.expect(t, "answered", 0, []string{"0s copy delete a 1: ok"}, nil)
	})
}

// A store that panics loses the copy, not the process, and holds up no other copy.
func TestACopyWhoseStorePanicsIsLost(t *testing.T) {
	panics := 0
	withCopies(t, nil, func(call string) error {
		if strings.HasPrefix(call, "put a") || strings.HasPrefix(call, "delete a") {
			panics++
			panic("store")
		}
		return nil
	}, func(t *testing.T, f *copyFixture) {
		lost := f.Copy(terminalOf("a"), 1)
		synctest.Wait()
		lost.Drop()
		f.expect(t, "lost", 0, nil, nil)
		if panics != 2 {
			t.Fatalf("%d panics, want one of the write and one of the removal", panics)
		}
		f.Copy(terminalOf("b"), 1)
		f.expect(t, "next", 0, []string{"0s copy put b 1: ok"}, []string{"copies b"})
		if len(f.copying) != 0 || len(f.slot) != 0 {
			t.Fatalf("%d copies and %d writes still hold a place", len(f.copying), len(f.slot))
		}
	})
}

// Each way that the copy of a job is still on its way, or never arrives, when
// its job has its answer.
func TestDroppingACopyThatIsNotInTheBucketYet(t *testing.T) {
	for _, tc := range []struct {
		name   string
		copies func(string) error
		drop   time.Duration // after the copy was asked for
		events []string
	}{
		{"between two tries", only("put a 1", err503), 200 * time.Millisecond, []string{
			"0s copy put a 1: gcs status 503",
			"200ms copy delete a 1: ok",
		}},
		{"during a write that times out", only("put a 1", errStall), time.Second, []string{
			"5s copy put a 1: context deadline exceeded",
			"5s copy delete a 1: ok",
		}},
		{"during its last try, which is no loss", func(call string) error {
			if call == "put a 3" {
				return errStall
			}
			return only("put", err503)(call)
		}, 2 * time.Second, []string{
			"0s copy put a 1: gcs status 503",
			"500ms copy put a 2: gcs status 503",
			"6s copy put a 3: context deadline exceeded",
			"6s copy delete a 1: ok",
		}},
		{"stored, but the answer was lost", only("put a 1", errLate), 200 * time.Millisecond, []string{
			"0s copy put a 1: do what is asked, and lose the answer",
			"200ms copy delete a 1: ok",
		}},
		// Dropped well after a third try would have been made, so that a 412
		// read as a failure shows as that try, not as a tie with the drop.
		{"stored by a try whose answer was lost", only("put a 1", errLate), 2 * time.Second, []string{
			"0s copy put a 1: do what is asked, and lose the answer",
			"500ms copy put a 2: " + batch.ErrPrecondition.Error(),
			"2s copy delete a 1: ok",
		}},
		{"given up after three tries", only("put a", err503), 2 * time.Second, []string{
			"0s copy put a 1: gcs status 503",
			"500ms copy put a 2: gcs status 503",
			"1s copy put a 3: gcs status 503",
			`1s log settle_outbox.lost auth_id="a" kind="settle" reason="first_failure"`,
			"2s copy delete a 1: ok",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withCopies(t, nil, tc.copies, func(t *testing.T, f *copyFixture) {
				c := f.Copy(terminalOf("a"), 1)
				time.Sleep(tc.drop)
				c.Drop()
				f.expect(t, "dropped", time.Minute, tc.events, nil)
			})
		})
	}
}

// Copies are written one at a time. One that is dropped in the line is never
// asked of the store.
func TestCopiesWaitForEachOther(t *testing.T) {
	withCopies(t, nil, only("put a 1", errStall), func(t *testing.T, f *copyFixture) {
		f.Copy(terminalOf("a"), 1)
		synctest.Wait()
		b := f.Copy(terminalOf("b"), 1)
		synctest.Wait()
		f.Copy(terminalOf("c"), 1)
		b.Drop()
		f.expect(t, "a has the line", 5*time.Second-time.Nanosecond, nil, nil)
		f.expect(t, "a timed out, and keeps the line", time.Nanosecond, []string{"5s copy put a 1: context deadline exceeded"}, nil)
		f.expect(t, "a and c", time.Minute, []string{"5.5s copy put a 2: ok", "5.5s copy put c 1: ok"}, []string{"copies a", "copies c"})
	})
}

// The copy goes when its job's entry is in the bucket, and not before.
func TestAParkedJobsCopyIsRemoved(t *testing.T) {
	t.Run("parked", func(t *testing.T) {
		withCopies(t, only("put a 1", err503), nil, func(t *testing.T, f *copyFixture) {
			c := f.Copy(terminalOf("a"), 1)
			synctest.Wait()
			f.offer(t, "a", c)
			f.expect(t, "first try", 0, []string{"0s copy put a 1: ok", "0s entry put a 1: gcs status 503"}, []string{"copies a"})
			f.expect(t, "second try", time.Minute, []string{"500ms entry put a 2: ok", "500ms copy delete a 1: ok"}, []string{"pending a"})
		})
	})
	t.Run("parked before", func(t *testing.T) {
		withCopies(t, nil, nil, func(t *testing.T, f *copyFixture) {
			f.offer(t, "a", nil)
			synctest.Wait()
			c := f.Copy(terminalOf("a"), 1)
			synctest.Wait()
			f.offer(t, "a", c)
			f.expect(t, "again", 0, []string{"0s entry put a 1: ok", "0s copy put a 1: ok", "0s entry put a 2: " + batch.ErrPrecondition.Error(), "0s copy delete a 1: ok"}, []string{"pending a"})
		})
	})
	t.Run("the entry is lost", func(t *testing.T) {
		withCopies(t, only("put a", err503), nil, func(t *testing.T, f *copyFixture) {
			c := f.Copy(terminalOf("a"), 1)
			synctest.Wait()
			f.offer(t, "a", c)
			f.expect(t, "lost", time.Minute, []string{
				"0s copy put a 1: ok",
				"0s entry put a 1: gcs status 503",
				"500ms entry put a 2: gcs status 503",
				"1.5s entry put a 3: gcs status 503",
				`1.5s log settle_outbox.lost auth_id="a" kind="settle" reason="retry_exhausted"`,
			}, []string{"copies a"})
		})
	})
	t.Run("the entry is refused", func(t *testing.T) {
		withCopies(t, only("put a 1", errStall), only("put c 1", err503), func(t *testing.T, f *copyFixture) {
			f.offer(t, "a", nil)
			synctest.Wait()
			for range 4096 {
				f.offer(t, "b", nil)
			}
			c := f.Copy(terminalOf("c"), 1)
			if f.Offer(Entry{Terminal: terminalOf("c"), Reason: "shutdown", Copy: c}) {
				t.Fatal("Offer accepted by a full queue")
			}
			f.expect(t, "the copy goes on", time.Second, []string{"0s copy put c 1: gcs status 503", "500ms copy put c 2: ok"}, []string{"copies c"})
		})
	})
}

// Copies that wait or are written are bounded. Past the bound a job has no copy,
// and says so. A copy dropped while it waits makes room, and so does one that
// ends, also when nobody dropped it.
func TestCopiesAreBounded(t *testing.T) {
	defer func(limit int) { copyLimit = limit }(copyLimit)
	copyLimit = 2
	stall := func(call string) error {
		if call == "put a 1" || call == "put d 1" {
			return errStall
		}
		return nil
	}
	withCopies(t, nil, stall, func(t *testing.T, f *copyFixture) {
		a := f.Copy(terminalOf("a"), 1)
		synctest.Wait() // a has the one write at a time
		b := f.Copy(terminalOf("b"), 1)
		if c := f.Copy(terminalOf("c"), 1); a == nil || b == nil || c != nil {
			t.Fatalf("copies %v %v %v, want a and b alone", a, b, c)
		}
		f.expect(t, "full", 0, []string{
			`0s log settle_outbox.copy_skipped auth_id="c" kind="settle" reason="copies_full"`,
		}, nil)
		b.Drop()
		synctest.Wait()
		if f.Copy(terminalOf("c"), 1) == nil {
			t.Fatal("no room after a drop")
		}
		f.expect(t, "a written", 5500*time.Millisecond, []string{
			"5s copy put a 1: context deadline exceeded",
			"5.5s copy put a 2: ok",
			"5.5s copy put c 1: ok",
		}, []string{"copies a", "copies c"})
		d := f.Copy(terminalOf("d"), 1)
		synctest.Wait()
		e := f.Copy(terminalOf("e"), 1)
		if g := f.Copy(terminalOf("g"), 1); d == nil || e == nil || g != nil {
			t.Fatalf("copies %v %v %v, want d and e alone", d, e, g)
		}
		f.expect(t, "full again", 0, []string{
			`5.5s log settle_outbox.copy_skipped auth_id="g" kind="settle" reason="copies_full"`,
		}, []string{"copies a", "copies c"})
	})
}

// No flush waits for a copy, nor for one to go.
func TestAFlushWaitsForEntriesAlone(t *testing.T) {
	withCopies(t, nil, func(string) error { return errStall }, func(t *testing.T, f *copyFixture) {
		c := f.Copy(terminalOf("a"), 1)
		synctest.Wait()
		f.offer(t, "a", c)
		f.offer(t, "b", nil)
		if err := f.Flush(t.Context()); err != nil || f.Pending() != 0 {
			t.Errorf("Flush = %v with %d pending", err, f.Pending())
		}
		f.expect(t, "flushed", 0, []string{"0s entry put a 1: ok", "0s entry put b 1: ok"}, []string{"pending a", "pending b"})
	})
}

func TestACopyThatCannotBeRemovedIsLogged(t *testing.T) {
	withCopies(t, nil, only("delete", err503), func(t *testing.T, f *copyFixture) {
		c := f.Copy(terminalOf("a"), 1)
		synctest.Wait()
		c.Drop()
		name := f.bucket.names(CopyPrefix)[0]
		f.expect(t, "left", time.Minute, []string{
			"0s copy put a 1: ok",
			"0s copy delete a 1: gcs status 503",
			`0s log settle_outbox.copy_left object="` + name + `" err="gcs status 503"`,
		}, []string{"copies a"})
	})
}

// When the writer's context ends, so do its copies, without a word: their jobs
// are still the caller's. An entry is lost, and that is logged.
func TestCopiesEndWithTheWriter(t *testing.T) {
	stall := func(string) error { return errStall }
	withCopies(t, stall, stall, func(t *testing.T, f *copyFixture) {
		f.Copy(terminalOf("a"), 1)
		synctest.Wait()
		f.Copy(terminalOf("b"), 1)
		f.offer(t, "c", nil)
		synctest.Wait()
		f.stop()
		synctest.Wait()
		slices.Sort(f.events)
		f.expect(t, "stopped", time.Minute, []string{
			"0s copy put a 1: context canceled",
			"0s entry put c 1: context canceled",
			`0s log settle_outbox.lost auth_id="c" kind="settle" reason="retry_exhausted"`,
		}, nil)
	})
}

// The slot is free and the writer's context has ended: both are ready, and which
// one a copy sees first is chance, so this asks often enough.
func TestNoCopyStartsOnceTheWriterHasEnded(t *testing.T) {
	withCopies(t, nil, nil, func(t *testing.T, f *copyFixture) {
		f.stop()
		for range 100 {
			f.Copy(terminalOf("a"), 1)
		}
		f.expect(t, "a hundred copies", time.Minute, nil, nil)
	})
}

func TestNoWriterMakesNoCopy(t *testing.T) {
	var none *Writer
	notStarted := NewWriter(newSweepStore(), nil, nil)
	notStarted.CopyTo(newSweepStore())
	noStore := NewWriter(newSweepStore(), nil, nil)
	noStore.Start(t.Context())
	for name, writer := range map[string]*Writer{"nil": none, "not started": notStarted, "no store for copies": noStore} {
		c := writer.Copy(terminalOf("a"), 1)
		c.Drop()
		if c != nil {
			t.Errorf("%s writer made a copy", name)
		}
	}
}

// A sweeper of copies and one of entries share a bucket and nothing in it. Each
// replays its own, with leases of its own, and files them in the same places.
func TestCopiesHaveASweeperOfTheirOwn(t *testing.T) {
	store := newSweepStore()
	signer := testSigner(t)
	_, pending := park(t, store, settleTerminal(bodyFor("auth_parked")), signer)
	var copied string
	for _, id := range []string{"auth_copied", "auth_parked"} { // the second has a copy as well
		name, data, err := Encode(Entry{Terminal: settleTerminal(bodyFor(id)), Reason: "first_failure", Attempts: 1}, signer, time.Unix(1_700_000_000, 0))
		if err != nil {
			t.Fatal(err)
		}
		if id == "auth_copied" {
			copied = strings.TrimPrefix(name, ObjectPrefix)
		}
		if _, err := store.Put(t.Context(), CopyPrefix+strings.TrimPrefix(name, ObjectPrefix), data, batch.PutCondition{}); err != nil {
			t.Fatal(err)
		}
	}
	clock := &fakeClock{now: time.Unix(1_700_000_120, 0)}
	entries, copies := &recordingReplayer{}, &recordingReplayer{}
	ofEntries := newTestSweeper(store, entries, clock, nil, "sweeper_a")
	ofCopies := NewCopySweeper(store, copies, nil)
	ofCopies.now = clock.Now
	if !strings.HasPrefix(ofCopies.owner, "copy_sweeper_") {
		t.Errorf("owner = %q, which does not say that it sweeps copies", ofCopies.owner)
	}

	report, err := ofEntries.Sweep(t.Context())
	if want := (Report{Listed: 1, Claimed: 1, Settled: 1}); err != nil || report != want {
		t.Fatalf("sweep of entries = %+v, %v, want %+v", report, err, want)
	}
	if got := store.names(CopyPrefix); len(got) != 2 || entries.count() != 1 {
		t.Errorf("after it: copies %q and %d replays, want two and 1", got, entries.count())
	}
	report, err = ofCopies.Sweep(t.Context())
	if want := (Report{Listed: 2, Claimed: 2, Settled: 2}); err != nil || report != want {
		t.Fatalf("sweep of copies = %+v, %v, want %+v", report, err, want)
	}
	done := []string{DonePrefix + copied, DonePrefix + pending}
	if got := store.names("trustedrouter-settle-outbox/v1/"); !slices.Equal(got, done) || copies.count() != 2 {
		t.Errorf("after both: %q and %d replays, want %q and 2", got, copies.count(), done)
	}
	if got := store.putCountPrefix("trustedrouter-settle-outbox/v1/copy-lease/"); got != 2 || store.putCountPrefix(leasePrefix) != 1 {
		t.Errorf("leases: %d for copies and %d for entries, want 2 and 1", got, store.putCountPrefix(leasePrefix))
	}
}

// A lease whose copy is gone is dropped, also when the same terminal is parked.
func TestTheLeaseOfACopyThatIsGoneIsDropped(t *testing.T) {
	store := newSweepStore()
	_, rest := park(t, store, settleTerminal(bodyFor("auth_parked")), testSigner(t))
	if _, err := store.Put(t.Context(), copyLeasePrefix+rest, []byte(`{"until_unix_ms":1,"attempts":1}`), batch.PutCondition{}); err != nil {
		t.Fatal(err)
	}
	report, err := NewCopySweeper(store, &recordingReplayer{}, nil).Sweep(t.Context())
	if want := (Report{OrphanLeases: 1}); err != nil || report != want {
		t.Errorf("sweep = %+v, %v, want %+v", report, err, want)
	}
	if names := store.names("trustedrouter-settle-outbox/v1/"); !slices.Equal(names, []string{ObjectPrefix + rest}) {
		t.Errorf("left %q, want the parked object alone", names)
	}
}

// Live copies by the hundred do not hold up that of a gateway that died: they fit
// on a page with it.
func TestLiveCopiesDoNotHideAnOldOne(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	store := newSweepStore()
	store.now = clock.Now
	put := func(id string) {
		name, data, err := Encode(Entry{Terminal: settleTerminal(bodyFor(id)), Reason: "first_failure", Attempts: 1}, testSigner(t), clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Put(t.Context(), CopyPrefix+strings.TrimPrefix(name, ObjectPrefix), data, batch.PutCondition{}); err != nil {
			t.Fatal(err)
		}
	}
	put("auth_z")
	clock.Advance(2 * time.Minute)
	for i := range 999 {
		put(fmt.Sprintf("auth_live_%d", i))
	}
	replay := &recordingReplayer{}
	sweeper := NewCopySweeper(store, replay, nil)
	sweeper.now = clock.Now
	report, err := sweeper.Sweep(t.Context())
	if want := (Report{Listed: 1000, Claimed: 1, Settled: 1, Skipped: 999}); err != nil || report != want {
		t.Fatalf("sweep = %+v, %v, want %+v", report, err, want)
	}
}
