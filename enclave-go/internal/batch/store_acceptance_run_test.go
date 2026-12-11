//go:build storeacceptance

package batch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// A whole run (Run), against the fake store: it tells its prefix before it
// writes; it clears the prefix however the checks end, after a panic, after
// an interrupt and after a write that lands late; it keeps to its two
// budgets on any store; it begins only when the test binary's deadline leaves
// room for both.

// lockedBuffer is a log that the run and the test can share.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// underPrefix returns the fake store's names under the run's prefix.
func underPrefix(fake *acceptanceFake, run *StoreAcceptance) []string {
	var names []string
	for _, name := range fake.names() {
		if strings.HasPrefix(name, run.Prefix()) {
			names = append(names, name)
		}
	}
	return names
}

func TestStoreAcceptanceFits(t *testing.T) {
	now := time.Unix(1800000000, 0)
	if StoreAcceptanceTimeout != StoreAcceptanceChecksFor+StoreAcceptanceClearFor+time.Minute || StoreAcceptanceTimeout <= 10*time.Minute {
		t.Fatalf("a run needs %v, which go test's default -timeout of 10m has to fall short of", StoreAcceptanceTimeout)
	}
	for _, tc := range []struct {
		left time.Duration
		has  bool
		fits bool
	}{
		{0, false, true},
		{StoreAcceptanceTimeout, true, true},
		{time.Hour, true, true},
		{StoreAcceptanceTimeout - time.Second, true, false},
		{10 * time.Minute, true, false},
		{0, true, false},
		{-time.Minute, true, false},
	} {
		err := StoreAcceptanceFits(now, now.Add(tc.left), tc.has)
		if (err == nil) != tc.fits {
			t.Errorf("%v left (deadline %v): %v", tc.left, tc.has, err)
		}
		if err != nil && !strings.Contains(err.Error(), "-timeout "+StoreAcceptanceTimeout.String()) {
			t.Errorf("the refusal does not say which -timeout to use: %v", err)
		}
	}
}

func TestStoreAcceptanceRunTellsItsPrefixFirstAndLeavesNothing(t *testing.T) {
	fake := newAcceptanceFake()
	store := &alteredStore{fakeTimedStore: fake.store}
	var log lockedBuffer
	var run *StoreAcceptance
	// The two instances of the race rounds write at once: the count is shared.
	var toldFirst atomic.Bool
	var writes atomic.Int64
	store.condition = func(name string, condition PutCondition) (PutCondition, error) {
		if writes.Add(1) == 1 {
			toldFirst.Store(strings.Contains(log.String(), "the run's prefix is "+run.Prefix()+"\n"))
		}
		return condition, nil
	}
	run = NewStoreAcceptance(store, fake.store, fake.clock())
	result := run.Run(t.Context(), &log)
	if !toldFirst.Load() {
		t.Errorf("the run's prefix was not in the log before its first write; the log: %s", log.String())
	}
	if len(result.Checks) != len(acceptancePlan) {
		t.Fatalf("%d results", len(result.Checks))
	}
	for i, check := range result.Checks {
		if check.Name != acceptancePlan[i] || check.Err != nil {
			t.Errorf("%s: %v", check.Name, check.Err)
		}
	}
	if result.Clear != nil || result.Listing != nil || len(result.Left) != 0 || len(result.Notes) != 0 {
		t.Errorf("clearing %v, listing %v, left %q, notes %q", result.Clear, result.Listing, result.Left, result.Notes)
	}
	if left := underPrefix(fake, run); len(left) != 0 {
		t.Errorf("the store holds %q", left)
	}
	if !strings.HasSuffix(log.String(), "nothing is left under "+run.Prefix()+"\n") {
		t.Errorf("the log does not end with what is left: %s", log.String())
	}
}

func TestStoreAcceptanceRunClearsWhenACheckPanics(t *testing.T) {
	fake := newAcceptanceFake()
	store := &alteredStore{fakeTimedStore: fake.store}
	var writes atomic.Int64
	store.condition = func(name string, condition PutCondition) (PutCondition, error) {
		if writes.Add(1) == 2 {
			panic("a check's defect")
		}
		return condition, nil
	}
	run := NewStoreAcceptance(store, nil, fake.clock())
	var log lockedBuffer
	recovered := func() (value any) {
		defer func() { value = recover() }()
		run.Run(t.Context(), &log)
		return nil
	}()
	if recovered != "a check's defect" {
		t.Fatalf("the panic reached the caller as %v", recovered)
	}
	if writes.Load() < 2 || len(underPrefix(fake, run)) != 0 {
		t.Errorf("after %d writes and a panic the store holds %q", writes.Load(), underPrefix(fake, run))
	}
	if !strings.Contains(log.String(), "nothing is left under "+run.Prefix()) {
		t.Errorf("the log: %s", log.String())
	}
}

// signalStore is the fake store whose write number at sends the process an
// interrupt, as a person at the terminal or a cancelled job does, and then
// waits for the write's context to end.
type signalStore struct {
	*fakeTimedStore
	mu     sync.Mutex
	at     int
	writes int
}

func (s *signalStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	s.mu.Lock()
	s.writes++
	now := s.writes == s.at
	s.mu.Unlock()
	if now {
		process, err := os.FindProcess(os.Getpid())
		if err != nil {
			return TimedObject{}, err
		}
		if err := process.Signal(os.Interrupt); err != nil {
			return TimedObject{}, err
		}
		select {
		case <-ctx.Done():
			return TimedObject{}, ctx.Err()
		case <-time.After(10 * time.Second):
			return TimedObject{}, errors.New("the interrupt did not end the write's context")
		}
	}
	return s.fakeTimedStore.PutTimed(ctx, name, data, condition)
}

func TestStoreAcceptanceRunClearsWhenInterrupted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an interrupt cannot be sent to a process here")
	}
	// The twelfth write is the third check's second.
	fake := newAcceptanceFake()
	store := &signalStore{fakeTimedStore: fake.store, at: 12}
	run := NewStoreAcceptance(store, nil, fake.clock())
	var log lockedBuffer
	result := run.Run(t.Context(), &log)
	for i, check := range result.Checks {
		switch {
		case i < 2 && check.Err != nil:
			t.Errorf("%s, before the interrupt: %v", check.Name, check.Err)
		case i == 2 && !errors.Is(check.Err, context.Canceled):
			t.Errorf("%s, interrupted: %v", check.Name, check.Err)
		case i > 2 && (check.Err == nil || !strings.Contains(check.Err.Error(), "not begun")):
			t.Errorf("%s, after the interrupt: %v", check.Name, check.Err)
		}
	}
	if result.Clear != nil || result.Listing != nil || len(result.Left) != 0 {
		t.Errorf("clearing %v, listing %v, left %q", result.Clear, result.Listing, result.Left)
	}
	if left := underPrefix(fake, run); len(left) != 0 {
		t.Errorf("after the interrupt the store holds %q", left)
	}
}

// lateStore is the fake store whose write of one name is not answered (its
// caller stops waiting at its deadline) and lands 20 seconds later.
type lateStore struct {
	*fakeTimedStore
	fake   *acceptanceFake
	suffix string
	landed bool
}

func (s *lateStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	if strings.HasSuffix(name, s.suffix) && !s.landed {
		s.landed = true
		s.fake.later(name, 20*time.Second)
		return TimedObject{}, context.DeadlineExceeded
	}
	return s.fakeTimedStore.PutTimed(ctx, name, data, condition)
}

func TestStoreAcceptanceRunClearsAWriteThatLandsLate(t *testing.T) {
	fake := newAcceptanceFake()
	late := "listing-behind-a-name/batch_00000000000000000000000000000000.json"
	store := &lateStore{fakeTimedStore: fake.store, fake: fake, suffix: late}
	run := NewStoreAcceptance(store, nil, fake.clock())
	var log lockedBuffer
	result := run.Run(t.Context(), &log)
	if !store.landed || result.Checks[4].Err == nil {
		t.Fatalf("the late write was not made: %v", result.Checks[4].Err)
	}
	if result.Clear != nil || result.Listing != nil || len(result.Left) != 0 {
		t.Errorf("clearing %v, listing %v, left %q", result.Clear, result.Listing, result.Left)
	}
	// Whatever was still to land has landed by now.
	if err := fake.clock().Sleep(t.Context(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if left := underPrefix(fake, run); len(left) != 0 {
		t.Errorf("a write that landed after the run's last listing is left: %q", left)
	}
	removed := false
	for _, removal := range fake.store.deletes {
		removed = removed || strings.HasPrefix(removal, run.Prefix()+late+"@")
	}
	if !removed {
		t.Error("the late write was never removed")
	}
}

// slowStore is the fake store whose every call takes 29 seconds of the
// bubble's time, a second short of a call's limit, and whose writes take the
// bubble's time.
type slowStore struct {
	*fakeTimedStore
}

func (s *slowStore) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(29 * time.Second):
		s.mu.Lock()
		s.now = time.Now()
		s.mu.Unlock()
		return nil
	}
}

func (s *slowStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if err := s.wait(ctx); err != nil {
		return StoredObject{}, err
	}
	return s.fakeTimedStore.Get(ctx, name)
}

func (s *slowStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	if err := s.wait(ctx); err != nil {
		return StoredObject{}, err
	}
	return s.fakeTimedStore.Put(ctx, name, data, condition)
}

func (s *slowStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	if err := s.wait(ctx); err != nil {
		return TimedObject{}, err
	}
	return s.fakeTimedStore.PutTimed(ctx, name, data, condition)
}

func (s *slowStore) Delete(ctx context.Context, name string, generation int64) error {
	if err := s.wait(ctx); err != nil {
		return err
	}
	return s.fakeTimedStore.Delete(ctx, name, generation)
}

func (s *slowStore) List(ctx context.Context, prefix string, limit int, token string) ([]ObjectMeta, string, error) {
	if err := s.wait(ctx); err != nil {
		return nil, "", err
	}
	return s.fakeTimedStore.List(ctx, prefix, limit, token)
}

func (s *slowStore) ListTimed(ctx context.Context, prefix string, limit int, token string) ([]TimedObject, string, error) {
	if err := s.wait(ctx); err != nil {
		return nil, "", err
	}
	return s.fakeTimedStore.ListTimed(ctx, prefix, limit, token)
}

func (s *slowStore) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	if err := s.wait(ctx); err != nil {
		return nil, false, err
	}
	return s.fakeTimedStore.ListAfter(ctx, prefix, after, limit)
}

func TestStoreAcceptanceRunKeepsToItsBudgets(t *testing.T) {
	// A run takes at most its two budgets together, on a store whose calls
	// of one kind never answer and on one whose every call is slow: a test
	// binary whose -timeout StoreAcceptanceFits accepted is not stopped by
	// it part of the way. Time here is the bubble's.
	//
	// The first watch on signals starts the watcher of the process, which
	// has to start outside the bubble.
	_, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	stop()
	budget := StoreAcceptanceChecksFor + StoreAcceptanceClearFor
	stores := map[string]func() TimedStore{"every call slow": func() TimedStore { return &slowStore{newFakeTimedStore()} }}
	for _, call := range []string{"Get", "Put", "PutTimed", "Delete", "List", "ListTimed", "ListAfter"} {
		stores["never answers: "+call] = func() TimedStore { return &hangingStore{fakeTimedStore: newFakeTimedStore(), call: call} }
	}
	for name, newStore := range stores {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := newStore()
				run := NewStoreAcceptance(store, nil, RealStoreAcceptanceClock())
				began := time.Now()
				result := run.Run(context.Background(), io.Discard)
				if took := time.Since(began); took > budget {
					t.Errorf("the run took %v; its budgets are %v together", took, budget)
				}
				if len(result.Checks) != len(acceptancePlan) {
					t.Errorf("%d results", len(result.Checks))
				}
			})
		})
	}
}

func TestStoreAcceptanceRaceRoundsTurnedAwaySayNothing(t *testing.T) {
	// A store that turns away every write of the mark whose condition is not
	// the present generation, before looking at it: the late writer of each
	// round never reaches the condition. Such rounds conclude nothing; the
	// rounds are not a failure, the run notes it, and the acknowledged
	// writes are still checked.
	fake := newAcceptanceFake()
	store := &alteredStore{fakeTimedStore: fake.store}
	run := NewStoreAcceptance(store, nil, fake.clock())
	ctx := t.Context()
	markDir := run.Prefix() + "race/"
	first, second := run.writer("the first instance"), run.writer("the second instance")
	mark := markDir + first.marks.workerID + ".json"
	written, _, err := first.write(ctx, mark)
	if err != nil {
		t.Fatal(err)
	}
	var turnedAway atomic.Int64
	store.condition = func(name string, condition PutCondition) (PutCondition, error) {
		if present, _ := fake.store.object(name); name == mark && condition.Generation != present.generation {
			turnedAway.Add(1)
			return condition, ErrThrottled
		}
		return condition, nil
	}
	if err := run.raceMarks(ctx, markDir, mark, first, second, written); err != nil {
		t.Fatal(err)
	}
	notes := run.Notes()
	if turnedAway.Load() != acceptanceRaceTries || len(notes) != 1 || !strings.Contains(notes[0], fmt.Sprintf("0 of %d rounds", acceptanceRaceRounds)) {
		t.Errorf("%d writes turned away; notes %q", turnedAway.Load(), notes)
	}
	if first.last == written.Generation {
		t.Error("the first instance's writes were not made")
	}
}
