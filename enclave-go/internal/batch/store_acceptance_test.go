//go:build storeacceptance

package batch

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// The store's acceptance test, against the fake store: the checks pass on a
// store that keeps every promise, and on a store that breaks a promise
// exactly the checks of that promise fail. Clear removes what a run leaves,
// whatever its checks found, and nothing else; every call is bounded.
// store_acceptance_adapter_test.go runs the checks through the Cloud Storage
// adapter itself, and store_acceptance_run_test.go a whole run. The real
// store is checked by cmd/enclave's TestStoreAcceptance, which is run by hand
// with a token it is handed: no workflow runs it.

// acceptanceFake is the fake store with the instance's clock beside it: a
// sleep moves both, and between sleeps no time passes. A write can be made
// to land later than it was answered (later): it lands when a sleep passes
// its time.
type acceptanceFake struct {
	store *fakeTimedStore
	mu    sync.Mutex
	now   time.Time
	late  []acceptanceLateWrite
}

// acceptanceLateWrite is a write the store applies after its caller stopped
// waiting for it.
type acceptanceLateWrite struct {
	at   time.Time
	name string
}

// later has the write of name land after the given time has passed.
func (f *acceptanceFake) later(name string, after time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.late = append(f.late, acceptanceLateWrite{at: f.now.Add(after), name: name})
}

func newAcceptanceFake() *acceptanceFake {
	store := newFakeTimedStore()
	return &acceptanceFake{store: store, now: store.now}
}

func (f *acceptanceFake) clock() StoreAcceptanceClock {
	return StoreAcceptanceClock{
		Now: func() time.Time {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.now
		},
		Sleep: func(ctx context.Context, d time.Duration) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			f.mu.Lock()
			f.now = f.now.Add(d)
			now := f.now
			var due []acceptanceLateWrite
			kept := f.late[:0]
			for _, write := range f.late {
				if !write.at.After(now) {
					due = append(due, write)
				} else {
					kept = append(kept, write)
				}
			}
			f.late = kept
			f.mu.Unlock()
			f.store.advance(d)
			for _, write := range due {
				f.store.plant(write.name, 0)
			}
			return nil
		},
	}
}

// names returns every name in the fake store.
func (f *acceptanceFake) names() []string {
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	names := make([]string, 0, len(f.store.objects))
	for name := range f.store.objects {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

var acceptancePlan = []string{
	"the time of a write",
	"the times in a listing",
	"a listing that follows a write",
	"the conditions of a mark's rewrite",
	"a listing that begins behind a name",
}

// failingChecks runs every check of the run and returns the names of those
// that failed, with their errors.
func failingChecks(t *testing.T, run *StoreAcceptance) ([]string, map[string]error) {
	t.Helper()
	var failed []string
	errs := map[string]error{}
	for _, check := range run.Checks() {
		if err := check.Run(t.Context()); err != nil {
			failed = append(failed, check.Name)
			errs[check.Name] = err
		}
	}
	return failed, errs
}

func TestStoreAcceptanceChecksPassOnTheFakeStore(t *testing.T) {
	fake := newAcceptanceFake()
	run := NewStoreAcceptance(fake.store, fake.store, fake.clock())
	checks := run.Checks()
	if len(checks) != len(acceptancePlan) {
		t.Fatalf("%d checks; the rollout plan names %d", len(checks), len(acceptancePlan))
	}
	for i, check := range checks {
		if check.Name != acceptancePlan[i] {
			t.Errorf("check %d is %q, not %q", i, check.Name, acceptancePlan[i])
		}
		if err := check.Run(t.Context()); err != nil {
			t.Errorf("%s: %v", check.Name, err)
		}
	}

	// It wrote, and only under its own prefix.
	written := fake.names()
	if len(written) == 0 {
		t.Fatal("the checks left nothing to clear: they wrote nothing")
	}
	for _, name := range written {
		if !strings.HasPrefix(name, run.Prefix()) {
			t.Errorf("%s was written outside the run's prefix %s", name, run.Prefix())
		}
	}
	// Each kind of call went to the store.
	if len(fake.store.puts) == 0 || len(fake.store.gets) == 0 || len(fake.store.lists) == 0 || len(fake.store.deletes) == 0 {
		t.Errorf("writes %d, reads %d, listings %d, removals %d", len(fake.store.puts), len(fake.store.gets), len(fake.store.lists), len(fake.store.deletes))
	}

	if err := run.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	if left, err := run.Remaining(t.Context()); err != nil || len(left) != 0 {
		t.Errorf("after Clear: %q, %v", left, err)
	}
	if left := fake.names(); len(left) != 0 {
		t.Errorf("after Clear the store holds %q", left)
	}
}

// alteredStore is the fake store with some of its answers altered: a store
// that breaks a promise the checks are for.
type alteredStore struct {
	*fakeTimedStore
	// condition, if set, replaces a write's condition before the write, or
	// answers the write itself with an error.
	condition func(name string, condition PutCondition) (PutCondition, error)
	// answer, if set, replaces the answer to a write that was made.
	answer func(written TimedObject) TimedObject
	// listed, if set, replaces each page of a timed listing.
	listed func(entries []TimedObject, limit int) []TimedObject
	// firstPageOnly ends every timed listing after its first page.
	firstPageOnly bool
	// after, if set, answers the listing behind a name.
	after func(prefix, after string, limit int) ([]ObjectMeta, bool, error)
	// removal, if set, replaces a removal's generation.
	removal func(name string, generation int64) int64
}

func (s *alteredStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	written, err := s.PutTimed(ctx, name, data, condition)
	if err != nil {
		return StoredObject{}, err
	}
	return StoredObject{Name: name, Data: data, Generation: written.Generation}, nil
}

func (s *alteredStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	if s.condition != nil {
		var err error
		if condition, err = s.condition(name, condition); err != nil {
			return TimedObject{}, err
		}
	}
	written, err := s.fakeTimedStore.PutTimed(ctx, name, data, condition)
	if err == nil && s.answer != nil {
		written = s.answer(written)
	}
	return written, err
}

func (s *alteredStore) ListTimed(ctx context.Context, prefix string, limit int, token string) ([]TimedObject, string, error) {
	entries, next, err := s.fakeTimedStore.ListTimed(ctx, prefix, limit, token)
	if err != nil {
		return nil, "", err
	}
	if s.listed != nil {
		entries = s.listed(entries, limit)
	}
	if s.firstPageOnly {
		next = ""
	}
	return entries, next, nil
}

func (s *alteredStore) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	if s.after != nil {
		return s.after(prefix, after, limit)
	}
	return s.fakeTimedStore.ListAfter(ctx, prefix, after, limit)
}

func (s *alteredStore) Delete(ctx context.Context, name string, generation int64) error {
	if s.removal != nil {
		generation = s.removal(name, generation)
	}
	return s.fakeTimedStore.Delete(ctx, name, generation)
}

// fakeNames lists the fake store's names under prefix that keep admits, in
// the order less gives, at most limit, and says whether there are more.
func fakeNames(store *fakeTimedStore, prefix string, keep func(string) bool, less func(a, b string) bool, limit int) ([]ObjectMeta, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	var names []string
	for name := range store.objects {
		if strings.HasPrefix(name, prefix) && keep(name) {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool { return less(names[i], names[j]) })
	more := len(names) > limit
	if more {
		names = names[:limit]
	}
	out := make([]ObjectMeta, 0, len(names))
	for _, name := range names {
		out = append(out, ObjectMeta{Name: name, Generation: store.objects[name].generation})
	}
	return out, more
}

// laggingStore is the fake store whose listings do not show the last write
// yet: they show what was there before it.
type laggingStore struct {
	*fakeTimedStore
	mu      sync.Mutex
	name    string
	before  fakeTimedObject
	existed bool
}

func (s *laggingStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	written, err := s.PutTimed(ctx, name, data, condition)
	if err != nil {
		return StoredObject{}, err
	}
	return StoredObject{Name: name, Data: data, Generation: written.Generation}, nil
}

func (s *laggingStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	before, existed := s.object(name)
	written, err := s.fakeTimedStore.PutTimed(ctx, name, data, condition)
	if err == nil {
		s.wrote(name, before, existed)
	}
	return written, err
}

// wrote records a write that the listings do not show yet.
func (s *laggingStore) wrote(name string, before fakeTimedObject, existed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.name, s.before, s.existed = name, before, existed
}

// tellingStore is the fake store as one instance has it, telling a lagging
// store (another instance's view of the same objects) of each write it makes.
type tellingStore struct {
	*fakeTimedStore
	lag *laggingStore
}

func (s *tellingStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	written, err := s.PutTimed(ctx, name, data, condition)
	if err != nil {
		return StoredObject{}, err
	}
	return StoredObject{Name: name, Data: data, Generation: written.Generation}, nil
}

func (s *tellingStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	before, existed := s.object(name)
	written, err := s.fakeTimedStore.PutTimed(ctx, name, data, condition)
	if err == nil {
		s.lag.wrote(name, before, existed)
	}
	return written, err
}

func (s *laggingStore) ListTimed(ctx context.Context, prefix string, limit int, token string) ([]TimedObject, string, error) {
	entries, next, err := s.fakeTimedStore.ListTimed(ctx, prefix, limit, token)
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []TimedObject
	for _, entry := range entries {
		if entry.Name == s.name {
			if !s.existed {
				continue
			}
			entry.Generation, entry.Stored = s.before.generation, s.before.stored
		}
		out = append(out, entry)
	}
	return out, next, err
}

func (s *laggingStore) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	objects, more, err := s.fakeTimedStore.ListAfter(ctx, prefix, after, limit)
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ObjectMeta
	for _, object := range objects {
		if object.Name == s.name {
			if !s.existed {
				continue
			}
			object.Generation = s.before.generation
		}
		out = append(out, object)
	}
	return out, more, err
}

func TestStoreAcceptanceChecksFailOnAStoreThatBreaksTheirPromise(t *testing.T) {
	byteOrder := func(a, b string) bool { return a < b }
	cases := []struct {
		name string
		// fails: exactly the checks that have to fail.
		fails []string
		// store is the run's store, and the other instance's too; pair, if
		// set, gives the two instead.
		store func(fake *fakeTimedStore) TimedStore
		pair  func(fake *fakeTimedStore) (store, other TimedStore)
	}{
		{
			name:  "another instance's listing does not show the last write yet",
			fails: []string{"a listing that follows a write"},
			pair: func(fake *fakeTimedStore) (TimedStore, TimedStore) {
				lag := &laggingStore{fakeTimedStore: fake}
				return &tellingStore{fakeTimedStore: fake, lag: lag}, lag
			},
		},
		{
			name:  "a rewrite is answered with the time of the object's first generation",
			fails: acceptancePlan[:4],
			store: func(fake *fakeTimedStore) TimedStore {
				var mu sync.Mutex
				first := map[string]time.Time{}
				return &alteredStore{fakeTimedStore: fake, answer: func(written TimedObject) TimedObject {
					mu.Lock()
					defer mu.Unlock()
					if at, ok := first[written.Name]; ok {
						written.Stored = at
					} else {
						first[written.Name] = written.Stored
					}
					return written
				}}
			},
		},
		{
			name:  "a write is answered with a time a millisecond off the listed one",
			fails: acceptancePlan[:4],
			store: func(fake *fakeTimedStore) TimedStore {
				return &alteredStore{fakeTimedStore: fake, answer: func(written TimedObject) TimedObject {
					written.Stored = written.Stored.Add(time.Millisecond)
					return written
				}}
			},
		},
		{
			name:  "the store's times are a day off, in the answers and the listings alike",
			fails: acceptancePlan[:2],
			store: func(fake *fakeTimedStore) TimedStore {
				return &alteredStore{
					fakeTimedStore: fake,
					answer: func(written TimedObject) TimedObject {
						written.Stored = written.Stored.Add(24 * time.Hour)
						return written
					},
					listed: func(entries []TimedObject, _ int) []TimedObject {
						for i := range entries {
							entries[i].Stored = entries[i].Stored.Add(24 * time.Hour)
						}
						return entries
					},
				}
			},
		},
		{
			name:  "a listing shows each object's first generation, with its time",
			fails: acceptancePlan[:4],
			store: func(fake *fakeTimedStore) TimedStore {
				var mu sync.Mutex
				first := map[string]TimedObject{}
				return &alteredStore{
					fakeTimedStore: fake,
					answer: func(written TimedObject) TimedObject {
						mu.Lock()
						defer mu.Unlock()
						if _, ok := first[written.Name]; !ok {
							first[written.Name] = written
						}
						return written
					},
					listed: func(entries []TimedObject, _ int) []TimedObject {
						mu.Lock()
						defer mu.Unlock()
						for i, entry := range entries {
							if old, ok := first[entry.Name]; ok {
								entries[i].Generation, entries[i].Stored = old.Generation, old.Stored
							}
						}
						return entries
					},
				}
			},
		},
		{
			name:  "a timed listing ends after its first page",
			fails: []string{"the times in a listing"},
			store: func(fake *fakeTimedStore) TimedStore {
				return &alteredStore{fakeTimedStore: fake, firstPageOnly: true}
			},
		},
		{
			name:  "a timed listing leaves out the last entry of a full page",
			fails: []string{"the times in a listing"},
			store: func(fake *fakeTimedStore) TimedStore {
				return &alteredStore{fakeTimedStore: fake, listed: func(entries []TimedObject, limit int) []TimedObject {
					if limit > 1 && len(entries) == limit {
						return entries[:limit-1]
					}
					return entries
				}}
			},
		},
		{
			name:  "a listing does not show the last write yet",
			fails: acceptancePlan,
			store: func(fake *fakeTimedStore) TimedStore {
				return &laggingStore{fakeTimedStore: fake}
			},
		},
		{
			name:  "a create-only write replaces an object that is there",
			fails: []string{"the conditions of a mark's rewrite"},
			store: func(fake *fakeTimedStore) TimedStore {
				return &alteredStore{fakeTimedStore: fake, condition: func(name string, condition PutCondition) (PutCondition, error) {
					if present, ok := fake.object(name); ok && condition.Generation == 0 {
						condition.Generation = present.generation
					}
					return condition, nil
				}}
			},
		},
		{
			name:  "a write against a generation that is gone replaces the object",
			fails: []string{"the conditions of a mark's rewrite"},
			store: func(fake *fakeTimedStore) TimedStore {
				return &alteredStore{fakeTimedStore: fake, condition: func(name string, condition PutCondition) (PutCondition, error) {
					if present, ok := fake.object(name); ok && condition.Generation > 0 {
						condition.Generation = present.generation
					}
					return condition, nil
				}}
			},
		},
		{
			name:  "a write against a generation where nothing is is answered as not found",
			fails: []string{"the conditions of a mark's rewrite"},
			store: func(fake *fakeTimedStore) TimedStore {
				return &alteredStore{fakeTimedStore: fake, condition: func(name string, condition PutCondition) (PutCondition, error) {
					if _, ok := fake.object(name); !ok && condition.Generation > 0 {
						return condition, ErrNotFound
					}
					return condition, nil
				}}
			},
		},
		{
			name:  "a removal at a generation that is gone removes the object",
			fails: []string{"the conditions of a mark's rewrite"},
			store: func(fake *fakeTimedStore) TimedStore {
				return &alteredStore{fakeTimedStore: fake, removal: func(string, int64) int64 { return 0 }}
			},
		},
		{
			name:  "a listing behind a name begins at the name itself",
			fails: []string{"a listing that begins behind a name"},
			store: func(fake *fakeTimedStore) TimedStore {
				return &alteredStore{fakeTimedStore: fake, after: func(prefix, after string, limit int) ([]ObjectMeta, bool, error) {
					page, more := fakeNames(fake, prefix, func(name string) bool { return name >= after }, byteOrder, limit)
					return page, more, nil
				}}
			},
		},
		{
			name:  "a listing behind a name begins at the beginning",
			fails: []string{"a listing that begins behind a name"},
			store: func(fake *fakeTimedStore) TimedStore {
				return &alteredStore{fakeTimedStore: fake, after: func(prefix, _ string, limit int) ([]ObjectMeta, bool, error) {
					page, more := fakeNames(fake, prefix, func(string) bool { return true }, byteOrder, limit)
					return page, more, nil
				}}
			},
		},
		{
			name:  "a listing behind a name takes upper and lower case as one",
			fails: []string{"a listing that begins behind a name"},
			store: func(fake *fakeTimedStore) TimedStore {
				folded := func(a, b string) bool {
					if fa, fb := strings.ToLower(a), strings.ToLower(b); fa != fb {
						return fa < fb
					}
					return a < b
				}
				return &alteredStore{fakeTimedStore: fake, after: func(prefix, after string, limit int) ([]ObjectMeta, bool, error) {
					page, more := fakeNames(fake, prefix, func(name string) bool { return folded(after, name) }, folded, limit)
					return page, more, nil
				}}
			},
		},
		{
			name:  "a listing behind a name says there is more at its end",
			fails: []string{"a listing that follows a write", "a listing that begins behind a name"},
			store: func(fake *fakeTimedStore) TimedStore {
				return &alteredStore{fakeTimedStore: fake, after: func(prefix, after string, limit int) ([]ObjectMeta, bool, error) {
					page, _ := fakeNames(fake, prefix, func(name string) bool { return name > after }, byteOrder, limit)
					return page, true, nil
				}}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newAcceptanceFake()
			var store, other TimedStore
			if tc.pair != nil {
				store, other = tc.pair(fake.store)
			} else {
				store = tc.store(fake.store)
			}
			run := NewStoreAcceptance(store, other, fake.clock())
			failed, errs := failingChecks(t, run)
			if fmt.Sprint(failed) != fmt.Sprint(tc.fails) {
				t.Errorf("the checks that failed: %q; the ones that had to: %q", failed, tc.fails)
			}
			for _, name := range failed {
				t.Logf("%s: %v", name, errs[name])
			}
			// Whatever the checks found, Clear leaves nothing.
			if err := run.Clear(t.Context()); err != nil {
				t.Errorf("Clear: %v", err)
			}
			if left := fake.names(); len(left) != 0 {
				t.Errorf("after Clear the store holds %q", left)
			}
		})
	}
}

func TestStoreAcceptanceClearRemovesWhatARunLeftAndNothingElse(t *testing.T) {
	fake := newAcceptanceFake()
	store := &alteredStore{fakeTimedStore: fake.store}
	// A store that breaks the mark's conditions: that check stops part of
	// the way and leaves what it wrote.
	store.condition = func(name string, condition PutCondition) (PutCondition, error) {
		if present, ok := fake.store.object(name); ok && condition.Generation == 0 {
			condition.Generation = present.generation
		}
		return condition, nil
	}
	run := NewStoreAcceptance(store, nil, fake.clock())
	if failed, _ := failingChecks(t, run); fmt.Sprint(failed) != fmt.Sprint([]string{"the conditions of a mark's rewrite"}) {
		t.Fatalf("the checks that failed: %q", failed)
	}
	store.condition = nil

	// An object whose write the store made and never answered, which no
	// check knows of; an object outside the run's prefix; and objects that
	// are written again between Clear's listing and their removal. Every
	// removal has to be at the generation the object had when Clear listed
	// it: the first one of each object, made after the object was written
	// again, has to be refused and the second, after a new listing, made.
	unanswered := run.Prefix() + "mark-conditions/unanswered.json"
	fake.store.plant(unanswered, 0)
	outside := activePrefix + "batch_00000000000000000000000000000000.json"
	fake.store.plant(outside, 0)
	again := map[string]bool{}
	var removals []string
	store.removal = func(name string, generation int64) int64 {
		present, _ := fake.store.object(name)
		if generation <= 0 || generation != present.generation {
			t.Errorf("Clear removed %s at generation %d; it had generation %d when Clear listed it", name, generation, present.generation)
		}
		removals = append(removals, fmt.Sprintf("%s@%d", name, generation))
		if !again[name] {
			again[name] = true
			fake.store.plant(name, 0)
		}
		return generation
	}

	if err := run.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Each object twice: the first removal, refused, and the second.
	seen := map[string]int{}
	for _, removal := range removals {
		seen[removal[:strings.LastIndex(removal, "@")]]++
	}
	for name := range again {
		if seen[name] != 2 {
			t.Errorf("%s was removed %d times; its first removal, at the listed generation, had to be refused", name, seen[name])
		}
	}
	if left, err := run.Remaining(t.Context()); err != nil || len(left) != 0 {
		t.Errorf("after Clear: %q, %v", left, err)
	}
	if left := fake.names(); fmt.Sprint(left) != fmt.Sprint([]string{outside}) {
		t.Errorf("after Clear the store holds %q; only %s, which is not the run's, may be left", left, outside)
	}
	if !again[unanswered] {
		t.Error("Clear did not find the object whose write was never answered")
	}

	// A run that is not one of NewStoreAcceptance's has no prefix of its
	// own, and Clear refuses it.
	for _, prefix := range []string{"", StoreAcceptancePrefix, activePrefix, StoreAcceptancePrefix + "a/b/", StoreAcceptancePrefix + "x"} {
		other := &StoreAcceptance{store: fake.store, other: fake.store, prefix: prefix, clock: fake.clock()}
		if err := other.Clear(t.Context()); err == nil {
			t.Errorf("Clear of a run with the prefix %q went ahead", prefix)
		}
		if _, err := other.Remaining(t.Context()); err == nil {
			t.Errorf("Remaining of a run with the prefix %q went ahead", prefix)
		}
		for _, check := range other.Checks() {
			if err := check.Run(t.Context()); err == nil {
				t.Errorf("%s of a run with the prefix %q went ahead", check.Name, prefix)
			}
		}
	}
	if left := fake.names(); fmt.Sprint(left) != fmt.Sprint([]string{outside}) {
		t.Errorf("runs without a prefix of their own changed the store: %q", left)
	}
}

func TestStoreAcceptanceStaysInsideItsOwnPrefix(t *testing.T) {
	// The gateway's own prefixes in the batch bucket: the batch service's
	// and the marks' (this package), the custody drop's (custody/gcsdrop)
	// and the settlement outbox's (settleoutbox).
	production := []string{
		activePrefix, terminalPrefix, artifactPrefix, auctionActivePrefix, auctionTerminalPrefix,
		auctionArtifactPrefix, holdersPrefix, clockMarksPrefix, lostPrefix,
		"trustedrouter-custody/v1/", "trustedrouter-settle-outbox/v1/",
	}
	if err := apartFromProduction(StoreAcceptancePrefix, production); err != nil {
		t.Error(err)
	}
	// The guard itself: prefixes that a listing of either would reach into
	// the other's are refused.
	for _, near := range []string{"trustedrouter-", "trustedrouter-batches/", "trustedrouter-batches/v1/active/x/", "trustedrouter-custody/v1", ""} {
		if apartFromProduction(near, production) == nil {
			t.Errorf("the guard lets %q through", near)
		}
	}

	fake := newAcceptanceFake()
	first, second := NewStoreAcceptance(fake.store, nil, fake.clock()), NewStoreAcceptance(fake.store, nil, fake.clock())
	if first.Prefix() == second.Prefix() {
		t.Errorf("two runs have the one prefix %s", first.Prefix())
	}
	for _, run := range []*StoreAcceptance{first, second} {
		if err := run.ownPrefix(); err != nil {
			t.Error(err)
		}
	}

	// The fence: no call of a run reaches the store outside its prefix,
	// through the run's own adapter or through the other instance's.
	ctx := t.Context()
	outside := activePrefix + "batch_00000000000000000000000000000000.json"
	fake.store.plant(outside, 0)
	for which, store := range map[string]TimedStore{"the run's store": first.store, "the other instance's store": first.other} {
		for name, call := range map[string]func(string) error{
			"Get":       func(n string) error { _, err := store.Get(ctx, n); return err },
			"Put":       func(n string) error { _, err := store.Put(ctx, n, nil, PutCondition{}); return err },
			"PutTimed":  func(n string) error { _, err := store.PutTimed(ctx, n, nil, PutCondition{}); return err },
			"Delete":    func(n string) error { return store.Delete(ctx, n, 0) },
			"List":      func(n string) error { _, _, err := store.List(ctx, n, 10, ""); return err },
			"ListTimed": func(n string) error { _, _, err := store.ListTimed(ctx, n, 10, ""); return err },
			"ListAfter": func(n string) error { _, _, err := store.ListAfter(ctx, n, "", 10); return err },
		} {
			for _, target := range []string{outside, activePrefix, "", second.Prefix() + "x.json", StoreAcceptancePrefix} {
				if err := call(target); err == nil || !strings.Contains(err.Error(), "outside the run's prefix") {
					t.Errorf("%s: %s(%q) through the fence: %v", which, name, target, err)
				}
			}
			// Inside it the call reaches the store, whatever the store answers.
			if err := call(first.Prefix() + "inside.json"); err != nil && strings.Contains(err.Error(), "outside the run's prefix") {
				t.Errorf("%s: %s inside the run's prefix: %v", which, name, err)
			}
		}
	}
	if object, ok := fake.store.object(outside); !ok || object.generation == 0 {
		t.Error("a call through the fence reached the object outside the run's prefix")
	}
}

// apartFromProduction refuses a prefix that is a string prefix of one of the
// gateway's own prefixes, or has one of them as its string prefix: a listing
// of either would then reach into the other's objects. It also refuses one
// that shares its first part (up to the first "/") with any of them.
func apartFromProduction(prefix string, production []string) error {
	top := func(name string) string {
		if i := strings.Index(name, "/"); i >= 0 {
			return name[:i+1]
		}
		return name
	}
	for _, other := range production {
		if strings.HasPrefix(other, prefix) || strings.HasPrefix(prefix, other) || top(prefix) == top(other) {
			return fmt.Errorf("the prefix %q and the gateway's %q are not apart", prefix, other)
		}
	}
	return nil
}

// hangingStore is the fake store with one kind of call that never answers:
// it waits until its context ends. Its writes take the time of the clock of
// the test's bubble.
type hangingStore struct {
	*fakeTimedStore
	call  string
	mu    sync.Mutex
	hangs int
}

func (s *hangingStore) hang(ctx context.Context, call string) error {
	if call != s.call {
		return nil
	}
	s.mu.Lock()
	s.hangs++
	s.mu.Unlock()
	<-ctx.Done()
	return ctx.Err()
}

func (s *hangingStore) hung() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hangs
}

func (s *hangingStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if err := s.hang(ctx, "Get"); err != nil {
		return StoredObject{}, err
	}
	return s.fakeTimedStore.Get(ctx, name)
}

func (s *hangingStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	if err := s.hang(ctx, "Put"); err != nil {
		return StoredObject{}, err
	}
	s.fakeTimedStore.mu.Lock()
	s.fakeTimedStore.now = time.Now()
	s.fakeTimedStore.mu.Unlock()
	return s.fakeTimedStore.Put(ctx, name, data, condition)
}

func (s *hangingStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	if err := s.hang(ctx, "PutTimed"); err != nil {
		return TimedObject{}, err
	}
	s.fakeTimedStore.mu.Lock()
	s.fakeTimedStore.now = time.Now()
	s.fakeTimedStore.mu.Unlock()
	return s.fakeTimedStore.PutTimed(ctx, name, data, condition)
}

func (s *hangingStore) Delete(ctx context.Context, name string, generation int64) error {
	if err := s.hang(ctx, "Delete"); err != nil {
		return err
	}
	return s.fakeTimedStore.Delete(ctx, name, generation)
}

func (s *hangingStore) List(ctx context.Context, prefix string, limit int, token string) ([]ObjectMeta, string, error) {
	if err := s.hang(ctx, "List"); err != nil {
		return nil, "", err
	}
	return s.fakeTimedStore.List(ctx, prefix, limit, token)
}

func (s *hangingStore) ListTimed(ctx context.Context, prefix string, limit int, token string) ([]TimedObject, string, error) {
	if err := s.hang(ctx, "ListTimed"); err != nil {
		return nil, "", err
	}
	return s.fakeTimedStore.ListTimed(ctx, prefix, limit, token)
}

func (s *hangingStore) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	if err := s.hang(ctx, "ListAfter"); err != nil {
		return nil, false, err
	}
	return s.fakeTimedStore.ListAfter(ctx, prefix, after, limit)
}

func TestStoreAcceptanceBoundsEveryCall(t *testing.T) {
	// Each kind of call in turn never answers. Every check and Clear still
	// end, with the deadline of the call as their error, in the bubble's
	// time: a call without a deadline would wait for ever, and the bubble
	// would report it.
	const checkBound = 2 * time.Minute
	const clearFor = 3 * time.Minute
	for _, call := range []string{"Get", "Put", "PutTimed", "Delete", "List", "ListTimed", "ListAfter"} {
		t.Run(call, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := &hangingStore{fakeTimedStore: newFakeTimedStore(), call: call}
				run := NewStoreAcceptance(store, nil, RealStoreAcceptanceClock())
				for _, check := range run.Checks() {
					before, began := store.hung(), time.Now()
					err := check.Run(context.Background())
					if took := time.Since(began); took > checkBound {
						t.Errorf("%s took %v", check.Name, took)
					}
					switch hung := store.hung() > before; {
					case hung && !errors.Is(err, context.DeadlineExceeded):
						t.Errorf("%s met a call that never answered and returned %v", check.Name, err)
					case !hung && err != nil:
						t.Errorf("%s: %v", check.Name, err)
					}
				}
				ctx, cancel := context.WithTimeout(context.Background(), clearFor)
				defer cancel()
				before, began := store.hung(), time.Now()
				err := run.Clear(ctx)
				if took := time.Since(began); took > clearFor+acceptanceCallLimit {
					t.Errorf("Clear took %v", took)
				}
				if hung := store.hung() > before; hung != (err != nil) {
					t.Errorf("Clear met a call that never answered: %v; returned %v", hung, err)
				}
				if store.hung() == 0 {
					t.Errorf("no check and no Clear made a call of the kind %s", call)
				}
			})
		})
	}
}
