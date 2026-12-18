package batch

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// fakeTimedStore is a store for the tests of marks and permissions: objects
// with generations and the store's own times, conditions as the real store
// applies them, and a hook before and after every write.
type fakeTimedStore struct {
	mu      sync.Mutex
	now     time.Time
	next    int64
	objects map[string]fakeTimedObject
	// beforePut runs before a write is applied. An error from it means the
	// write did not happen.
	beforePut func(name string) error
	// afterPut runs after a write was applied. An error from it means the
	// write happened and its answer was lost.
	afterPut func(name string) error
	// beforeList runs before a listing; an error fails the listing.
	beforeList func(ctx context.Context, prefix string) error
	// beforeGet runs before a read is answered, with the read's context; an
	// error fails the read. It may also wait, for as long as it likes.
	beforeGet  func(ctx context.Context, name string) error
	puts       []string
	conditions []int64
	gets       []string
	lists      []string
	deletes    []string
}

type fakeTimedObject struct {
	generation int64
	stored     time.Time
	data       []byte
}

func newFakeTimedStore() *fakeTimedStore {
	return &fakeTimedStore{now: time.Unix(1800000000, 0).UTC(), next: 100, objects: map[string]fakeTimedObject{}}
}

func (s *fakeTimedStore) advance(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = s.now.Add(d)
}

// plant puts an object into the store as another instance would have, with
// the store's present time less the given age.
func (s *fakeTimedStore) plant(name string, age time.Duration) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	s.objects[name] = fakeTimedObject{generation: s.next, stored: s.now.Add(-age), data: format3.HolderMark()}
	return s.next
}

func (s *fakeTimedStore) object(name string) (fakeTimedObject, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	object, ok := s.objects[name]
	return object, ok
}

func (s *fakeTimedStore) Get(ctx context.Context, name string) (StoredObject, error) {
	s.mu.Lock()
	s.gets = append(s.gets, name)
	hook := s.beforeGet
	s.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, name); err != nil {
			return StoredObject{}, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	object, ok := s.objects[name]
	if !ok {
		return StoredObject{}, ErrNotFound
	}
	return StoredObject{Name: name, Data: object.data, Generation: object.generation}, nil
}

func (s *fakeTimedStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	written, err := s.PutTimed(ctx, name, data, condition)
	if err != nil {
		return StoredObject{}, err
	}
	return StoredObject{Name: name, Data: data, Generation: written.Generation}, nil
}

func (s *fakeTimedStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	s.mu.Lock()
	before, after := s.beforePut, s.afterPut
	s.puts = append(s.puts, name)
	s.conditions = append(s.conditions, condition.Generation)
	s.mu.Unlock()
	if before != nil {
		if err := before(name); err != nil {
			return TimedObject{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return TimedObject{}, err
	}
	s.mu.Lock()
	present := s.objects[name].generation // 0 when there is none
	if present != condition.Generation {
		s.mu.Unlock()
		return TimedObject{}, ErrPrecondition
	}
	s.next++
	written := fakeTimedObject{generation: s.next, stored: s.now, data: append([]byte(nil), data...)}
	s.objects[name] = written
	s.mu.Unlock()
	if after != nil {
		if err := after(name); err != nil {
			return TimedObject{}, err
		}
	}
	return TimedObject{Name: name, Generation: written.generation, Stored: written.stored}, nil
}

func (s *fakeTimedStore) Delete(_ context.Context, name string, generation int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deletes = append(s.deletes, fmt.Sprintf("%s@%d", name, generation))
	object, ok := s.objects[name]
	if !ok {
		return nil
	}
	if generation > 0 && object.generation != generation {
		return ErrPrecondition
	}
	delete(s.objects, name)
	return nil
}

func (s *fakeTimedStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	entries, next, err := s.ListTimed(ctx, prefix, limit, pageToken)
	if err != nil {
		return nil, "", err
	}
	out := make([]ObjectMeta, 0, len(entries))
	for _, entry := range entries {
		out = append(out, ObjectMeta{Name: entry.Name, Generation: entry.Generation})
	}
	return out, next, nil
}

// ListAfter lists the names under the prefix behind a name, in order: what
// the store's adapter does with a listing that begins at a name.
func (s *fakeTimedStore) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	s.mu.Lock()
	hook := s.beforeList
	s.lists = append(s.lists, prefix)
	s.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, prefix); err != nil {
			return nil, false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for name := range s.objects {
		if strings.HasPrefix(name, prefix) && name > after {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	more := len(names) > limit
	if more {
		names = names[:limit]
	}
	out := make([]ObjectMeta, 0, len(names))
	for _, name := range names {
		out = append(out, ObjectMeta{Name: name, Generation: s.objects[name].generation})
	}
	return out, more, nil
}

func (s *fakeTimedStore) ListTimed(ctx context.Context, prefix string, limit int, pageToken string) ([]TimedObject, string, error) {
	s.mu.Lock()
	hook := s.beforeList
	s.lists = append(s.lists, prefix)
	s.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, prefix); err != nil {
			return nil, "", err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for name := range s.objects {
		if strings.HasPrefix(name, prefix) && name > pageToken {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	next := ""
	if len(names) > limit {
		names = names[:limit]
		next = names[limit-1]
	}
	out := make([]TimedObject, 0, len(names))
	for _, name := range names {
		object := s.objects[name]
		out = append(out, TimedObject{Name: name, Generation: object.generation, Stored: object.stored})
	}
	return out, next, nil
}

// fakeClocks are the two clocks of a permission, moved by the test.
type fakeClocks struct {
	mu      sync.Mutex
	running time.Duration
	custody time.Time
}

func newFakeClocks() *fakeClocks {
	return &fakeClocks{running: time.Hour, custody: time.Unix(1800000000, 0).UTC()}
}

func (c *fakeClocks) clocks() HeldClocks {
	return HeldClocks{
		Running: func() time.Duration { c.mu.Lock(); defer c.mu.Unlock(); return c.running },
		Custody: func() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.custody },
	}
}

// advance moves both clocks.
func (c *fakeClocks) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running += d
	c.custody = c.custody.Add(d)
}

func (c *fakeClocks) advanceRunning(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running += d
}

func (c *fakeClocks) advanceCustody(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.custody = c.custody.Add(d)
}

// setRunning sets the running clock to a reading, such as the one it gives
// when it cannot be read.
func (c *fakeClocks) setRunning(reading time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running = reading
}

// fakeKeyring is a held keyring for tests: the fake held key of the
// protector tests, with a list of epochs. Each key operation judges the
// HeldUntil it is given with the fake's lock held, when it looks at the
// switch. An epoch's open_not_after is fakeOpenNotAfter unless a test sets
// another (setOpenNotAfter); the switch alone says whether it is held.
type fakeKeyring struct {
	*fakeHeldKeys
	openNotAfter map[format3.EpochID]int64
}

// fakeOpenNotAfter is the open_not_after of a fake keyring's epochs: long
// after every clock of the tests.
var fakeOpenNotAfter = time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC).Unix()

func newFakeKeyring(epochs ...format3.EpochID) *fakeKeyring {
	return &fakeKeyring{fakeHeldKeys: newFakeHeldKeys(epochs...), openNotAfter: map[format3.EpochID]int64{}}
}

// setOpenNotAfter sets the open_not_after that Held reports for the epoch.
func (k *fakeKeyring) setOpenNotAfter(epoch format3.EpochID, openNotAfter int64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.openNotAfter[epoch] = openNotAfter
}

// heldLasting is the epoch as a keyring that holds it to fakeOpenNotAfter
// reports it.
func heldLasting(epoch format3.EpochID) HeldEpoch {
	return HeldEpoch{ID: epoch, OpenNotAfter: fakeOpenNotAfter}
}

// As a keyring the fake says "not held" in a keyring's own words, and not
// in the words of the format 3 code.
func asKeyring(out []byte, err error) ([]byte, error) {
	if errors.Is(err, errHeldKeyUnavailable) {
		return nil, fmt.Errorf("fake keyring: %w", ErrHeldEpochNotHeld)
	}
	return out, err
}

func (k *fakeKeyring) WrapDEK(epoch format3.EpochID, until HeldUntil, dek, aad []byte) ([]byte, error) {
	return asKeyring(k.fakeHeldKeys.wrapWithin(epoch, until.lasts, dek, aad))
}

func (k *fakeKeyring) UnwrapDEK(epoch format3.EpochID, until HeldUntil, wrapped, aad []byte) ([]byte, error) {
	return asKeyring(k.fakeHeldKeys.unwrapWithin(epoch, nil, until.lasts, wrapped, aad))
}

func (k *fakeKeyring) MAC(epoch format3.EpochID, until HeldUntil, message []byte) ([]byte, error) {
	return asKeyring(k.fakeHeldKeys.macWithin(epoch, nil, until.lasts, message))
}

func (k *fakeKeyring) Has(epoch format3.EpochID) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.epochs[epoch]
}

func (k *fakeKeyring) Held() []HeldEpoch {
	k.mu.Lock()
	defer k.mu.Unlock()
	var held []HeldEpoch
	for epoch, has := range k.epochs {
		if has {
			openNotAfter, set := k.openNotAfter[epoch]
			if !set {
				openNotAfter = fakeOpenNotAfter
			}
			held = append(held, HeldEpoch{ID: epoch, OpenNotAfter: openNotAfter})
		}
	}
	sort.Slice(held, func(i, j int) bool { return held[i].ID.String() < held[j].ID.String() })
	return held
}

const marksTestWorker = "batch_worker_00112233aabbccdd"

type marksFixture struct {
	store       *fakeTimedStore
	clocks      *fakeClocks
	keyring     *fakeKeyring
	permissions *heldPermissions
	marks       *heldMarks
}

func newMarksFixture(epochs ...format3.EpochID) *marksFixture {
	f := &marksFixture{store: newFakeTimedStore(), clocks: newFakeClocks(), keyring: newFakeKeyring(epochs...)}
	f.permissions = newHeldPermissions(f.clocks.clocks())
	f.marks = newHeldMarks(f.store, f.keyring, f.permissions, marksTestWorker, nil)
	return f
}

// tick moves the store's clock and both of the instance's clocks.
func (f *marksFixture) tick(d time.Duration) {
	f.store.advance(d)
	f.clocks.advance(d)
}

func TestPermissionRunsFromTheSendingOfAnAcknowledgedMarkWrite(t *testing.T) {
	f := newMarksFixture(heldTestEpoch)
	if f.permissions.has(heldTestEpoch) {
		t.Fatal("a process starts with a permission")
	}

	// The store takes ten minutes to answer. The permission then lasts 30
	// minutes from the sending, which is 20 from the answer.
	f.store.afterPut = func(string) error { f.tick(10 * time.Minute); return nil }
	f.marks.writeAll(context.Background())
	f.store.afterPut = nil
	// Two marks were written, the epoch's first: 20 minutes have passed
	// since the epoch's mark was sent.
	if !f.permissions.has(heldTestEpoch) {
		t.Fatal("no permission after an acknowledged mark write")
	}
	f.tick(10*time.Minute - time.Second)
	if !f.permissions.has(heldTestEpoch) {
		t.Error("the permission ended before 30 minutes from the sending")
	}
	f.tick(time.Second)
	if f.permissions.has(heldTestEpoch) {
		t.Error("the permission lasted 30 minutes from the sending or more")
	}

	// An answer that comes after 30 minutes grants nothing.
	f.store.afterPut = func(name string) error {
		if name == holderMarkName(heldTestEpoch, marksTestWorker) {
			f.tick(30 * time.Minute)
		}
		return nil
	}
	f.marks.writeAll(context.Background())
	f.store.afterPut = nil
	if f.permissions.has(heldTestEpoch) {
		t.Error("an answer that came 30 minutes after the sending granted a permission")
	}

	// One acknowledged write restores it.
	f.marks.writeAll(context.Background())
	if !f.permissions.has(heldTestEpoch) {
		t.Error("an acknowledged write did not restore the permission")
	}
	// It is the epoch's own: another epoch has none.
	if f.permissions.has(heldOtherEpoch) {
		t.Error("a permission for one epoch counts for another")
	}
}

func TestPermissionNeedsAnAcknowledgedWrite(t *testing.T) {
	lost := errors.New("store: no answer")
	cases := map[string]func(f *marksFixture){
		"the write is refused": func(f *marksFixture) {
			f.store.beforePut = func(string) error { return lost }
		},
		"the write happens and its answer is lost": func(f *marksFixture) {
			f.store.afterPut = func(string) error { return lost }
		},
		"the context has ended": func(*marksFixture) {},
	}
	for name, arrange := range cases {
		f := newMarksFixture(heldTestEpoch)
		arrange(f)
		ctx := context.Background()
		if name == "the context has ended" {
			ended, cancel := context.WithCancel(ctx)
			cancel()
			ctx = ended
		}
		_, _, ok := f.marks.writeAll(ctx)
		if ok || f.permissions.has(heldTestEpoch) {
			t.Errorf("%s: writeAll said %v and a permission exists: %v", name, ok, f.permissions.has(heldTestEpoch))
		}
	}

	// A restart: the marks are in the store, the new process has no
	// permission until its own write is acknowledged.
	f := newMarksFixture(heldTestEpoch)
	f.marks.writeAll(context.Background())
	restarted := newHeldPermissions(f.clocks.clocks())
	if restarted.has(heldTestEpoch) {
		t.Error("a restarted process has a permission")
	}
}

func TestPermissionEndsOnEitherClock(t *testing.T) {
	// With either clock stopped or set far off, the other still ends it.
	type move func(*fakeClocks)
	cases := map[string]struct {
		move move
		want bool
	}{
		"29 minutes on both":                         {func(c *fakeClocks) { c.advance(29 * time.Minute) }, true},
		"30 minutes on both":                         {func(c *fakeClocks) { c.advance(30 * time.Minute) }, false},
		"the custody clock stopped":                  {func(c *fakeClocks) { c.advanceRunning(30 * time.Minute) }, false},
		"the running clock stopped":                  {func(c *fakeClocks) { c.advanceCustody(30 * time.Minute) }, false},
		"the custody clock set a day ahead":          {func(c *fakeClocks) { c.advanceCustody(24 * time.Hour) }, false},
		"the running clock a day ahead":              {func(c *fakeClocks) { c.advanceRunning(24 * time.Hour) }, false},
		"the custody clock stopped, 29 on the other": {func(c *fakeClocks) { c.advanceRunning(29 * time.Minute) }, true},
	}
	for name, tc := range cases {
		f := newMarksFixture(heldTestEpoch)
		f.marks.writeAll(context.Background())
		tc.move(f.clocks)
		if got := f.permissions.has(heldTestEpoch); got != tc.want {
			t.Errorf("%s: permission %v, want %v", name, got, tc.want)
		}
	}
}

func TestAnEarlierPermissionIsNotCutShort(t *testing.T) {
	// An answer to an older write that is recorded after a newer one does
	// not shorten the permission.
	clocks := newFakeClocks()
	permissions := newHeldPermissions(clocks.clocks())
	older := permissions.sending()
	clocks.advance(10 * time.Minute)
	newer := permissions.sending()
	permissions.acknowledged(heldLasting(heldTestEpoch), newer)
	permissions.acknowledged(heldLasting(heldTestEpoch), older)
	clocks.advance(25 * time.Minute) // 35 after the older sending, 25 after the newer
	if !permissions.has(heldTestEpoch) {
		t.Error("recording an older write's answer cut the permission short")
	}
	clocks.advance(5 * time.Minute)
	if permissions.has(heldTestEpoch) {
		t.Error("the permission outlived 30 minutes from the newest sending")
	}

	// forget drops what the keyring no longer holds, and nothing else.
	permissions.acknowledged(heldLasting(heldTestEpoch), permissions.sending())
	permissions.acknowledged(heldLasting(heldOtherEpoch), permissions.sending())
	permissions.forget(map[format3.EpochID]bool{heldOtherEpoch: true})
	if permissions.has(heldTestEpoch) || !permissions.has(heldOtherEpoch) {
		t.Error("forget")
	}
}

func TestPermittedKeysAskAtEachAct(t *testing.T) {
	f := newMarksFixture(heldTestEpoch)
	keys := &permittedKeys{keyring: f.keyring, permissions: f.permissions}
	dek := make([]byte, format3.DEKSize)
	aad := []byte("aad")

	// Held and no permission yet: nothing is done with the key.
	if keys.MayUse(heldTestEpoch) {
		t.Fatal("may use an epoch without a permission")
	}
	if _, err := keys.WrapDEK(heldTestEpoch, dek, aad); !errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("wrap without a permission: %v", err)
	}
	if _, err := keys.MAC(heldTestEpoch, aad); !errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("MAC without a permission: %v", err)
	}
	if _, wraps, unwraps, macs := f.keyring.counts(); wraps+unwraps+macs != 0 {
		t.Error("the keyring was used without a permission")
	}

	f.marks.writeAll(context.Background())
	wrapped, err := keys.WrapDEK(heldTestEpoch, dek, aad)
	if err != nil || !keys.MayUse(heldTestEpoch) {
		t.Fatalf("wrap with a permission: %v", err)
	}
	// The permission runs out between two acts: the second is refused.
	f.clocks.advance(heldPermissionFor)
	if _, err := keys.UnwrapDEK(heldTestEpoch, wrapped, aad); !errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("unwrap after the permission ran out: %v", err)
	}
	if _, _, unwraps, _ := f.keyring.counts(); unwraps != 0 {
		t.Error("the keyring unwrapped after the permission ran out")
	}
	// A permission without the epoch in the keyring is nothing either.
	f.marks.writeAll(context.Background())
	f.keyring.setUsable(heldTestEpoch, false)
	if keys.MayUse(heldTestEpoch) {
		t.Error("may use an epoch the keyring does not hold")
	}
	if _, err := keys.UnwrapDEK(heldTestEpoch, wrapped, aad); !errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("unwrap of an epoch the keyring does not hold: %v", err)
	}

	// The protector works over these keys as over any held key.
	f.keyring.setUsable(heldTestEpoch, true)
	protector := &heldProtector{keys: keys}
	_, job, err := protector.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestObjectName(heldTestID))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := protector.seal(job, itemResultName(heldTestID, 0), []byte("an answer"))
	if err != nil {
		t.Fatal(err)
	}
	f.clocks.advance(heldPermissionFor)
	if _, err := protector.open(context.Background(), job, itemResultName(heldTestID, 0), sealed); !errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("an open from memory after the permission ran out: %v", err)
	}
}

func TestPermittedKeysSayWhyTheyRefuse(t *testing.T) {
	// The format 3 code goes by what a key operation says itself. The
	// keyring loses the epoch between the question and its own operation:
	// that is "not usable now", for each operation, also through the
	// protector. Every other error of the keyring is passed on as it is.
	f := newMarksFixture(heldTestEpoch)
	keys := &permittedKeys{keyring: f.keyring, permissions: f.permissions}
	f.marks.writeAll(context.Background())
	dek := make([]byte, format3.DEKSize)
	aad := []byte("aad")
	wrapped, err := keys.WrapDEK(heldTestEpoch, dek, aad)
	if err != nil {
		t.Fatal(err)
	}
	protector := &heldProtector{keys: keys}
	manifest, job, err := protector.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestObjectName(heldTestID))
	if err != nil {
		t.Fatal(err)
	}
	name := itemResultName(heldTestID, 0)
	sealed, err := protector.seal(job, name, []byte("an answer"))
	if err != nil {
		t.Fatal(err)
	}

	lose := func() { f.keyring.setUsable(heldTestEpoch, false) }
	f.keyring.onWrap, f.keyring.onUnwrap, f.keyring.onMAC = lose, lose, lose
	fresh := func() *heldProtector { return &heldProtector{keys: keys} }
	refused := map[string]func() error{
		"a wrap":    func() error { _, err := keys.WrapDEK(heldTestEpoch, dek, aad); return err },
		"an unwrap": func() error { _, err := keys.UnwrapDEK(heldTestEpoch, wrapped, aad); return err },
		"a MAC":     func() error { _, err := keys.MAC(heldTestEpoch, aad); return err },
		"an open of content": func() error {
			_, err := fresh().open(context.Background(), job, name, sealed)
			return err
		},
		"an open of the manifest": func() error {
			_, err := fresh().manifestFor(context.Background(), heldTestID, manifestObjectName(heldTestID), heldTestEpoch, job.manifestHash, fetchBytes(manifest, nil))
			return err
		},
	}
	for label, act := range refused {
		f.keyring.setUsable(heldTestEpoch, true)
		if !keys.MayUse(heldTestEpoch) {
			t.Fatalf("%s: the fixture has no permission", label)
		}
		err := act()
		if !errors.Is(err, errHeldKeyUnavailable) {
			t.Errorf("%s while the keyring loses the epoch: %v", label, err)
		}
		var failed *heldCheckError
		if errors.Is(err, errHeldArtifact) || errors.As(err, &failed) {
			t.Errorf("%s while the keyring loses the epoch says that something stored is wrong: %v", label, err)
		}
	}
	f.keyring.onWrap, f.keyring.onUnwrap, f.keyring.onMAC = nil, nil, nil
	f.keyring.setUsable(heldTestEpoch, true)

	// An unwrap that was made and does not open is the keyring's own error,
	// and so is an operation that fails for a reason of its own.
	damaged := append([]byte(nil), wrapped...)
	damaged[20] ^= 1
	if _, err := keys.UnwrapDEK(heldTestEpoch, damaged, aad); err == nil || errors.Is(err, errHeldKeyUnavailable) || errors.Is(err, ErrHeldEpochNotHeld) {
		t.Errorf("an unwrap of a damaged wrap: %v", err)
	}
	broken := errors.New("fake keyring: no randomness")
	f.keyring.wrapErr, f.keyring.macErr = broken, broken
	if _, err := keys.WrapDEK(heldTestEpoch, dek, aad); !errors.Is(err, broken) || errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("a wrap that fails for a reason of its own: %v", err)
	}
	if _, err := keys.MAC(heldTestEpoch, aad); !errors.Is(err, broken) || errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("a MAC that fails for a reason of its own: %v", err)
	}
	f.keyring.wrapErr, f.keyring.macErr = nil, nil
}

func TestMarksAreWrittenCreateOnlyThenAgainstTheirOwnGeneration(t *testing.T) {
	f := newMarksFixture(heldTestEpoch, heldOtherEpoch)
	held, storeNow, ok := f.marks.writeAll(context.Background())
	if !ok || len(held) != 2 || !storeNow.Equal(f.store.now) {
		t.Fatalf("writeAll: %v, %v, %v", held, storeNow, ok)
	}
	wantNames := []string{
		holderMarkName(heldTestEpoch, marksTestWorker),
		holderMarkName(heldOtherEpoch, marksTestWorker),
		clockMarkName(marksTestWorker),
	}
	// The epochs' marks first, in either order, and the clock mark last.
	epochsFirst := append([]string(nil), f.store.puts[:min(2, len(f.store.puts))]...)
	sort.Strings(epochsFirst)
	wantEpochs := append([]string(nil), wantNames[:2]...)
	sort.Strings(wantEpochs)
	if len(f.store.puts) != 3 || fmt.Sprint(epochsFirst) != fmt.Sprint(wantEpochs) || f.store.puts[2] != wantNames[2] {
		t.Errorf("marks written: %v, want the two epochs' first and then the clock's", f.store.puts)
	}
	if fmt.Sprint(f.store.conditions) != "[0 0 0]" {
		t.Errorf("first writes' conditions: %v, want create-only", f.store.conditions)
	}
	for _, name := range wantNames {
		object, ok := f.store.object(name)
		if !ok || string(object.data) != `{"v":1}` {
			t.Errorf("%s holds %q", name, object.data)
		}
	}
	first, _ := f.store.object(wantNames[0])

	// The second pass writes each again, with the generation of its own last
	// write as the condition.
	f.tick(heldMarkEvery)
	f.store.puts, f.store.conditions = nil, nil
	f.marks.writeAll(context.Background())
	condition := int64(-1)
	for i, name := range f.store.puts {
		if name == wantNames[0] {
			condition = f.store.conditions[i]
		}
	}
	if condition != first.generation {
		t.Errorf("the second write's condition is %d, want the first write's generation %d", condition, first.generation)
	}
	second, _ := f.store.object(wantNames[0])
	if second.generation == first.generation || !second.stored.After(first.stored) {
		t.Error("the mark was not written again in place")
	}
	if len(f.store.gets) != 0 {
		t.Errorf("a mark was read without need: %v", f.store.gets)
	}

	// The clock mark is written in any case: also with no epoch at all.
	empty := newMarksFixture()
	if _, _, ok := empty.marks.writeAll(context.Background()); !ok || fmt.Sprint(empty.store.puts) != fmt.Sprint([]string{clockMarkName(marksTestWorker)}) {
		t.Errorf("without epochs: %v, %v", empty.store.puts, ok)
	}
}

func TestMarkWriteAgainstAChangedGenerationReadsAndWritesOnceMore(t *testing.T) {
	name := holderMarkName(heldTestEpoch, marksTestWorker)

	// Something else wrote the name since: the condition fails, the present
	// generation is read, and one more write goes against that.
	f := newMarksFixture(heldTestEpoch)
	f.marks.writeAll(context.Background())
	foreign := f.store.plant(name, 0)
	f.tick(heldMarkEvery)
	f.store.puts, f.store.conditions, f.store.gets = nil, nil, nil
	f.clocks.advance(heldPermissionFor) // the old permission is over
	f.marks.writeAll(context.Background())
	if fmt.Sprint(f.store.gets) != fmt.Sprint([]string{name}) || len(f.store.conditions) < 2 || f.store.conditions[1] != foreign {
		t.Errorf("after a failed condition: gets %v, conditions %v, want one read and a write against %d", f.store.gets, f.store.conditions, foreign)
	}
	if !f.permissions.has(heldTestEpoch) {
		t.Error("the second write was acknowledged and granted nothing")
	}

	// The mark is gone: the present generation is none, so the one more
	// write is create-only.
	f = newMarksFixture(heldTestEpoch)
	f.marks.writeAll(context.Background())
	own, _ := f.store.object(name)
	if err := f.store.Delete(context.Background(), name, own.generation); err != nil {
		t.Fatal(err)
	}
	f.store.puts, f.store.conditions = nil, nil
	f.marks.writeAll(context.Background())
	if len(f.store.conditions) < 2 || f.store.conditions[0] != own.generation || f.store.conditions[1] != 0 {
		t.Errorf("after the mark was removed: conditions %v", f.store.conditions)
	}

	// The permission of the second write runs from the second sending.
	f = newMarksFixture(heldTestEpoch)
	f.marks.writeAll(context.Background())
	f.store.plant(name, 0)
	f.clocks.advance(heldPermissionFor)
	failedOnce := false
	f.store.beforePut = func(written string) error {
		if written == name && !failedOnce {
			failedOnce = true
			f.clocks.advance(20 * time.Minute) // the first, refused try takes 20 minutes
		}
		return nil
	}
	f.marks.writeAll(context.Background())
	f.store.beforePut = nil
	f.clocks.advance(29 * time.Minute)
	if !f.permissions.has(heldTestEpoch) {
		t.Error("the permission of a second write was counted from the first, refused one")
	}

	// The one more write is the last: if its condition fails too, nothing is
	// granted in this pass, and no third write is made.
	f = newMarksFixture(heldTestEpoch)
	f.marks.writeAll(context.Background())
	f.clocks.advance(heldPermissionFor)
	f.store.puts = nil
	f.store.beforePut = func(written string) error {
		if written == name {
			f.store.plant(name, 0) // somebody keeps writing the name
		}
		return nil
	}
	f.marks.writeAll(context.Background())
	f.store.beforePut = nil
	tries := 0
	for _, written := range f.store.puts {
		if written == name {
			tries++
		}
	}
	if tries != 2 || f.permissions.has(heldTestEpoch) {
		t.Errorf("%d writes of a mark whose condition keeps failing, permission %v", tries, f.permissions.has(heldTestEpoch))
	}

	// A read that fails ends the try: no second write.
	f = newMarksFixture(heldTestEpoch)
	f.marks.writeAll(context.Background())
	f.store.plant(name, 0)
	f.clocks.advance(heldPermissionFor)
	failing := &getFailingStore{fakeTimedStore: f.store}
	f.marks.store = failing
	f.store.puts = nil
	f.marks.writeAll(context.Background())
	if len(f.store.puts) != 2 || f.permissions.has(heldTestEpoch) { // the mark once, the clock mark once
		t.Errorf("after a failed read: writes %v, permission %v", f.store.puts, f.permissions.has(heldTestEpoch))
	}
}

// getFailingStore is a store whose reads fail.
type getFailingStore struct {
	*fakeTimedStore
}

func (s *getFailingStore) Get(context.Context, string) (StoredObject, error) {
	return StoredObject{}, errors.New("store: read failed")
}

func TestLookSeesAnotherHoldersFreshMarkAndRemovesOldOnes(t *testing.T) {
	f := newMarksFixture(heldTestEpoch, heldOtherEpoch)
	// Another instance holds the first epoch and wrote 29 minutes ago; one
	// that held the second wrote 31 minutes ago; two marks are over a day
	// old, and one clock mark is.
	fresh := holderMarkName(heldTestEpoch, "batch_worker_ffffffffffffffff")
	stale := holderMarkName(heldOtherEpoch, "batch_worker_ffffffffffffffff")
	dayOld := holderMarkName(heldTestEpoch, "batch_worker_1111111111111111")
	dayOldOther := holderMarkName(heldOtherEpoch, "batch_worker_1111111111111111")
	oldClock := clockMarkName("batch_worker_1111111111111111")
	youngClock := clockMarkName("batch_worker_ffffffffffffffff")
	f.store.plant(fresh, 29*time.Minute+59*time.Second)
	f.store.plant(stale, 30*time.Minute)
	dayOldGeneration := f.store.plant(dayOld, 24*time.Hour+time.Second)
	f.store.plant(dayOldOther, 48*time.Hour)
	f.store.plant(oldClock, 25*time.Hour)
	f.store.plant(youngClock, 24*time.Hour) // exactly a day: stays
	exactDay := holderMarkName(heldTestEpoch, "batch_worker_2222222222222222")
	f.store.plant(exactDay, 24*time.Hour) // exactly a day: stays
	unrelated := "trustedrouter-batches/v1/active/" + heldTestID + ".json"
	f.store.plant(unrelated, 72*time.Hour)

	f.marks.pass(context.Background(), time.Now().Add(time.Minute))
	if !f.marks.otherHolderSeen(heldTestEpoch) {
		t.Error("another instance's mark of 29 minutes was not seen as another holder")
	}
	if f.marks.otherHolderSeen(heldOtherEpoch) {
		t.Error("a mark of 30 minutes counts as another holder")
	}
	for _, name := range []string{dayOld, dayOldOther, oldClock} {
		if _, ok := f.store.object(name); ok {
			t.Errorf("%s is more than a day old and was not removed", name)
		}
	}
	for _, name := range []string{fresh, stale, youngClock, exactDay, unrelated,
		holderMarkName(heldTestEpoch, marksTestWorker), clockMarkName(marksTestWorker)} {
		if _, ok := f.store.object(name); !ok {
			t.Errorf("%s was removed", name)
		}
	}
	wantDelete := fmt.Sprintf("%s@%d", dayOld, dayOldGeneration)
	found := false
	for _, deleted := range f.store.deletes {
		if deleted == wantDelete {
			found = true
		}
		if strings.HasSuffix(deleted, "@0") {
			t.Errorf("a mark was removed without its generation: %s", deleted)
		}
	}
	if !found {
		t.Errorf("removals %v do not name the generation listed (%s)", f.store.deletes, wantDelete)
	}

	// The instance's own mark is no other holder.
	alone := newMarksFixture(heldTestEpoch)
	alone.marks.pass(context.Background(), time.Now().Add(time.Minute))
	if alone.marks.otherHolderSeen(heldTestEpoch) {
		t.Error("an instance took its own mark for another holder")
	}
	// A mark that the store dates after this pass's clock mark is fresh.
	ahead := newMarksFixture(heldTestEpoch)
	ahead.store.plant(holderMarkName(heldTestEpoch, "batch_worker_ffffffffffffffff"), -5*time.Second)
	ahead.marks.pass(context.Background(), time.Now().Add(time.Minute))
	if !ahead.marks.otherHolderSeen(heldTestEpoch) {
		t.Error("a mark newer than the clock mark was not seen as another holder")
	}
}

func TestLookRemovesAtMostAHundredMarksAPass(t *testing.T) {
	f := newMarksFixture(heldTestEpoch)
	for i := 0; i < 150; i++ {
		f.store.plant(holderMarkName(heldTestEpoch, fmt.Sprintf("batch_worker_%016x", i)), 30*time.Hour)
	}
	f.marks.pass(context.Background(), time.Now().Add(time.Minute))
	if len(f.store.deletes) != heldMarkRemoveAtOnce {
		t.Errorf("%d marks removed in one pass, want %d", len(f.store.deletes), heldMarkRemoveAtOnce)
	}
	f.tick(heldMarkEvery)
	f.marks.pass(context.Background(), time.Now().Add(time.Minute))
	left := 0
	for name := range f.store.objects {
		if strings.HasPrefix(name, epochMarksPrefix(heldTestEpoch)) && name != holderMarkName(heldTestEpoch, marksTestWorker) {
			left++
		}
	}
	if left != 0 {
		t.Errorf("%d old marks left after two passes", left)
	}
}

func TestAListingThatFailsOrDoesNotEndShowsNoOtherHolder(t *testing.T) {
	other := holderMarkName(heldTestEpoch, "batch_worker_ffffffffffffffff")

	// A failing listing.
	f := newMarksFixture(heldTestEpoch)
	f.store.plant(other, time.Minute)
	f.marks.pass(context.Background(), time.Now().Add(time.Minute))
	if !f.marks.otherHolderSeen(heldTestEpoch) {
		t.Fatal("the fixture's other holder is not seen")
	}
	f.store.plant(holderMarkName(heldTestEpoch, "batch_worker_1111111111111111"), 30*time.Hour)
	f.store.beforeList = func(context.Context, string) error { return errors.New("store: listing failed") }
	f.store.deletes = nil
	f.marks.pass(context.Background(), time.Now().Add(time.Minute))
	if f.marks.otherHolderSeen(heldTestEpoch) {
		t.Error("a failed listing still shows another holder")
	}
	if len(f.store.deletes) != 0 {
		t.Errorf("marks were removed after a failed listing: %v", f.store.deletes)
	}

	// A listing that fails on a later page: what the earlier pages showed is
	// not used either.
	partial := newMarksFixture(heldTestEpoch)
	for i := 0; i < heldMarkListPageSize+5; i++ {
		partial.store.plant(holderMarkName(heldTestEpoch, fmt.Sprintf("batch_worker_%016x", i)), time.Minute)
	}
	partial.store.plant(holderMarkName(heldTestEpoch, "batch_worker_0000000000000000"), 30*time.Hour)
	pages := 0
	partial.store.beforeList = func(_ context.Context, prefix string) error {
		if prefix != epochMarksPrefix(heldTestEpoch) {
			return nil
		}
		pages++
		if pages == 2 {
			return errors.New("store: the second page failed")
		}
		return nil
	}
	partial.marks.pass(context.Background(), time.Now().Add(time.Minute))
	if pages != 2 || partial.marks.otherHolderSeen(heldTestEpoch) {
		t.Errorf("after %d pages, the second failed: another holder is shown: %v", pages, partial.marks.otherHolderSeen(heldTestEpoch))
	}
	for _, removed := range partial.store.deletes {
		if strings.HasPrefix(removed, epochMarksPrefix(heldTestEpoch)) {
			t.Errorf("a mark was removed on a listing that failed: %s", removed)
		}
	}

	// More marks than one look reads: 20 pages of 1000.
	many := newMarksFixture(heldTestEpoch)
	for i := 0; i < heldMarkListPages*heldMarkListPageSize+1; i++ {
		many.store.plant(holderMarkName(heldTestEpoch, fmt.Sprintf("batch_worker_%016x", i)), time.Minute)
	}
	many.marks.pass(context.Background(), time.Now().Add(time.Minute))
	if many.marks.otherHolderSeen(heldTestEpoch) {
		t.Error("a listing that did not end within its pages shows another holder")
	}
	listed := 0
	for _, prefix := range many.store.lists {
		if prefix == epochMarksPrefix(heldTestEpoch) {
			listed++
		}
	}
	if listed != heldMarkListPages {
		t.Errorf("%d pages were read, want %d", listed, heldMarkListPages)
	}

	// Without an acknowledged clock mark there is no store time: no look,
	// and what an earlier look showed is not kept.
	g := newMarksFixture(heldTestEpoch)
	g.store.plant(other, time.Minute)
	g.marks.pass(context.Background(), time.Now().Add(time.Minute))
	g.store.afterPut = func(name string) error {
		if name == clockMarkName(marksTestWorker) {
			return errors.New("store: no answer")
		}
		return nil
	}
	g.store.lists = nil
	g.marks.pass(context.Background(), time.Now().Add(time.Minute))
	if len(g.store.lists) != 0 || g.marks.otherHolderSeen(heldTestEpoch) {
		t.Errorf("without a clock mark: listings %v, other holder %v", g.store.lists, g.marks.otherHolderSeen(heldTestEpoch))
	}
	if !g.permissions.has(heldTestEpoch) {
		t.Error("a lost clock mark cost the epoch's permission")
	}
}

func TestASlowLookDoesNotDelayTheNextPass(t *testing.T) {
	// A listing that never answers is given up when the look's time is over;
	// the marks of this pass were written and acknowledged before it began.
	f := newMarksFixture(heldTestEpoch)
	f.store.beforeList = func(ctx context.Context, _ string) error {
		if !f.permissions.has(heldTestEpoch) {
			t.Error("the look began before the epoch's mark was acknowledged")
		}
		<-ctx.Done()
		return ctx.Err()
	}
	began := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.marks.pass(context.Background(), began.Add(200*time.Millisecond))
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a pass did not end with its look's time")
	}
	if elapsed := time.Since(began); elapsed < 150*time.Millisecond {
		t.Errorf("the pass ended after %v, before the look's time", elapsed)
	}
	if !f.permissions.has(heldTestEpoch) || f.marks.otherHolderSeen(heldTestEpoch) {
		t.Error("a slow look changed the permission or showed another holder")
	}
	// The epoch the keyring gave up is forgotten.
	f.keyring.setUsable(heldTestEpoch, false)
	f.store.beforeList = nil
	f.marks.pass(context.Background(), time.Now().Add(time.Minute))
	if f.permissions.has(heldTestEpoch) {
		t.Error("a permission was kept for an epoch the keyring no longer holds")
	}
}

func TestMarksOfManyEpochsAreWrittenSideBySide(t *testing.T) {
	var epochs []format3.EpochID
	for i := 0; i < 3*heldMarkWritesAtOnce; i++ {
		epoch := heldTestEpoch
		epoch[14], epoch[15] = byte(i>>8), byte(i)
		epochs = append(epochs, epoch)
	}

	// With every write held back, exactly as many are out as may be at once:
	// not one after the other, and not all of them.
	f := newMarksFixture(epochs...)
	release := make(chan struct{})
	var mu sync.Mutex
	out := 0
	f.store.beforePut = func(string) error {
		mu.Lock()
		out++
		mu.Unlock()
		<-release
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.marks.writeAll(context.Background())
	}()
	outNow := func() int { mu.Lock(); defer mu.Unlock(); return out }
	deadline := time.Now().Add(10 * time.Second)
	for outNow() < heldMarkWritesAtOnce && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // room for a write too many to show
	if got := outNow(); got != heldMarkWritesAtOnce {
		t.Errorf("%d marks are being written at once, want %d", got, heldMarkWritesAtOnce)
	}
	close(release)
	<-done
	for _, epoch := range epochs {
		if !f.permissions.has(epoch) {
			t.Fatalf("epoch %s got no permission", epoch)
		}
	}
	if len(f.store.puts) != len(epochs)+1 || f.store.puts[len(epochs)] != clockMarkName(marksTestWorker) {
		t.Errorf("%d marks written; the clock mark has to be the last", len(f.store.puts))
	}

	// One epoch whose write does not come back does not hold up the others
	// and costs none of them its permission.
	g := newMarksFixture(epochs...)
	stuck := holderMarkName(epochs[0], marksTestWorker)
	unstick := make(chan struct{})
	g.store.beforePut = func(name string) error {
		if name == stuck {
			<-unstick
			return errors.New("store: no answer")
		}
		return nil
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		g.marks.writeAll(context.Background())
	}()
	deadline = time.Now().Add(10 * time.Second)
	for {
		granted := 0
		for _, epoch := range epochs[1:] {
			if g.permissions.has(epoch) {
				granted++
			}
		}
		if granted == len(epochs)-1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d epochs have a permission while one write hangs", granted, len(epochs)-1)
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-finished:
		t.Fatal("writeAll returned while a write was still out")
	default:
	}
	close(unstick)
	<-finished
	if g.permissions.has(epochs[0]) {
		t.Error("the write that got no answer granted a permission")
	}
}

func TestMarkNames(t *testing.T) {
	epoch := heldTestEpoch.String()
	if got, want := holderMarkName(heldTestEpoch, marksTestWorker), "trustedrouter-batches/v1/holders/"+epoch+"/"+marksTestWorker+".json"; got != want {
		t.Errorf("a holder mark is at %q, want %q", got, want)
	}
	if got, want := clockMarkName(marksTestWorker), "trustedrouter-batches/v1/holders/clock/"+marksTestWorker+".json"; got != want {
		t.Errorf("a clock mark is at %q, want %q", got, want)
	}
	if !strings.HasPrefix(holderMarkName(heldTestEpoch, marksTestWorker), epochMarksPrefix(heldTestEpoch)) ||
		strings.HasPrefix(clockMarkName(marksTestWorker), epochMarksPrefix(heldTestEpoch)) {
		t.Error("the prefixes of an epoch's marks and of the clock marks")
	}
	if _, ok := format3.ParseEpochID("clock"); ok {
		t.Error("clock is an epoch id")
	}
}
