package custody

import (
	"sync"
	"testing"
	"time"
)

func TestNonDecreasing(t *testing.T) {
	base := newFakeClock()
	clock := NonDecreasing(base.Now)
	start := clock()
	if start.Unix() != testStart {
		t.Fatalf("the clock starts at %d, want the base clock's %d", start.Unix(), testStart)
	}
	base.Advance(time.Hour)
	if got := clock(); got.Unix() != testStart+3600 {
		t.Fatalf("the clock did not follow the base clock forward: %d", got.Unix())
	}
	// The base clock steps back: the clock holds the latest time it gave.
	base.Set(testStart - 86400)
	if got := clock(); got.Unix() != testStart+3600 {
		t.Fatalf("the clock went back to %d", got.Unix())
	}
	base.Set(testStart + 3599)
	if got := clock(); got.Unix() != testStart+3600 {
		t.Fatalf("the clock went back to %d", got.Unix())
	}
	base.Set(testStart + 3601)
	if got := clock(); got.Unix() != testStart+3601 {
		t.Fatalf("the clock did not move on once the base clock passed it: %d", got.Unix())
	}
	// Two clocks over one base keep their own latest time.
	other := NonDecreasing(base.Now)
	base.Set(testStart)
	if got := other(); got.Unix() != testStart {
		t.Fatalf("a new clock starts at %d", got.Unix())
	}
	if got := clock(); got.Unix() != testStart+3601 {
		t.Fatalf("the first clock went back to %d", got.Unix())
	}
}

func TestNonDecreasingIsSafeForConcurrentUse(t *testing.T) {
	base := newFakeClock()
	clock := NonDecreasing(base.Now)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			last := clock()
			for range 200 {
				base.Advance(time.Second)
				now := clock()
				if now.Before(last) {
					t.Errorf("the clock went back")
				}
				last = now
			}
		}()
	}
	wg.Wait()
}

// Every part of the package wraps the clock it is given: none of them makes
// a time decision with a clock that can go back.
func TestEveryConstructorWrapsItsClock(t *testing.T) {
	fleet, a := soloInstance(t)
	record := a.mustCreate()
	request, _ := a.mustRequest()

	// The keyring: an epoch past its deadline stays past it.
	fleet.clock.Set(record.OpenNotAfter)
	if a.keyring.Has(record.EpochID) {
		t.Fatalf("setup: the epoch should be past its deadline")
	}
	fleet.clock.Set(record.CreatedAt)
	if a.keyring.Has(record.EpochID) {
		t.Fatalf("the keyring's epoch came back when the platform clock stepped back")
	}
	if _, err := a.keyring.Sign(record.EpochID, []byte("m")); err == nil {
		t.Fatalf("the keyring signed with an epoch past its deadline after the clock stepped back")
	}

	// The hand-off: a request that went stale stays stale.
	b := fleet.start("b", testDigest("a"), "europe-west4-b")
	fleet.clock.Set(record.OpenNotAfter)
	if _, _, err := b.handoff.Answer(t.Context(), request, b.token()); RefusalReason(err) != ReasonStale {
		t.Fatalf("setup: err = %v, want stale", err)
	}
	fleet.clock.Set(record.CreatedAt)
	if _, _, err := b.handoff.Answer(t.Context(), request, b.token()); RefusalReason(err) != ReasonStale {
		t.Fatalf("a stale request became fresh when the platform clock stepped back: err = %v", err)
	}
}

// threeClocks is one instance whose list state, keyring and hand-off were
// each given a platform clock of its own, so that a test can move one and see
// what the others then go by.
type threeClocks struct {
	fleet            *testFleet
	document, bundle []byte
	lists            *ListState
	keyring          *Keyring
	handoff          *Handoff
	listClock        *fakeClock
	keyringClock     *fakeClock
	handoffClock     *fakeClock
	list             *CustodyList
	record           EpochRecord
}

func newThreeClocks(t *testing.T) *threeClocks {
	t.Helper()
	fleet := newTestFleet(t)
	c := &threeClocks{fleet: fleet, listClock: newFakeClock(), keyringClock: newFakeClock(), handoffClock: newFakeClock()}
	c.document, c.bundle = fleet.publish(testDigest("a"))
	var err error
	if c.lists, err = NewListState(testDigest("a"), fleet.signer, c.listClock.Now); err != nil {
		t.Fatal(err)
	}
	if adopted, err := c.lists.Offer(t.Context(), c.document, c.bundle); err != nil || !adopted {
		t.Fatalf("the list was not accepted: adopted=%v err=%v", adopted, err)
	}
	c.keyring, err = NewKeyring(KeyringOptions{
		Now: c.keyringClock.Now, Rand: newTestRand("three clocks keyring"), SelfDigest: testDigest("a"), Lists: c.lists,
	})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := NewIdentity(newTestRand("three clocks identity"))
	if err != nil {
		t.Fatal(err)
	}
	c.handoff, err = NewHandoff(HandoffOptions{
		Identity: identity, Keyring: c.keyring, Lists: c.lists, Tokens: fleet.launcher,
		Now: c.handoffClock.Now, Rand: newTestRand("three clocks hand-off"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.record, err = c.keyring.Create(); err != nil {
		t.Fatal(err)
	}
	c.list = c.lists.latest()
	return c
}

// An instance has one custody clock. A time its keyring, its hand-off or its
// list state has used is the earliest time any of the three goes by from then
// on, whatever the platform clock each was given says. So a platform clock
// that steps back between two of them cannot make a list or an epoch valid
// again for the one that had not looked yet.
func TestAnInstanceHasOneCustodyClock(t *testing.T) {
	t.Run("a time the keyring used", func(t *testing.T) {
		c := newThreeClocks(t)
		c.keyringClock.Set(c.list.ExpiresAt())
		c.keyring.Has(c.record.EpochID)
		if _, _, err := c.lists.Accepted(); RefusalReason(err) != ReasonListExpired {
			t.Fatalf("the list state went by an earlier time than the keyring had used: err = %v, want list_expired", err)
		}
	})
	t.Run("a time the hand-off used", func(t *testing.T) {
		c := newThreeClocks(t)
		c.handoffClock.Set(c.list.ExpiresAt())
		c.handoff.Forget(time.Time{})
		if _, _, err := c.lists.Accepted(); RefusalReason(err) != ReasonListExpired {
			t.Fatalf("the list state went by an earlier time than the hand-off had used: err = %v, want list_expired", err)
		}
	})
	t.Run("a time the list state used", func(t *testing.T) {
		c := newThreeClocks(t)
		other := c.fleet.startWith("b", testDigest("a"), "europe-west4-b", c.document, c.bundle)
		request, _ := other.mustRequest()
		c.listClock.Set(c.record.OpenNotAfter)
		if _, _, err := c.lists.Accepted(); RefusalReason(err) != ReasonListExpired {
			t.Fatalf("setup: err = %v, want list_expired", err)
		}
		if c.keyring.Has(c.record.EpochID) {
			t.Fatalf("the keyring went by an earlier time than the list state had used: its epoch is still held")
		}
		if _, _, err := c.handoff.Answer(t.Context(), request, other.token()); RefusalReason(err) != ReasonStale {
			t.Fatalf("the hand-off went by an earlier time than the list state had used: err = %v, want stale", err)
		}
	})
}

// tickingClock is a platform clock that moves on by one second at every
// reading, as time passes between two readings in one call.
type tickingClock struct {
	mu   sync.Mutex
	next int64
}

func (c *tickingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Unix(c.next, 0)
	c.next++
	return now
}

func (c *tickingClock) set(unix int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next = unix
}

// ticking is one instance on a ticking clock, with an accepted list.
func ticking(t *testing.T) (clock *tickingClock, keyring *Keyring, handoff *Handoff, token []byte, expires int64) {
	t.Helper()
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("a"))
	clock = &tickingClock{next: testStart}
	lists, err := NewListState(testDigest("a"), fleet.signer, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if adopted, err := lists.Offer(t.Context(), document, bundle); err != nil || !adopted {
		t.Fatalf("the list was not accepted: adopted=%v err=%v", adopted, err)
	}
	keyring, err = NewKeyring(KeyringOptions{Now: clock.Now, Rand: newTestRand("ticking keyring"), SelfDigest: testDigest("a"), Lists: lists})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := NewIdentity(newTestRand("ticking identity"))
	if err != nil {
		t.Fatal(err)
	}
	handoff, err = NewHandoff(HandoffOptions{
		Identity: identity, Keyring: keyring, Lists: lists, Tokens: fleet.launcher, Now: clock.Now, Rand: newTestRand("ticking hand-off"),
	})
	if err != nil {
		t.Fatal(err)
	}
	token = fleet.launcher.mint(AudiencePeer, testDigest("a"), "us-central1-a", "vm-ticking", identity.Binding())
	return clock, keyring, handoff, token, lists.latest().ExpiresAt()
}

// An epoch is never dated at or past the expiry of the list it was made
// under, and a request never at or past the expiry of the list it carries,
// also when the clock moves on between the reading that dates the thing and
// the reading the list is judged at.
func TestNothingIsDatedAtOrPastItsListsExpiry(t *testing.T) {
	t.Run("an epoch", func(t *testing.T) {
		clock, keyring, _, _, expires := ticking(t)
		clock.set(expires - 2)
		record, err := keyring.Create()
		if err != nil || record.CreatedAt >= expires {
			t.Fatalf("Create two seconds before the expiry: created_at = %d, expiry %d, err = %v", record.CreatedAt, expires, err)
		}
		clock.set(expires - 1)
		record, err = keyring.Create()
		if RefusalReason(err) != ReasonListExpired {
			t.Fatalf("Create while the list expires: err = %v with created_at = %d, expiry %d; want list_expired", err, record.CreatedAt, expires)
		}
		if got := len(keyring.Public()); got != 1 {
			t.Fatalf("the keyring holds %d epochs, want the one made in time", got)
		}
	})
	t.Run("a request", func(t *testing.T) {
		// Building a request reads the clock three times: for its date, for
		// the list, and for what it holds.
		clock, _, handoff, token, expires := ticking(t)
		clock.set(expires - 3)
		message, _, err := handoff.BuildRequest(token)
		if err != nil {
			t.Fatalf("BuildRequest three seconds before the expiry: %v", err)
		}
		request, err := decodeRequest(message)
		if err != nil || request.createdAt >= expires {
			t.Fatalf("the request is dated %d, expiry %d (%v)", request.createdAt, expires, err)
		}
		// Another instance, whose first reading is the last second of its
		// list: the list expires before it is judged.
		clock, _, handoff, token, expires = ticking(t)
		clock.set(expires - 1)
		message, _, err = handoff.BuildRequest(token)
		if RefusalReason(err) != ReasonListExpired {
			dated := int64(-1)
			if request, decodeErr := decodeRequest(message); decodeErr == nil {
				dated = request.createdAt
			}
			t.Fatalf("BuildRequest while the list expires: err = %v with a request dated %d, expiry %d; want list_expired", err, dated, expires)
		}
	})
}
