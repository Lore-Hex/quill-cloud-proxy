package batch

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// slowTimedStore is a store whose writes and listings take their time. A
// write gives up when its context ends, as the real store's does. A listing
// does not: its page was already on the way, and it arrives late.
type slowTimedStore struct {
	*fakeTimedStore
	write time.Duration
	list  time.Duration
}

func (s *slowTimedStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	select {
	case <-time.After(s.write):
	case <-ctx.Done():
		return TimedObject{}, ctx.Err()
	}
	return s.fakeTimedStore.PutTimed(context.WithoutCancel(ctx), name, data, condition)
}

func (s *slowTimedStore) ListTimed(ctx context.Context, prefix string, limit int, pageToken string) ([]TimedObject, string, error) {
	time.Sleep(s.list)
	return s.fakeTimedStore.ListTimed(context.WithoutCancel(ctx), prefix, limit, pageToken)
}

func manyEpochs(n int) []format3.EpochID {
	epochs := make([]format3.EpochID, 0, n)
	for i := 0; i < n; i++ {
		epoch := heldTestEpoch
		epoch[14], epoch[15] = byte(i>>8), byte(i)
		epochs = append(epochs, epoch)
	}
	return epochs
}

func TestAPassesWritesAreOverInAMinuteAndAHalf(t *testing.T) {
	// The first review's first case. However many epochs the keyring holds
	// and however slow the store is, the writes of a pass are over within
	// twice the limit of one write: the marks of all epochs together, and
	// then the clock mark. Time here is the test's own, not the wall's.
	if heldMarkWritesAtOnce != 256 {
		t.Errorf("%d marks are written at once; the keyring's capacity in step 1 is 256", heldMarkWritesAtOnce)
	}
	if 2*heldMarkWriteLimit != 90*time.Second {
		t.Errorf("the writes of a pass have %v, not the minute and a half the code says", 2*heldMarkWriteLimit)
	}
	if 2*heldMarkWriteLimit >= heldMarkLookLimit || heldMarkLookLimit >= heldMarkEvery {
		t.Errorf("the writes (%v), the look (until %v) and the pass (every %v) do not fit into one another",
			2*heldMarkWriteLimit, heldMarkLookLimit, heldMarkEvery)
	}
	for _, tc := range []struct {
		label     string
		epochs    int
		write     time.Duration
		want      time.Duration
		permitted bool
	}{
		{"every write takes just under its limit", heldMarkWritesAtOnce, heldMarkWriteLimit - time.Second, 2 * (heldMarkWriteLimit - time.Second), true},
		{"no write ever comes back", heldMarkWritesAtOnce, time.Hour, 2 * heldMarkWriteLimit, false},
		{"more epochs than a keyring holds, every write just under its limit", heldMarkWritesAtOnce + 40, heldMarkWriteLimit - time.Second, heldMarkWriteLimit + (heldMarkWriteLimit - time.Second), true},
	} {
		synctest.Test(t, func(t *testing.T) {
			epochs := manyEpochs(tc.epochs)
			f := newMarksFixture(epochs...)
			f.marks.store = &slowTimedStore{fakeTimedStore: f.store, write: tc.write}
			began := time.Now()
			_, _, ok := f.marks.writeAll(context.Background())
			took := time.Since(began)
			if took != tc.want || took > 2*heldMarkWriteLimit {
				t.Errorf("%s: the writes took %v, want %v and never more than %v", tc.label, took, tc.want, 2*heldMarkWriteLimit)
			}
			if ok != tc.permitted {
				t.Errorf("%s: the clock mark acknowledged: %v", tc.label, ok)
			}
			permitted := 0
			for _, epoch := range epochs {
				if f.permissions.has(epoch) {
					permitted++
				}
			}
			// With more epochs than places, the ones beyond wait for a place
			// inside the same limit. Here they get one a second before the
			// limit ends, which is not enough for a write: they are not
			// written in this pass, and the others are.
			want := 0
			if tc.permitted {
				want = min(tc.epochs, heldMarkWritesAtOnce)
			}
			if permitted != want {
				t.Errorf("%s: %d epochs have a permission, want %d", tc.label, permitted, want)
			}
		})
	}
}

func TestAListingPageThatArrivesLateCountsForNothing(t *testing.T) {
	// The first review's third case. The store returns the last page of a
	// listing without an error, a second after the listing's time was over.
	// Nothing is concluded from it: no other holder is seen, although a
	// fresh mark of one is in that page.
	other := holderMarkName(heldTestEpoch, "batch_worker_ffffffffffffffff")
	// The design's numbers for one reading of a prefix.
	if heldMarkListLimit != 2*time.Minute || heldMarkListPages != 20 || heldMarkListPageSize != 1000 {
		t.Errorf("a prefix is read for %v, %d pages of %d names; the design says two minutes, 20 pages of 1000",
			heldMarkListLimit, heldMarkListPages, heldMarkListPageSize)
	}
	for _, tc := range []struct {
		label string
		list  time.Duration
		want  bool
	}{
		// Not at the end itself: whether a page that arrives in the very
		// instant its time ends is in time is for neither side to promise.
		{"a page that arrives a second before the end", heldMarkListLimit - time.Second, true},
		{"a page that arrives a second after the end", heldMarkListLimit + time.Second, false},
	} {
		synctest.Test(t, func(t *testing.T) {
			f := newMarksFixture(heldTestEpoch)
			f.store.plant(other, time.Minute)
			f.marks.store = &slowTimedStore{fakeTimedStore: f.store, list: tc.list}
			entries, ok := f.marks.listMarks(context.Background(), epochMarksPrefix(heldTestEpoch))
			if ok != tc.want || (ok && len(entries) != 1) || (!ok && entries != nil) {
				t.Errorf("%s: %d entries, %v", tc.label, len(entries), ok)
			}
		})
	}

	// The same through a pass, whose look has its own end: a page that
	// arrives after that end shows no other holder.
	synctest.Test(t, func(t *testing.T) {
		f := newMarksFixture(heldTestEpoch)
		f.store.plant(other, time.Minute)
		f.marks.store = &slowTimedStore{fakeTimedStore: f.store, list: 30 * time.Second}
		f.marks.pass(context.Background(), time.Now().Add(20*time.Second))
		if f.marks.otherHolderSeen(heldTestEpoch) {
			t.Error("a page that arrived after the look's end showed another holder")
		}
		f.marks.pass(context.Background(), time.Now().Add(40*time.Second))
		if !f.marks.otherHolderSeen(heldTestEpoch) {
			t.Error("a page that arrived in time showed no other holder")
		}
	})
}
