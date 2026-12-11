package custody

import (
	"slices"
	"sync"
	"testing"
	"time"
)

func TestHeldSnapshotKeepsAdvertisementDecision(t *testing.T) {
	fleet, a := soloInstance(t)
	record := a.mustCreate()
	fleet.clock.Advance(31 * minute)
	want := []EpochHeld{{Record: record}}
	for range 100 {
		if got := a.keyring.HeldSnapshot(); !slices.Equal(got, want) {
			t.Fatalf("pending snapshot = %+v, want %+v", got, want)
		}
	}
	a.keyring.SetDraining(true)
	if public := a.keyring.Public(); len(public) != 1 || public[0].Advertised {
		t.Fatal("snapshot changed the advertisement latch")
	}
	a.keyring.SetDraining(false)
	public := a.keyring.Public()
	if len(public) != 1 || !public[0].Advertised || !public[0].Preferred {
		t.Fatal("custody did not advertise the eligible epoch")
	}
	want[0].Advertised, want[0].Preferred = true, true
	got := a.keyring.HeldSnapshot()
	if !slices.Equal(got, want) {
		t.Fatalf("advertised snapshot = %+v, want %+v", got, want)
	}
	got[0] = EpochHeld{}
	if !slices.Equal(a.keyring.HeldSnapshot(), want) {
		t.Fatal("snapshot shares returned records")
	}
}

func TestHeldSnapshotClockAndEdges(t *testing.T) {
	// Metadata reads must also work without any derived keys.
	records := []EpochRecord{
		{EpochID: EpochID{1}, CreatedAt: 10, SealNotAfter: 70, OpenNotAfter: 90},
		{EpochID: EpochID{2}, CreatedAt: 20, SealNotAfter: 60, OpenNotAfter: 80},
		{EpochID: EpochID{3}, CreatedAt: 20, SealNotAfter: 60, OpenNotAfter: 80},
		{EpochID: EpochID{4}, CreatedAt: 30, SealNotAfter: 70, OpenNotAfter: 90},
	}
	k := &Keyring{epochs: map[EpochID]*heldEpoch{}}
	for i, record := range records {
		k.epochs[record.EpochID] = &heldEpoch{record: record, advertised: i < 3}
	}
	for _, tc := range []struct {
		now              int64
		count, preferred int
	}{
		{59, 4, 2}, {60, 4, 1}, {61, 4, 1}, {69, 4, 1},
		{70, 4, 0}, {71, 4, 0}, {79, 4, 0}, {80, 2, 0},
		{81, 2, 0}, {89, 2, 0}, {90, 0, 0}, {91, 0, 0},
	} {
		reads := 0
		k.now = func() time.Time {
			reads++
			if !k.mu.TryLock() {
				t.Fatal("clock read with keyring locked")
			}
			k.mu.Unlock()
			return time.Unix(tc.now, 0)
		}
		got := k.HeldSnapshot()
		if reads != 1 {
			t.Fatalf("clock reads = %d", reads)
		}
		if len(got) != tc.count {
			t.Fatalf("time %d: count = %d, want %d", tc.now, len(got), tc.count)
		}
		for i, epoch := range got {
			id := int(epoch.Record.EpochID[0])
			if epoch.Record != records[id-1] || epoch.Advertised != (id < 4 && tc.now < records[id-1].SealNotAfter) || epoch.Preferred != (id == tc.preferred) {
				t.Fatalf("time %d: unexpected metadata %+v", tc.now, epoch)
			}
			if i > 0 && compareRecords(got[i-1].Record, epoch.Record) >= 0 {
				t.Fatal("snapshot order")
			}
		}
		for _, record := range records {
			found := slices.ContainsFunc(got, func(e EpochHeld) bool { return e.Record == record })
			if found != k.Has(record.EpochID) {
				t.Fatalf("time %d: snapshot differs from Has", tc.now)
			}
		}
	}
}

func TestHeldSnapshotConcurrentCustody(t *testing.T) {
	fleet, a := soloInstance(t)
	record := a.mustCreate()
	fleet.clock.Advance(31 * minute)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				got := a.keyring.HeldSnapshot()
				if len(got) == 0 || got[0].Record != record {
					t.Error("held record missing")
					return
				}
				for _, epoch := range got {
					if epoch.Preferred && !epoch.Advertised {
						t.Error("preferred pending epoch")
					}
				}
			}
		})
	}
	wg.Go(func() {
		for range 100 {
			a.keyring.Public()
			a.keyring.SetDraining(true)
			a.keyring.heardRequest("europe-west4", []EpochID{record.EpochID}, fleet.clock.Unix())
			a.keyring.Sweep()
			a.keyring.SetDraining(false)
		}
	})
	wg.Go(func() {
		for range 8 {
			// Draining may briefly prevent creation; successful creates exercise
			// concurrent changes to the epoch map.
			_, _ = a.keyring.Create()
			fleet.clock.Advance(time.Second)
		}
	})
	wg.Wait()
}
