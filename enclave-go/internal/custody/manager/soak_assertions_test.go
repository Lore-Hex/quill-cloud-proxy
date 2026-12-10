//go:build custodysoak

package manager

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func TestSoakPassMeasurement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		counts := newLoopCounts()
		_, before := counts.snapshotAt()
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		time.Sleep(66 * time.Second)
		scheduled := <-tick.C
		for i := 0; i < 14; i++ {
			counts.add("requests_in")
		}
		current, measured := counts.snapshotAt()
		if measured.Sub(before) != 66*time.Second || measured.Equal(scheduled) {
			t.Fatal("snapshot used scheduled time")
		}
		if bound := soakPassBounds()["requests_in"] * soakWindows(measured.Sub(before)); current["requests_in"] > bound {
			t.Fatalf("healthy delayed snapshot has %d passes, bound %d", current["requests_in"], bound)
		}
		for _, elapsed := range []time.Duration{60 * time.Second, 66 * time.Second, 90 * time.Second, 120*time.Second + time.Nanosecond} {
			want := map[time.Duration]int{60 * time.Second: 1, 66 * time.Second: 2, 90 * time.Second: 2, 120*time.Second + time.Nanosecond: 3}[elapsed]
			if got := soakWindows(elapsed); got != want {
				t.Errorf("%v: windows=%d want=%d", elapsed, got, want)
			}
		}
	})
}

func TestSoakPreferenceRequirement(t *testing.T) {
	now := time.Unix(100000, 0)
	old, high, low := custody.EpochID{1}, custody.EpochID{3}, custody.EpochID{2}
	records := map[custody.EpochID]custody.EpochRecord{}
	for _, id := range []custody.EpochID{old, high, low} {
		created := now.Add(-time.Hour).Unix()
		if id == old {
			created--
		}
		records[id] = custody.EpochRecord{EpochID: id, CreatedAt: created, SealNotAfter: now.Add(time.Hour).Unix()}
	}
	since := now.Add(-soakAdvertisementAge - soakPreferenceAllowance)
	mature := &soakNode{heldSince: map[custody.EpochID]time.Time{old: since, high: since, low: since}}
	replacement := &soakNode{heldSince: map[custody.EpochID]time.Time{old: now, high: now, low: now}}
	live := []*soakNode{mature, replacement}
	if _, due := soakExpectedPreference(now.Add(-time.Nanosecond), records, live, mature); due {
		t.Fatal("required preference before allowance")
	}
	want, due := soakExpectedPreference(now, records, live, mature)
	if !due || want != low.String() {
		t.Fatalf("expected=%s due=%t, want lowest ID of newest second %s", want, due, low)
	}
	if _, due := soakExpectedPreference(now, records, live, replacement); due {
		t.Fatal("required preference from new replacement")
	}
	for _, bad := range []string{"", old.String(), high.String()} {
		if err := soakCheckPreference(bad, want); err == nil {
			t.Errorf("accepted pending/wrong preference %q", bad)
		}
	}
	if err := soakCheckPreference(low.String(), want); err != nil {
		t.Fatal(err)
	}
	delete(replacement.heldSince, low)
	if _, due := soakExpectedPreference(now, records, live, mature); due {
		t.Fatal("required preference before common holding")
	}
}

// Exercise the long-age publication requirement in virtual time; the short
// real-clock smoke run cannot reach the design's 30-minute holding age.
func TestSoakPublishedPreference(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := &virtualClock{}
		launcher := newTestLauncher()
		launcher.nowFn = v.Now
		lists := newTestListPublisher()
		lists.nowFn = v.Now
		digest := testDigest("v1")
		lists.publish(digest)
		m := newFix3Manager(t, newMemStore(), launcher, lists, "preference")
		m.opts.Now = v.Now
		if m.runStartAttempt(context.Background()) != startDone {
			t.Fatal("startup")
		}
		m.fetchAndOfferLists(context.Background())
		records := map[custody.EpochID]custody.EpochRecord{}
		node := &soakNode{heldSince: map[custody.EpochID]time.Time{}}
		var newer []custody.EpochID
		for i := 0; i < 3; i++ {
			if i == 1 {
				v.Jump(time.Second)
			}
			rec, err := m.Keyring().Create()
			if err != nil {
				t.Fatal(err)
			}
			records[rec.EpochID] = rec
			node.heldSince[rec.EpochID] = v.Now()
			if i > 0 {
				newer = append(newer, rec.EpochID)
			}
		}
		// Pin the tie rule independently of the soak oracle.
		expected := newer[0].String()
		if newer[1].String() < expected {
			expected = newer[1].String()
		}
		v.Jump(soakAdvertisementAge + soakPreferenceAllowance)
		lists.publish(digest)
		m.fetchAndOfferLists(context.Background())
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); m.tokensLoop(ctx) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		want, due := soakExpectedPreference(v.Now(), records, []*soakNode{node}, node)
		if !due || want != expected {
			t.Fatalf("expected %s due=%t, want %s", want, due, expected)
		}
		body, ok := m.SealingKey()
		if !ok {
			t.Fatal("no mature document")
		}
		if err := soakCheckPreference(soakPreferred(t, body), want); err != nil {
			t.Fatal(err)
		}
	})
}
