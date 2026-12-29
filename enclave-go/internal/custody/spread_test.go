package custody

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// advertises reports whether the instance offers the epoch for sealing now.
// Asking is what starts an epoch being advertised, as building the document
// does.
func advertises(i *testInstance, id EpochID) bool {
	for _, epoch := range i.keyring.Sealable() {
		if epoch.Record.EpochID == id {
			return true
		}
	}
	return false
}

func preferredID(i *testInstance) (EpochID, bool) {
	epoch, ok := i.keyring.Preferred()
	return epoch.Record.EpochID, ok
}

func TestRegionOf(t *testing.T) {
	cases := map[string]string{
		"us-central1-a":           "us-central1",
		"europe-west4-b":          "europe-west4",
		"asia-northeast1-c":       "asia-northeast1",
		"northamerica-northeast2": "",
		"us-central1":             "",
		"us-central1-":            "",
		"us-central1-1":           "",
		"us-central1-A":           "",
		"us-central1-ab":          "",
		"us-central1_a":           "",
		"US-central1-a":           "",
		"us central1-a":           "",
		"1us-central1-a":          "",
		"-central1-a":             "",
		"-a":                      "",
		"a":                       "",
		"":                        "",
		"x-a":                     "x",
		"us-central1-a ":          "",
		"us-central1-a\n":         "",
		"us-centräl1-a":           "",
	}
	for zone, want := range cases {
		if got := regionOf(zone); got != want {
			t.Errorf("regionOf(%q) = %q, want %q", zone, got, want)
		}
	}
	long := strings.Repeat("a", maxZoneLength-2) + "-b"
	if got := regionOf(long); got != long[:len(long)-2] {
		t.Errorf("a zone of %d characters has no region", len(long))
	}
	if got := regionOf("a" + long); got != "" {
		t.Errorf("a zone of %d characters has region %q", len(long)+1, got)
	}
}

func TestAnInstanceThatHearsNobodyAdvertisesAfterThirtyMinutes(t *testing.T) {
	fleet, a := soloInstance(t)
	record := a.mustCreate()
	if got := a.keyring.Sealable(); len(got) != 0 {
		t.Fatalf("a new epoch is advertised at once: %+v", got)
	}
	if _, ok := a.keyring.Preferred(); ok {
		t.Fatalf("a pending epoch is preferred")
	}
	fleet.clock.Advance(30*minute - time.Second)
	if advertises(a, record.EpochID) {
		t.Fatalf("the epoch is advertised one second before it has been held for 30 minutes")
	}
	if public := a.keyring.Public(); len(public) != 1 || public[0].Advertised || public[0].Preferred {
		t.Fatalf("the pending epoch must be listed as held and not advertised: %+v", public)
	}
	fleet.clock.Advance(time.Second)
	if !advertises(a, record.EpochID) {
		t.Fatalf("the epoch is not advertised after 30 minutes of hearing nobody")
	}
	if id, ok := preferredID(a); !ok || id != record.EpochID {
		t.Fatalf("the advertised epoch is not preferred")
	}
}

// takeIn has the instance import an epoch of the given age from a holder in
// region, and returns its id.
func takeIn(t *testing.T, i *testInstance, age time.Duration, region string) EpochID {
	t.Helper()
	now := i.fleet.clock.Now()
	incoming := handleFor(t, recordAt(now.Add(-age).Unix(), 0x01), seedBytes(1))
	if outcome := i.keyring.merge([]epochHandle{incoming}, region, now.Unix()); len(outcome.added) != 1 {
		t.Fatalf("setup: import of an epoch made %v ago: %+v", age, outcome)
	}
	return incoming.record.EpochID
}

// An epoch that was made long ago has had its time to spread. A new instance
// that takes it from a holder offers it at once, and does not hold it for 30
// minutes first.
func TestAnOldEpochIsAdvertisedAsSoonAsItIsImported(t *testing.T) {
	fleet, holder := soloInstance(t)
	id := holder.mustCreate().EpochID
	fleet.clock.Advance(12 * hour)
	document, bundle := fleet.publish(testDigest("a"))
	fresh := fleet.startWith("new", testDigest("a"), "europe-west4-b", document, bundle)
	if result := fresh.take(holder); !slices.Equal(result.NewEpochs, ids(id)) {
		t.Fatalf("setup: %+v", result)
	}
	if !advertises(fresh, id) {
		t.Fatalf("an epoch made 12 hours ago is not advertised right after its import")
	}
	if got, ok := preferredID(fresh); !ok || got != id {
		t.Fatalf("the old epoch is advertised and not preferred")
	}
}

// Any other epoch waits after its import, until the instance has held it for
// 30 minutes or, if that comes first, until it is 12 hours old.
func TestAnEpochThatIsNotOldWaitsAfterItsImport(t *testing.T) {
	for _, c := range []struct{ age, wait time.Duration }{
		{12*hour - time.Second, time.Second},
		{12*hour - 29*minute, 29 * minute},
		{12*hour - 30*minute, 30 * minute},
		{11 * hour, 30 * minute},
		{0, 30 * minute},
		{-5 * minute, 30 * minute}, // its maker's clock is ahead
	} {
		t.Run(c.age.String(), func(t *testing.T) {
			fleet, a := soloInstance(t)
			id := takeIn(t, a, c.age, "europe-west4")
			if advertises(a, id) {
				t.Fatalf("the epoch is advertised right after its import")
			}
			fleet.clock.Advance(c.wait - time.Second)
			if advertises(a, id) {
				t.Fatalf("the epoch is advertised one second before %v have passed", c.wait)
			}
			fleet.clock.Advance(time.Second)
			if !advertises(a, id) {
				t.Fatalf("the epoch is not advertised %v after its import", c.wait)
			}
		})
	}
}

// The instance that makes the next epoch waits with it as before, and goes
// on offering the old one until the new one has spread.
func TestTheMakerOfAnEpochOffersTheOldOneMeanwhile(t *testing.T) {
	fleet, a := soloInstance(t)
	old := takeIn(t, a, 6*day, "europe-west4")
	made := a.mustCreate().EpochID
	for _, wait := range []time.Duration{0, 30*minute - time.Second} {
		fleet.clock.Advance(wait)
		if advertises(a, made) {
			t.Fatalf("the instance advertises the epoch it made %v ago", wait)
		}
		if id, ok := preferredID(a); !ok || id != old {
			t.Fatalf("the old epoch is not preferred while the new one is pending")
		}
	}
	fleet.clock.Advance(time.Second)
	if id, ok := preferredID(a); !ok || id != made {
		t.Fatalf("the new epoch is not preferred 30 minutes after it was made")
	}
}

// Age stands in for the 30 minutes alone. The condition on the regions holds
// for an old epoch as for any other.
func TestAnOldEpochWaitsForEveryRegionHeardFrom(t *testing.T) {
	t.Run("a region without a known holder", func(t *testing.T) {
		fleet, a := soloInstance(t) // us-central1
		a.keyring.heardRequest("europe-west4", nil, fleet.clock.Unix())
		id := takeIn(t, a, day, "us-east4")
		if advertises(a, id) {
			t.Fatalf("the old epoch is advertised although europe-west4 is heard and holds no copy")
		}
		fleet.clock.Advance(30 * minute)
		if advertises(a, id) {
			t.Fatalf("a region heard exactly 30 minutes ago must still count for an old epoch")
		}
		a.keyring.heardRequest("europe-west4", ids(id), fleet.clock.Unix())
		if !advertises(a, id) {
			t.Fatalf("the old epoch is not advertised although every region heard from holds it")
		}
	})
	t.Run("a region that could not be remembered", func(t *testing.T) {
		fleet, a := soloInstance(t)
		for i := range maxHeardRegions {
			a.keyring.heardRequest(fmt.Sprintf("region-%02d", i), nil, fleet.clock.Unix())
		}
		fleet.clock.Advance(10 * minute)
		a.keyring.heardRequest("one-too-many", nil, fleet.clock.Unix())
		id := takeIn(t, a, day, "us-east4")
		// The remembered regions were last heard 40 minutes ago then, and no
		// longer count.
		fleet.clock.Advance(30 * minute)
		if advertises(a, id) {
			t.Fatalf("the old epoch is advertised while a region heard from could not be checked")
		}
		fleet.clock.Advance(time.Second)
		if !advertises(a, id) {
			t.Fatalf("the old epoch is still not advertised 30 minutes and a second later")
		}
	})
}

// A drain and a boot hold keep an old epoch back like any other, and it is
// offered as soon as they are over.
func TestADrainAndABootHoldKeepAnOldEpochBack(t *testing.T) {
	t.Run("drain", func(t *testing.T) {
		fleet, a := soloInstance(t)
		a.keyring.SetDraining(true)
		id := takeIn(t, a, day, "europe-west4")
		for _, wait := range []time.Duration{0, 31 * minute} {
			fleet.clock.Advance(wait)
			if advertises(a, id) {
				t.Fatalf("the old epoch started to be advertised while draining, %v after its import", wait)
			}
		}
		a.keyring.SetDraining(false)
		if !advertises(a, id) {
			t.Fatalf("the old epoch is not advertised after the drain was cleared")
		}
	})
	t.Run("boot hold", func(t *testing.T) {
		f := newBootHoldFixture(t)
		id := takeIn(t, f.protected, day, "europe-west4")
		if advertises(f.protected, id) {
			t.Fatalf("the old epoch started to be advertised before the drain state was read")
		}
		f.protected.keyring.SetDraining(false)
		if advertises(f.protected, id) {
			t.Fatalf("the old epoch started to be advertised under a boot hold")
		}
		challenge, err := f.protected.keyring.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		now := f.fleet.clock.Unix()
		permit := f.signPermit(t, f.permitFor(challenge, ids(id), now, now+60), f.priv)
		if _, err := f.protected.keyring.ApplyBootHoldPermit(permit); err != nil {
			t.Fatal(err)
		}
		if !advertises(f.protected, id) {
			t.Fatalf("the old epoch is not advertised once the boot hold is cleared")
		}
	})
}

// Why an epoch is old at 12 hours: the next one is due while the newest one
// has 4 days of its seal window left. Made in the first three and a half of
// them, it is old when that window ends, and an instance that holds both has an
// old epoch to offer at every second. These are cases of the keyring alone: a
// client also wants a minute of the seal window left, which is not part of them.
func TestAnInstanceThatStartsAtAnyTimeFindsAnOldEpochToOffer(t *testing.T) {
	const halfDay = 12 * 60 * 60
	newest := recordAt(testStart, 0x01)
	due := newest.SealNotAfter - 8*halfDay

	// offers is the epoch that an instance prefers which starts at the given
	// time and takes the newest epoch and the next one, or no id.
	offers := func(at int64, next EpochRecord) EpochID {
		t.Helper()
		fleet, a := soloInstance(t)
		a.keyring.merge([]epochHandle{handleFor(t, newest, seedBytes(1))}, "europe-west4", testStart)
		fleet.clock.Set(due - 1)
		if a.keyring.NeedsRotation() {
			t.Fatalf("setup: the next epoch is due earlier than 4 days before the seal window ends")
		}
		fleet.clock.Set(due)
		if !a.keyring.NeedsRotation() {
			t.Fatalf("setup: the next epoch is not due 4 days before the seal window ends")
		}
		fresh := fleet.start("new", testDigest("a"), "us-central1-a")
		fleet.clock.Set(at)
		fresh.keyring.merge([]epochHandle{handleFor(t, newest, seedBytes(1)), handleFor(t, next, seedBytes(2))}, "europe-west4", at)
		id, _ := preferredID(fresh)
		return id
	}

	for _, late := range []int64{0, 12 * 60, halfDay, 7 * halfDay} {
		next := recordAt(due+late, 0x02)
		old := next.CreatedAt + halfDay
		for _, c := range []struct {
			at   int64
			want EpochID
		}{
			{next.CreatedAt, newest.EpochID},
			{old - 1, newest.EpochID},
			{old, next.EpochID},
			{newest.SealNotAfter, next.EpochID},
		} {
			if got := offers(c.at, next); got != c.want {
				t.Errorf("the next epoch is made %d seconds after it is due: an instance that starts %d seconds later offers %v at once, want %v",
					late, c.at-next.CreatedAt, got, c.want)
			}
		}
	}
	// One second more, and there is a second without an old epoch.
	if got := offers(newest.SealNotAfter, recordAt(due+7*halfDay+1, 0x02)); got != (EpochID{}) {
		t.Errorf("an epoch that is not old is offered at once: %v", got)
	}
}

func TestACreatorThatHearsThreeRegionsWaitsForEachOfThem(t *testing.T) {
	fleet, a := soloInstance(t) // us-central1
	first := a.mustCreate().EpochID
	others := []string{"europe-west4", "asia-northeast1", "us-east4"}

	fleet.clock.Advance(minute)
	for _, region := range others {
		a.keyring.heardRequest(region, nil, fleet.clock.Unix())
	}
	fleet.clock.Advance(19 * minute)
	a.keyring.heardRequest("europe-west4", ids(first), fleet.clock.Unix())
	a.keyring.heardRequest("asia-northeast1", ids(first), fleet.clock.Unix())
	a.keyring.heardRequest("us-east4", nil, fleet.clock.Unix())

	// A second epoch that every region lists at once still waits its 30
	// minutes.
	fleet.clock.Advance(5 * minute)
	second := a.mustCreate().EpochID
	for _, region := range others {
		a.keyring.heardRequest(region, ids(second), fleet.clock.Unix())
	}

	fleet.clock.Advance(5 * minute) // 30 minutes after the first epoch was made
	if advertises(a, first) {
		t.Fatalf("the epoch is advertised although us-east4 is heard and holds no copy")
	}
	a.keyring.heardRequest("us-east4", ids(first), fleet.clock.Unix())
	if !advertises(a, first) {
		t.Fatalf("the epoch is not advertised although every region heard from holds it")
	}
	if advertises(a, second) {
		t.Fatalf("the second epoch is advertised after 5 minutes")
	}
	if id, _ := preferredID(a); id != first {
		t.Fatalf("the preferred epoch must be the advertised one, not the newer pending one")
	}
	fleet.clock.Advance(25*minute - time.Second)
	for _, region := range others {
		a.keyring.heardRequest(region, ids(first, second), fleet.clock.Unix())
	}
	if advertises(a, second) {
		t.Fatalf("the second epoch is advertised one second early")
	}
	fleet.clock.Advance(time.Second)
	if !advertises(a, second) {
		t.Fatalf("the second epoch is not advertised 30 minutes after it was made")
	}
	if id, _ := preferredID(a); id != second {
		t.Fatalf("the newest advertised epoch must be preferred")
	}
}

func TestReplicasInTheCreatorsOwnRegionAreNotEnough(t *testing.T) {
	fleet, a := soloInstance(t) // us-central1
	id := a.mustCreate().EpochID
	fleet.clock.Advance(29 * minute)
	// Other boots in the creator's own region hold the epoch; another region
	// is heard and does not.
	a.keyring.heardRequest("us-central1", ids(id), fleet.clock.Unix())
	a.keyring.heardRequest("europe-west4", nil, fleet.clock.Unix())
	fleet.clock.Advance(minute)
	if advertises(a, id) {
		t.Fatalf("the epoch is advertised although the other region heard from holds no copy")
	}
	a.keyring.heardRequest("europe-west4", ids(id), fleet.clock.Unix())
	if !advertises(a, id) {
		t.Fatalf("the epoch is not advertised although both regions hold it")
	}
}

func TestAnInstancesOwnRegionIsCoveredByItself(t *testing.T) {
	fleet, a := soloInstance(t) // us-central1
	id := a.mustCreate().EpochID
	fleet.clock.Advance(29 * minute)
	// A request from the same region that does not list the epoch.
	a.keyring.heardRequest("us-central1", nil, fleet.clock.Unix())
	fleet.clock.Advance(minute)
	if !advertises(a, id) {
		t.Fatalf("the instance's own region blocks its own epoch")
	}

	// Without a zone of its own, no region is covered that way.
	lists, err := NewListState(testDigest("b"), fleet.signer, fleet.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	document, bundle := fleet.publish(testDigest("b"))
	if _, err := lists.Offer(context.Background(), document, bundle); err != nil {
		t.Fatal(err)
	}
	for _, zone := range []string{"", "nowhere"} {
		keyring, err := NewKeyring(KeyringOptions{Now: fleet.clock.Now, Rand: newTestRand("b" + zone), SelfDigest: testDigest("b"), SelfZone: zone, Lists: lists})
		if err != nil {
			t.Fatal(err)
		}
		record, err := keyring.Create()
		if err != nil {
			t.Fatal(err)
		}
		fleet.clock.Advance(29 * minute)
		keyring.heardRequest("us-central1", nil, fleet.clock.Unix())
		fleet.clock.Advance(minute)
		if got := keyring.Sealable(); len(got) != 0 {
			t.Fatalf("zone %q: an instance without a region covered a region by itself: %v", zone, record.EpochID)
		}
	}
}

func TestARegionLastHeardMoreThanThirtyMinutesAgoNoLongerBlocks(t *testing.T) {
	fleet, a := soloInstance(t)
	id := a.mustCreate().EpochID
	a.keyring.heardRequest("europe-west4", nil, fleet.clock.Unix())
	fleet.clock.Advance(30 * minute)
	if advertises(a, id) {
		t.Fatalf("a region heard exactly 30 minutes ago must still count")
	}
	fleet.clock.Advance(time.Second)
	if !advertises(a, id) {
		t.Fatalf("a region last heard 30 minutes and a second ago still blocks")
	}
}

func TestAdvertisingDoesNotGoBack(t *testing.T) {
	fleet, a := soloInstance(t)
	first := a.mustCreate().EpochID
	fleet.clock.Advance(30 * minute)
	if !advertises(a, first) {
		t.Fatalf("setup: the epoch should be advertised")
	}
	// A region appears that holds no copy. The advertised epoch stays; a new
	// one has to wait for that region.
	a.keyring.heardRequest("europe-west4", nil, fleet.clock.Unix())
	second := a.mustCreate().EpochID
	fleet.clock.Advance(25 * minute)
	a.keyring.heardRequest("europe-west4", nil, fleet.clock.Unix())
	fleet.clock.Advance(5 * minute)
	if !advertises(a, first) {
		t.Fatalf("an advertised epoch was withdrawn when a new region appeared")
	}
	if advertises(a, second) {
		t.Fatalf("the new epoch is advertised although the region heard from holds no copy")
	}
	if id, _ := preferredID(a); id != first {
		t.Fatalf("the preferred epoch changed to one that is not advertised")
	}
	// It stays advertised until its seal window ends, and not after.
	record := a.keyring.epochs[first].record
	fleet.clock.Set(record.SealNotAfter - 1)
	a.keyring.heardRequest("asia-northeast1", nil, fleet.clock.Unix())
	if !advertises(a, first) {
		t.Fatalf("an advertised epoch was withdrawn before its seal window ended")
	}
	fleet.clock.Set(record.SealNotAfter)
	if advertises(a, first) {
		t.Fatalf("an epoch is advertised after its seal window")
	}
	for _, epoch := range a.keyring.Public() {
		if epoch.Record.EpochID == first && (epoch.Advertised || epoch.Preferred) {
			t.Fatalf("an epoch past its seal window is listed as advertised: %+v", epoch)
		}
	}
}

func TestEvidenceWithoutARegionIsIgnored(t *testing.T) {
	fleet, a := soloInstance(t)
	id := a.mustCreate().EpochID
	fleet.clock.Advance(29 * minute)
	a.keyring.heardRequest(regionOf("somewhere"), nil, fleet.clock.Unix())
	a.keyring.heardRequest(regionOf(""), ids(id), fleet.clock.Unix())
	if len(a.keyring.heard) != 0 || len(a.keyring.epochs[id].regions) != 0 {
		t.Fatalf("evidence without a region was recorded: heard %v, regions %v", a.keyring.heard, a.keyring.epochs[id].regions)
	}
	fleet.clock.Advance(minute)
	if !advertises(a, id) {
		t.Fatalf("a request without a region blocks advertising")
	}
}

func TestAResponseFromASenderWithoutARegionIsNoEvidence(t *testing.T) {
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("a"))
	holder := fleet.startWith("h", testDigest("a"), "somewhere", document, bundle)
	requester := fleet.startWith("r", testDigest("a"), "europe-west4-b", document, bundle)
	id := holder.mustCreate().EpochID
	if result := requester.take(holder); len(result.NewEpochs) != 1 {
		t.Fatalf("setup: %+v", result)
	}
	if got := requester.keyring.epochs[id].regions; len(got) != 0 {
		t.Fatalf("a sender without a region was recorded as a holder in %v", got)
	}
	// The same epoch again, in a second response: still nothing.
	second := holder.mustCreate().EpochID
	requester.take(holder)
	for _, epoch := range []EpochID{id, second} {
		if got := requester.keyring.epochs[epoch].regions; len(got) != 0 {
			t.Fatalf("a sender without a region was recorded as a holder in %v", got)
		}
	}
	// And the holder, which has no region of its own, heard the requester's.
	if _, heard := holder.keyring.heard["europe-west4"]; !heard {
		t.Fatalf("the holder did not hear the requester's region")
	}
}

func TestEvidenceIsRecordedOnlyForHeldUnexpiredEpochs(t *testing.T) {
	fleet, a := soloInstance(t)
	id := a.mustCreate().EpochID
	unknown := EpochID{0xaa}
	a.keyring.heardRequest("europe-west4", ids(unknown, id), fleet.clock.Unix())
	if _, known := a.keyring.epochs[id].regions["europe-west4"]; !known {
		t.Fatalf("a region that lists a held epoch was not recorded")
	}
	if len(a.keyring.epochs) != 1 {
		t.Fatalf("an epoch that is not held gained an entry")
	}
	fleet.clock.Set(a.keyring.epochs[id].record.OpenNotAfter)
	a.keyring.heardRequest("asia-northeast1", ids(id), fleet.clock.Unix())
	if _, known := a.keyring.epochs[id].regions["asia-northeast1"]; known {
		t.Fatalf("evidence was recorded for an epoch past its deadline")
	}
}

func TestKnownRegionsAreBounded(t *testing.T) {
	fleet, a := soloInstance(t)
	id := a.mustCreate().EpochID
	for i := range maxKnownRegions + 1 {
		a.keyring.heardRequest(fmt.Sprintf("region-%02d", i), ids(id), fleet.clock.Unix())
	}
	if got := len(a.keyring.epochs[id].regions); got != maxKnownRegions {
		t.Fatalf("%d regions are remembered for one epoch, want %d", got, maxKnownRegions)
	}
	// The region that could not be remembered is heard and has no known
	// holder, so the epoch is not advertised while it is heard.
	fleet.clock.Advance(30 * minute)
	if advertises(a, id) {
		t.Fatalf("the epoch is advertised although a region heard from has no known holder")
	}
	fleet.clock.Advance(time.Second)
	if !advertises(a, id) {
		t.Fatalf("the epoch is not advertised once no region has been heard for 30 minutes")
	}
}

func TestHeardRegionsAreBounded(t *testing.T) {
	fleet, a := soloInstance(t)
	for i := range maxHeardRegions {
		a.keyring.heardRequest(fmt.Sprintf("region-%02d", i), nil, fleet.clock.Unix())
	}
	fleet.clock.Advance(10 * minute)
	id := a.mustCreate().EpochID
	// One region more than can be remembered, while every remembered one is
	// still fresh.
	a.keyring.heardRequest("one-too-many", ids(id), fleet.clock.Unix())
	if len(a.keyring.heard) != maxHeardRegions || !a.keyring.unheard {
		t.Fatalf("heard %d regions, unheard=%v; want %d and true", len(a.keyring.heard), a.keyring.unheard, maxHeardRegions)
	}
	if _, remembered := a.keyring.heard["one-too-many"]; remembered {
		t.Fatalf("the region over the bound was remembered")
	}

	// 30 minutes later the remembered regions were last heard 40 minutes
	// ago and no longer count. The one that could not be remembered was
	// heard 30 minutes ago and cannot be checked: nothing starts to be
	// advertised yet.
	fleet.clock.Advance(30 * minute)
	if advertises(a, id) {
		t.Fatalf("an epoch started to be advertised while a region heard from could not be checked")
	}
	fleet.clock.Advance(time.Second)
	if !advertises(a, id) {
		t.Fatalf("the epoch is still not advertised 30 minutes and a second later")
	}

	// Regions that have aged out make room for new ones.
	a.keyring.heardRequest("fresh", nil, fleet.clock.Unix())
	if len(a.keyring.heard) != 1 {
		t.Fatalf("old regions were not dropped to make room: %d remembered", len(a.keyring.heard))
	}
	if _, remembered := a.keyring.heard["fresh"]; !remembered {
		t.Fatalf("the new region was not remembered")
	}
}

func TestDrainingMakesNoEpochAndStartsNoAdvertising(t *testing.T) {
	fleet, a := soloInstance(t)
	if a.keyring.Draining() {
		t.Fatalf("a new keyring is draining")
	}
	advertised := a.mustCreate().EpochID
	fleet.clock.Advance(30 * minute)
	if !advertises(a, advertised) {
		t.Fatalf("setup")
	}
	pending := a.mustCreate().EpochID

	a.keyring.SetDraining(true)
	if !a.keyring.Draining() {
		t.Fatalf("Draining does not report the drain state")
	}
	if _, err := a.keyring.Create(); RefusalReason(err) != ReasonDraining {
		t.Fatalf("Create while draining: err = %v, want draining", err)
	}
	if len(a.keyring.Public()) != 2 {
		t.Fatalf("a refused Create changed the keyring")
	}
	fleet.clock.Advance(30 * minute)
	if advertises(a, pending) {
		t.Fatalf("an epoch started to be advertised while draining")
	}
	if !advertises(a, advertised) {
		t.Fatalf("an epoch that was advertised before the drain was withdrawn")
	}
	if id, _ := preferredID(a); id != advertised {
		t.Fatalf("the preferred epoch while draining must be the one already advertised")
	}

	// Everything else works while draining.
	if _, err := a.keyring.WrapDEK(pending, lastingPermit, make([]byte, dekSize), nil); err != nil {
		t.Fatalf("WrapDEK while draining: %v", err)
	}
	if _, err := a.keyring.Sign(pending, lastingPermit, []byte("m")); err != nil {
		t.Fatalf("Sign while draining: %v", err)
	}
	incoming := handleFor(t, recordAt(fleet.clock.Unix()-10, 0x01), seedBytes(1))
	if outcome := a.keyring.merge([]epochHandle{incoming}, "", fleet.clock.Unix()); len(outcome.added) != 1 {
		t.Fatalf("import while draining: %+v", outcome)
	}

	a.keyring.SetDraining(false)
	if a.keyring.Draining() {
		t.Fatalf("the drain state was not cleared")
	}
	if !advertises(a, pending) {
		t.Fatalf("the pending epoch is not advertised after the drain was cleared")
	}
	if _, err := a.keyring.Create(); err != nil {
		t.Fatalf("Create after the drain was cleared: %v", err)
	}
}

// onReadRand calls a function before each read from its source.
type onReadRand struct {
	source io.Reader
	before func()
}

func (r *onReadRand) Read(p []byte) (int, error) {
	r.before()
	return r.source.Read(p)
}

// The drain state is checked where an epoch is put into the keyring, under
// the lock that the possession answer reads the keyring under. So an epoch
// that was being made when the drain began is not kept, and an answer that
// says draining names every epoch the instance has made.
func TestADrainThatBeginsWhileAnEpochIsBeingMadeStopsIt(t *testing.T) {
	_, a := soloInstance(t)
	before := a.mustCreate()
	a.keyring.rand = &onReadRand{source: newTestRand("in flight"), before: func() { a.keyring.SetDraining(true) }}

	if _, err := a.keyring.Create(); RefusalReason(err) != ReasonDraining {
		t.Fatalf("Create that was drawing its randomness when the drain began: err = %v, want draining", err)
	}
	if got := a.epochIDs(); !slices.Equal(got, ids(before.EpochID)) {
		t.Fatalf("the keyring holds %v, want only the epoch made before the drain", got)
	}
	nonce := [32]byte{4}
	answer, err := BuildPossessionAnswer(a.identity, a.keyring, nonce, a.token())
	if err != nil {
		t.Fatal(err)
	}
	keys := map[EpochID][]byte{before.EpochID: a.keyring.Public()[0].PossessionKey}
	wire := checkPossessionAnswer(t, answer, nonce, keys)
	if wire.Draining != 1 || len(wire.Proofs) != 1 || wire.Proofs[0].EpochID != before.EpochID {
		t.Fatalf("the answer: draining = %d with %d proofs, want 1 with the one epoch made before the drain", wire.Draining, len(wire.Proofs))
	}
}

// A draining instance still hands out what it holds, takes in what others
// hold, proves and publishes. It only makes nothing.
func TestADrainingInstanceStillAnswersAndImports(t *testing.T) {
	// What holds for a draining holder of two epochs, whatever its list.
	stillServes := func(t *testing.T, holder *testInstance) {
		t.Helper()
		if _, err := BuildDocument(holder.keyring, holder.lists); err != nil {
			t.Fatalf("BuildDocument while draining: %v", err)
		}
		answer, err := BuildPossessionAnswer(holder.identity, holder.keyring, [32]byte{1}, holder.token())
		if err != nil {
			t.Fatalf("BuildPossessionAnswer while draining: %v", err)
		}
		var wire possessionAnswerWire
		if err := decodeStrict(answer, 1<<20, &wire); err != nil || len(wire.Proofs) != 2 {
			t.Fatalf("a draining instance proves %d epochs, want 2 (%v)", len(wire.Proofs), err)
		}
		if wire.Draining != 1 {
			t.Fatalf("a draining instance's answer says draining = %d, want 1", wire.Draining)
		}
		if destroyed := holder.keyring.Sweep(); len(destroyed) != 0 {
			t.Fatalf("a sweep while draining destroyed %v", destroyed)
		}
	}

	// Two instances of one image, under the list that names it alone. The
	// drain state is the one thing that refuses a creation here, and the
	// hand-offs happen while the holder is draining under that list.
	t.Run("one image", func(t *testing.T) {
		fleet := newTestFleet(t)
		document, bundle := fleet.publish(testDigest("a"))
		holder := fleet.startWith("h", testDigest("a"), "us-central1-a", document, bundle)
		requester := fleet.startWith("r", testDigest("a"), "europe-west4-b", document, bundle)
		epoch := holder.mustCreate()
		holder.keyring.SetDraining(true)

		if result := requester.take(holder); !slices.Equal(result.NewEpochs, ids(epoch.EpochID)) {
			t.Fatalf("a draining holder did not hand its epoch over: %+v", result)
		}
		made := requester.mustCreate()
		if result := holder.take(requester); !slices.Equal(result.NewEpochs, ids(made.EpochID)) {
			t.Fatalf("a draining instance did not take an epoch in: %+v", result)
		}
		if _, err := holder.keyring.Create(); RefusalReason(err) != ReasonDraining {
			t.Fatalf("Create while draining: err = %v, want draining", err)
		}
		stillServes(t, holder)
	})

	// Two images, as in a release. Each instance makes its epoch under a
	// list of its own image alone, where the drain state is again the one
	// thing that refuses a creation. Then both accept the list that names
	// both, and the epochs go from one image to the other.
	t.Run("two images", func(t *testing.T) {
		fleet := newTestFleet(t)
		holderOnly, holderOnlyBundle := fleet.publishAt(fleet.clock.Unix()-2, testDigest("h"))
		requesterOnly, requesterOnlyBundle := fleet.publishAt(fleet.clock.Unix()-1, testDigest("r"))
		document, bundle := fleet.publish(testDigest("h"), testDigest("r"))
		holder := fleet.startWith("h", testDigest("h"), "us-central1-a", holderOnly, holderOnlyBundle)
		requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", requesterOnly, requesterOnlyBundle)
		epoch := holder.mustCreate()
		made := requester.mustCreate()
		holder.keyring.SetDraining(true)
		if _, err := holder.keyring.Create(); RefusalReason(err) != ReasonDraining {
			t.Fatalf("Create while draining: err = %v, want draining", err)
		}
		holder.mustAccept(document, bundle)
		requester.mustAccept(document, bundle)

		if result := requester.take(holder); !slices.Equal(result.NewEpochs, ids(epoch.EpochID)) {
			t.Fatalf("a draining holder did not hand its epoch over: %+v", result)
		}
		if result := holder.take(requester); !slices.Equal(result.NewEpochs, ids(made.EpochID)) {
			t.Fatalf("a draining instance did not take an epoch in: %+v", result)
		}
		// Under the list of both images the list refuses first: it is
		// judged before the drain state.
		if _, err := holder.keyring.Create(); RefusalReason(err) != ReasonListTransitional {
			t.Fatalf("Create while draining under a list of two images: err = %v, want list_transitional", err)
		}
		stillServes(t, holder)
	})
}

// threeRegions is three instances of one image in three regions, with one
// accepted list.
func threeRegions(t *testing.T) (*testFleet, *testInstance, *testInstance, *testInstance) {
	t.Helper()
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("a"))
	a := fleet.startWith("a", testDigest("a"), "us-central1-a", document, bundle)
	b := fleet.startWith("b", testDigest("a"), "europe-west4-b", document, bundle)
	c := fleet.startWith("c", testDigest("a"), "asia-northeast1-c", document, bundle)
	return fleet, a, b, c
}

func TestANewEpochIsPendingUntilEveryRegionHeardFromHoldsIt(t *testing.T) {
	fleet, a, b, c := threeRegions(t)
	id := a.mustCreate().EpochID

	// The others ask; the creator hears their regions and hands the epoch
	// over. Their requests listed nothing, so it knows of no other holder.
	b.take(a)
	c.take(a)
	if got := a.keyring.epochs[id].regions; len(got) != 0 {
		t.Fatalf("the creator knows of holders before anyone listed the epoch: %v", got)
	}
	if !slices.Equal(b.epochIDs(), ids(id)) || !slices.Equal(c.epochIDs(), ids(id)) {
		t.Fatalf("the others did not take the epoch")
	}
	// An accepted response is evidence too: the others know the creator's
	// region holds it.
	for _, other := range []*testInstance{b, c} {
		if _, known := other.keyring.epochs[id].regions["us-central1"]; !known {
			t.Fatalf("%s did not record the region of the instance it took the epoch from", other.name)
		}
	}

	fleet.clock.Advance(20 * minute)
	// One region lists the epoch now. The creator has nothing new for it and
	// writes nothing, and still records what the request says.
	request, _ := b.mustRequest()
	response, to, err := a.handoff.Answer(context.Background(), request, a.token())
	if !errors.Is(err, ErrNothingNew) || response != nil || RefusalReason(err) != "" {
		t.Fatalf("a request that lists everything: response=%v err=%v, want ErrNothingNew", response != nil, err)
	}
	if to.ImageDigest != b.digest || to.Zone != b.zone {
		t.Fatalf("the evidence of the requester was not returned: %+v", to)
	}
	if _, known := a.keyring.epochs[id].regions["europe-west4"]; !known {
		t.Fatalf("the creator did not record the holder in europe-west4")
	}
	// The other region is heard again and does not list the epoch: a
	// request built before it took the epoch would look like that.
	a.keyring.heardRequest("asia-northeast1", nil, fleet.clock.Unix())

	fleet.clock.Advance(10 * minute)
	if advertises(a, id) {
		t.Fatalf("the creator advertises although asia-northeast1 is heard and is not known to hold the epoch")
	}
	request, _ = c.mustRequest()
	if _, _, err := a.handoff.Answer(context.Background(), request, a.token()); !errors.Is(err, ErrNothingNew) {
		t.Fatalf("Answer: %v", err)
	}
	if !advertises(a, id) {
		t.Fatalf("the creator does not advertise although every region heard from lists the epoch")
	}
}

func TestAnInstanceWhoseAnswersEveryoneRefusesNeverAdvertisesItsEpoch(t *testing.T) {
	fleet := newTestFleet(t)
	own, ownBundle := fleet.publishAt(fleet.clock.Unix()-1, testDigest("x"))
	first, firstBundle := fleet.publish(testDigest("x"), testDigest("a"))
	x := fleet.startWith("x", testDigest("x"), "us-central1-a", own, ownBundle)
	id := x.mustCreate().EpochID
	x.mustAccept(first, firstBundle)

	// The others run under a later list that no longer names x's image.
	fleet.clock.Advance(minute)
	second, secondBundle := fleet.publish(testDigest("a"))
	b := fleet.startWith("b", testDigest("a"), "europe-west4-b", second, secondBundle)
	c := fleet.startWith("c", testDigest("a"), "asia-northeast1-c", second, secondBundle)

	for round := range 8 {
		for _, other := range []*testInstance{b, c} {
			request, _ := other.mustRequest()
			response, _, err := x.handoff.Answer(context.Background(), request, x.token())
			if round == 0 {
				if err != nil {
					t.Fatalf("x must answer a listed requester: %v", err)
				}
				if _, err := other.handoff.Accept(context.Background(), response); RefusalReason(err) != ReasonDigestNotListed {
					t.Fatalf("%s must refuse x's response: err = %v", other.name, err)
				}
			}
			if len(other.epochIDs()) != 0 {
				t.Fatalf("%s holds x's epoch", other.name)
			}
		}
		if advertises(x, id) {
			t.Fatalf("x advertises its epoch in round %d although it hears two regions that do not hold it", round)
		}
		fleet.clock.Advance(15 * minute)
	}
	if got := x.keyring.epochs[id].regions; len(got) != 0 {
		t.Fatalf("x recorded holders that do not exist: %v", got)
	}
}

func TestTransitionalListStillAllowsImportAnswerAndAdvertise(t *testing.T) {
	t.Run("imports an epoch from a listed holder", func(t *testing.T) {
		fleet := newTestFleet(t)
		holderOnly, holderOnlyBundle := fleet.publishAt(fleet.clock.Unix()-1, testDigest("h"))
		trans, transBundle := fleet.publish(testDigest("h"), testDigest("r"))
		holder := fleet.startWith("h", testDigest("h"), "us-central1-a", holderOnly, holderOnlyBundle)
		epoch := holder.mustCreate()
		holder.mustAccept(trans, transBundle)
		requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", trans, transBundle)

		if _, err := requester.keyring.Create(); RefusalReason(err) != ReasonListTransitional {
			t.Fatalf("Create under transitional list: err = %v, want %s", err, ReasonListTransitional)
		}
		result := requester.take(holder)
		if !slices.Equal(result.NewEpochs, ids(epoch.EpochID)) || !requester.keyring.Has(epoch.EpochID) {
			t.Fatalf("requester under transitional list did not import epoch: %+v", result)
		}
	})

	t.Run("answers a request from a listed peer with its epochs", func(t *testing.T) {
		fleet := newTestFleet(t)
		holderOnly, holderOnlyBundle := fleet.publishAt(fleet.clock.Unix()-1, testDigest("h"))
		trans, transBundle := fleet.publish(testDigest("h"), testDigest("r"))
		holder := fleet.startWith("h", testDigest("h"), "us-central1-a", holderOnly, holderOnlyBundle)
		epoch := holder.mustCreate()
		holder.mustAccept(trans, transBundle)
		requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", trans, transBundle)

		if _, err := holder.keyring.Create(); RefusalReason(err) != ReasonListTransitional {
			t.Fatalf("Create under transitional list: err = %v, want %s", err, ReasonListTransitional)
		}
		request, _ := requester.mustRequest()
		response, _, err := holder.handoff.Answer(context.Background(), request, holder.token())
		if err != nil {
			t.Fatalf("Answer under transitional list: %v", err)
		}
		result := requester.mustMerge(response)
		if !slices.Equal(result.NewEpochs, ids(epoch.EpochID)) {
			t.Fatalf("peer merge of answer under transitional list: %+v", result)
		}
	})

	t.Run("starts to advertise an epoch once the spread rule is met", func(t *testing.T) {
		fleet := newTestFleet(t)
		aOnly, aOnlyBundle := fleet.publishAt(fleet.clock.Unix()-1, testDigest("a"))
		trans, transBundle := fleet.publish(testDigest("a"), testDigest("b"))
		a := fleet.startWith("a", testDigest("a"), "us-central1-a", aOnly, aOnlyBundle)
		id := a.mustCreate().EpochID
		a.mustAccept(trans, transBundle)
		b := fleet.startWith("b", testDigest("b"), "europe-west4-b", trans, transBundle)
		b.take(a)

		if advertises(a, id) || advertises(b, id) {
			t.Fatalf("epoch advertised before spread window elapsed")
		}
		fleet.clock.Advance(30 * minute)
		request, _ := b.mustRequest()
		if _, _, err := a.handoff.Answer(context.Background(), request, a.token()); !errors.Is(err, ErrNothingNew) {
			t.Fatalf("Answer after peer holds epoch: err = %v, want ErrNothingNew", err)
		}
		if !advertises(a, id) {
			t.Fatalf("holder under transitional list did not advertise epoch once spread rule was met")
		}
		if !advertises(b, id) {
			t.Fatalf("importer under transitional list did not advertise epoch once spread rule was met")
		}
		if _, err := a.keyring.Create(); RefusalReason(err) != ReasonListTransitional {
			t.Fatalf("Create under transitional list: err = %v, want %s", err, ReasonListTransitional)
		}
	})
}
