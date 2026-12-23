package custody

import (
	"bytes"
	"crypto/ed25519"
	"errors"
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

func TestEpochOfKeyLookupAndEdges(t *testing.T) {
	fleet, a := soloInstance(t)
	first := a.mustCreate()
	firstX25519 := a.keyring.epochs[first.EpochID].keys.x25519ID
	firstXWing := a.keyring.epochs[first.EpochID].keys.xwingID

	cases := []struct {
		name   string
		suite  string
		keyID  string
		wantOK bool
	}{
		{"x25519 id with x25519 suite", SuiteX25519, firstX25519, true},
		{"xwing id with xwing suite", SuiteXWing, firstXWing, true},
		{"x25519 id with xwing suite", SuiteXWing, firstX25519, false},
		{"xwing id with x25519 suite", SuiteX25519, firstXWing, false},
		{"unknown suite", "x448-hkdf-sha512-aes-256-gcm", firstX25519, false},
		{"empty id with x25519 suite", SuiteX25519, "", false},
		{"empty id with xwing suite", SuiteXWing, "", false},
		{"unknown id", SuiteX25519, "00000000000000000000000000000000", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := a.keyring.EpochOfKey(tc.suite, tc.keyID)
			if ok != tc.wantOK {
				t.Fatalf("EpochOfKey(%q, %q) ok = %v, want %v", tc.suite, tc.keyID, ok, tc.wantOK)
			}
			if tc.wantOK && got != first {
				t.Fatalf("EpochOfKey(%q, %q) = %+v, want %+v", tc.suite, tc.keyID, got, first)
			}
			if !tc.wantOK && got != (EpochRecord{}) {
				t.Fatalf("EpochOfKey(%q, %q) = %+v, want zero record", tc.suite, tc.keyID, got)
			}
		})
	}

	// With a second epoch, each key finds its own record.
	fleet.clock.Advance(time.Second)
	second := a.mustCreate()
	secondX25519 := a.keyring.epochs[second.EpochID].keys.x25519ID
	secondXWing := a.keyring.epochs[second.EpochID].keys.xwingID
	for _, pair := range []struct {
		suite string
		keyID string
		want  EpochRecord
	}{
		{SuiteX25519, firstX25519, first},
		{SuiteXWing, firstXWing, first},
		{SuiteX25519, secondX25519, second},
		{SuiteXWing, secondXWing, second},
	} {
		got, ok := a.keyring.EpochOfKey(pair.suite, pair.keyID)
		if !ok || got != pair.want {
			t.Fatalf("EpochOfKey(%q, %q) = %+v, %v; want %+v, true", pair.suite, pair.keyID, got, ok, pair.want)
		}
	}

	// Seal window closed: EpochOfKey still finds the epoch while NewRecipient
	// answers ErrSealWindowClosed.
	fleet.clock.Set(first.SealNotAfter + recipientGraceSeconds)
	if got, ok := a.keyring.EpochOfKey(SuiteX25519, firstX25519); !ok || got != first {
		t.Fatalf("at seal grace end: EpochOfKey = %+v, %v; want %+v, true", got, ok, first)
	}
	if _, err := a.keyring.NewRecipient(first.EpochID, firstX25519, lastingPermit, nil, nil); !errors.Is(err, ErrSealWindowClosed) {
		t.Fatalf("at seal grace end: NewRecipient err = %v, want ErrSealWindowClosed", err)
	}

	// Open expiry edges: found at OpenNotAfter - 1, not found at OpenNotAfter.
	fleet.clock.Set(first.OpenNotAfter - 1)
	if got, ok := a.keyring.EpochOfKey(SuiteX25519, firstX25519); !ok || got != first {
		t.Fatalf("one second before open_not_after: EpochOfKey = %+v, %v; want %+v, true", got, ok, first)
	}
	if got, ok := a.keyring.EpochOfKey(SuiteXWing, firstXWing); !ok || got != first {
		t.Fatalf("one second before open_not_after (xwing): EpochOfKey = %+v, %v; want %+v, true", got, ok, first)
	}
	fleet.clock.Set(first.OpenNotAfter)
	if got, ok := a.keyring.EpochOfKey(SuiteX25519, firstX25519); ok || got != (EpochRecord{}) {
		t.Fatalf("at open_not_after: EpochOfKey = %+v, %v; want zero, false", got, ok)
	}
	if got, ok := a.keyring.EpochOfKey(SuiteXWing, firstXWing); ok || got != (EpochRecord{}) {
		t.Fatalf("at open_not_after (xwing): EpochOfKey = %+v, %v; want zero, false", got, ok)
	}
}

func TestEpochOfKeyKeepsAdvertisementDecision(t *testing.T) {
	fleet, a := soloInstance(t)
	record := a.mustCreate()
	x25519ID := a.keyring.epochs[record.EpochID].keys.x25519ID
	fleet.clock.Advance(31 * minute)
	for range 100 {
		got, ok := a.keyring.EpochOfKey(SuiteX25519, x25519ID)
		if !ok || got != record {
			t.Fatalf("EpochOfKey = %+v, %v; want %+v, true", got, ok, record)
		}
	}
	a.keyring.SetDraining(true)
	if public := a.keyring.Public(); len(public) != 1 || public[0].Advertised {
		t.Fatal("EpochOfKey changed the advertisement latch")
	}
	a.keyring.SetDraining(false)
	public := a.keyring.Public()
	if len(public) != 1 || !public[0].Advertised || !public[0].Preferred {
		t.Fatal("custody did not advertise the eligible epoch")
	}
}

func TestEpochOfKeyClockAndExpiry(t *testing.T) {
	older := EpochRecord{EpochID: EpochID{1}, CreatedAt: 10, SealNotAfter: 70, OpenNotAfter: 90}
	want := EpochRecord{EpochID: EpochID{2}, CreatedAt: 20, SealNotAfter: 70, OpenNotAfter: 90}
	const (
		x25519ID = "00112233445566778899aabbccddeeff"
		xwingID  = "ffeeddccbbaa99887766554433221100"
	)
	k := &Keyring{epochs: map[EpochID]*heldEpoch{
		older.EpochID: {record: older, keys: &epochKeys{x25519ID: "0f0e0d0c0b0a09080706050403020100", xwingID: "f0e0d0c0b0a090807060504030201000"}},
		want.EpochID:  {record: want, keys: &epochKeys{x25519ID: x25519ID, xwingID: xwingID}},
	}}
	for _, tc := range []struct {
		name   string
		now    int64
		suite  string
		keyID  string
		wantOK bool
	}{
		{"live x25519 behind an older epoch", 89, SuiteX25519, x25519ID, true},
		{"live xwing behind an older epoch", 89, SuiteXWing, xwingID, true},
		{"the x25519 id under the other suite", 89, SuiteXWing, x25519ID, false},
		{"the xwing id under the other suite", 89, SuiteX25519, xwingID, false},
		{"an id that no epoch has", 89, SuiteX25519, "", false},
		{"a suite that does not exist", 89, "", x25519ID, false},
		{"expired at open_not_after", 90, SuiteX25519, x25519ID, false},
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
		got, ok := k.EpochOfKey(tc.suite, tc.keyID)
		if reads != 1 {
			t.Fatalf("%s: clock reads = %d, want 1", tc.name, reads)
		}
		if ok != tc.wantOK {
			t.Fatalf("%s: ok = %v, want %v", tc.name, ok, tc.wantOK)
		}
		if tc.wantOK && got != want {
			t.Fatalf("%s: record = %+v, want %+v", tc.name, got, want)
		}
	}
}

// ResultSigningKey answers the key Sign's signatures verify under, as a copy,
// from memory, for a live epoch only.
func TestResultSigningKeyIsTheSigningEpochsPublicKey(t *testing.T) {
	fleet, a := soloInstance(t)
	first := a.mustCreate()
	fleet.clock.Advance(time.Second)
	second := a.mustCreate()

	message := []byte("result signature check")
	for _, record := range []EpochRecord{first, second} {
		key, err := a.keyring.ResultSigningKey(record.EpochID)
		if err != nil {
			t.Fatalf("ResultSigningKey: %v", err)
		}
		if !bytes.Equal(key, a.keyring.epochs[record.EpochID].keys.resultPublic) {
			t.Fatal("ResultSigningKey is not the epoch's result-signing key")
		}
		sig, err := a.keyring.Sign(record.EpochID, lastingPermit, message)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if !ed25519.Verify(key, message, sig) {
			t.Fatal("the epoch's signature does not verify under ResultSigningKey")
		}
		key[0] ^= 0xff
		if again, _ := a.keyring.ResultSigningKey(record.EpochID); bytes.Equal(again, key) {
			t.Fatal("ResultSigningKey returned the held key, not a copy")
		}
	}
	firstKey, _ := a.keyring.ResultSigningKey(first.EpochID)
	secondKey, _ := a.keyring.ResultSigningKey(second.EpochID)
	if bytes.Equal(firstKey, secondKey) {
		t.Fatal("two epochs answered the same key")
	}

	if key, err := a.keyring.ResultSigningKey(EpochID{}); !errors.Is(err, ErrEpochNotHeld) || key != nil {
		t.Fatalf("an epoch not held: %x, %v; want nil, ErrEpochNotHeld", key, err)
	}
	fleet.clock.Set(first.OpenNotAfter - 1)
	if _, err := a.keyring.ResultSigningKey(first.EpochID); err != nil {
		t.Fatalf("one second before open_not_after: %v", err)
	}
	fleet.clock.Set(first.OpenNotAfter)
	if key, err := a.keyring.ResultSigningKey(first.EpochID); !errors.Is(err, ErrEpochNotHeld) || key != nil {
		t.Fatalf("at open_not_after: %x, %v; want nil, ErrEpochNotHeld", key, err)
	}
}
