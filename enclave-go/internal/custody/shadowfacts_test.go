package custody

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

// The word, the limits and the names, written out from Appendix B.
func TestShadowFactsAreAppendixB(t *testing.T) {
	if shadowFactsSeen != 0x00000fff || shadowFactsOK != 0x00fff000 || shadowFactsDisqualified != 0x01000000 ||
		shadowFactsClosed != 0x02000000 || shadowFactsReserved != 0xfc000000 {
		t.Fatalf("seen %#x ok %#x disqualified %#x closed %#x reserved %#x",
			shadowFactsSeen, shadowFactsOK, shadowFactsDisqualified, shadowFactsClosed, shadowFactsReserved)
	}
	if labelShadowFacts != "trustedrouter-sealed-v1/shadow-facts" || shadowSnapshotVersion != 1 {
		t.Fatal("label or version")
	}
	if maxShadowSnapshotBytes != 96*1024 || maxTokenBytes != 64*1024 || maxInteger != 1<<53 {
		t.Fatal("limits")
	}
	if shadowObjectPrefix != "trustedrouter-custody/v1/shadow/" || shadowHourMinutes != 60 {
		t.Fatal("names")
	}
	if clockSkewSeconds != 5*60 || shadowFreshBehindSeconds != 66*60 {
		t.Fatal("time bounds")
	}
}

func TestShadowFactsLabelIsDistinct(t *testing.T) {
	labels := []string{
		labelEpoch, labelKeyID, labelPeerCard, labelHandoffRequest, labelHandoffResponse,
		labelHandoffResponseSig, labelDocument, labelPossession, labelPossessionAnswer,
		deriveX25519, deriveXWing, deriveDEKWrap, deriveResultSign, deriveRecordMAC, derivePossession,
	}
	if slices.Contains(labels, labelShadowFacts) {
		t.Fatal("the shadow facts label is used for something else")
	}
}

// A word is valid exactly when no reserved bit is set and each cell's ok bit
// comes with its seen bit.
func TestShadowFactsValidity(t *testing.T) {
	valid := func(word uint32) bool {
		if word>>26 != 0 {
			return false
		}
		for cell := range 12 {
			if word&(1<<(12+cell)) != 0 && word&(1<<cell) == 0 {
				return false
			}
		}
		return true
	}
	words := []uint32{0, 0x00000fff, 0x00ffffff, 0x01ffffff, 0x03ffffff, 0x0105afff}
	for bit := range 32 {
		words = append(words, 1<<bit, 0x03ffffff|1<<bit, 0x00ffffff&^(1<<(bit%12)))
	}
	random := rand.New(rand.NewSource(5)) // #nosec G404 -- a fixed sequence for a test, nothing secret.
	for range 200000 {
		words = append(words, random.Uint32(), random.Uint32()&0x03ffffff, random.Uint32()&0x03ffffff|0x00000fff)
	}
	for _, word := range words {
		if validShadowFacts(word) != valid(word) {
			t.Fatalf("%08x: valid %v", word, validShadowFacts(word))
		}
	}
}

func TestShadowSnapshotRoundTrip(t *testing.T) {
	identity := vectorIdentity(t)
	token := []byte(shadowVectorAttestation1)
	snapshot, err := BuildShadowSnapshot(identity, token, shadowVectorMinute, shadowVectorFacts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyShadowSnapshot(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if got.SampleMinute != shadowVectorMinute || got.Facts != shadowVectorFacts || got.Binding != identity.Binding() ||
		got.Card.BootID != identity.BootID() || !bytes.Equal(got.Card.SignPub, identity.signPub) ||
		!bytes.Equal(got.Card.KEMPub, identity.kemPub) || !bytes.Equal(got.Card.Token, token) {
		t.Fatalf("read back %+v", got)
	}
	// The snapshot holds no field but the five, and the card no field but
	// its four.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(snapshot, &fields); err != nil {
		t.Fatal(err)
	}
	var cardFields map[string]json.RawMessage
	if err := json.Unmarshal(fields["card"], &cardFields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 5 || len(cardFields) != 4 {
		t.Fatalf("%d fields, %d in the card", len(fields), len(cardFields))
	}
	// Signing the same sample again gives the same bytes.
	again, err := BuildShadowSnapshot(identity, token, shadowVectorMinute, shadowVectorFacts)
	if err != nil || !bytes.Equal(again, snapshot) {
		t.Fatal("the same sample gave other bytes")
	}
}

func TestBuildShadowSnapshotRefusesWhatItMayNotSign(t *testing.T) {
	identity := vectorIdentity(t)
	token := []byte(shadowVectorAttestation1)
	cases := []struct {
		name     string
		identity *Identity
		token    []byte
		minute   int64
		facts    uint32
		want     error
	}{
		{"no identity", nil, token, shadowVectorMinute, 0, nil},
		{"a reserved bit", identity, token, shadowVectorMinute, 1 << 26, errShadowFacts},
		{"the last reserved bit", identity, token, shadowVectorMinute, 1 << 31, errShadowFacts},
		{"an ok bit without its seen bit", identity, token, shadowVectorMinute, 1 << 23, errShadowFacts},
		{"a minute below zero", identity, token, -1, 0, errShadowMinute},
		{"a minute past 2^53", identity, token, maxInteger + 1, 0, errShadowMinute},
		{"no token", identity, nil, shadowVectorMinute, 0, errTokenText},
		{"a token over its limit", identity, bytes.Repeat([]byte("a"), maxTokenBytes+1), shadowVectorMinute, 0, errTokenText},
		{"a token with a quotation mark", identity, []byte(`a"b`), shadowVectorMinute, 0, errTokenText},
		{"a token with a space", identity, []byte("a b"), shadowVectorMinute, 0, errTokenText},
	}
	for _, c := range cases {
		snapshot, err := BuildShadowSnapshot(c.identity, c.token, c.minute, c.facts)
		if err == nil || snapshot != nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// A snapshot whose token is at its limit fits the snapshot's limit with room
// to spare, and is read.
func TestShadowSnapshotFitsItsLimit(t *testing.T) {
	identity := vectorIdentity(t)
	snapshot, err := BuildShadowSnapshot(identity, bytes.Repeat([]byte("a"), maxTokenBytes), maxInteger, 0x03ffffff)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot) > maxShadowSnapshotBytes {
		t.Fatalf("a snapshot at every limit is %d bytes, over %d", len(snapshot), maxShadowSnapshotBytes)
	}
	t.Logf("a snapshot at every limit is %d bytes of %d", len(snapshot), maxShadowSnapshotBytes)
	if _, err := VerifyShadowSnapshot(snapshot); err != nil {
		t.Fatal(err)
	}
}

// Whatever bytes the reader accepts are the bytes the writer writes for
// what it returned: each byte of a snapshot is changed, removed and has bytes
// put before it, and every result read is written back out and compared.
func TestShadowSnapshotHasOneSpelling(t *testing.T) {
	identity := vectorIdentity(t)
	base, err := BuildShadowSnapshot(identity, []byte(shadowVectorAttestation1), shadowVectorMinute, shadowVectorFacts)
	if err != nil {
		t.Fatal(err)
	}
	accepted, tried := 0, 0
	check := func(changed []byte) {
		tried++
		snapshot, signature, err := parseShadowSnapshot(changed)
		if err != nil {
			return
		}
		accepted++
		again, err := json.Marshal(shadowSnapshotWire{
			V: shadowSnapshotVersion, SampleMinute: snapshot.SampleMinute, Facts: shadowFactsWord(snapshot.Facts),
			Card: wireCard(snapshot.Card), Sig: signature,
		})
		if err != nil || !bytes.Equal(again, changed) {
			t.Fatalf("read %q, which the writer writes as %q", changed, again)
		}
	}
	shadowMutations(base, check)
	check(append(bytes.Clone(base), ' '))
	if accepted == 0 || accepted == tried {
		t.Fatalf("%d of %d changes read", accepted, tried)
	}
	t.Logf("%d of %d changes read, each in its one spelling", accepted, tried)
}

// shadowClockLog is a clock and a load that record the order they are used
// in.
type shadowClockLog struct {
	readings []time.Time
	events   []string
	facts    uint32
}

func (l *shadowClockLog) now() time.Time {
	l.events = append(l.events, "clock")
	reading := l.readings[0]
	if len(l.readings) > 1 {
		l.readings = l.readings[1:]
	}
	return reading
}

func (l *shadowClockLog) load() uint32 {
	l.events = append(l.events, "load")
	return l.facts
}

// A periodic tick reads the clock, loads the facts once and reads the clock
// again, and does not load at all when the first reading is not the mark's.
func TestShadowHourSampleReadsTheClockAroundOneLoad(t *testing.T) {
	mark := time.Unix(testStart, 0)
	cases := []struct {
		name     string
		readings []time.Time
		taken    bool
		events   string
	}{
		{"on time", []time.Time{mark, mark.Add(59 * time.Second)}, true, "clock load clock"},
		{"late before the load", []time.Time{mark.Add(time.Minute)}, false, "clock"},
		{"late after the load", []time.Time{mark.Add(59 * time.Second), mark.Add(time.Minute)}, false, "clock load clock"},
		{"early", []time.Time{mark.Add(-time.Nanosecond)}, false, "clock"},
	}
	for _, c := range cases {
		log := &shadowClockLog{readings: c.readings, facts: shadowVectorFacts}
		facts, taken := ShadowHourSample(log.now, shadowVectorMinute, log.load)
		if taken != c.taken || strings.Join(log.events, " ") != c.events || (taken && facts != shadowVectorFacts) {
			t.Errorf("%s: taken %v, %v", c.name, taken, log.events)
		}
	}
	if _, taken := ShadowHourSample(nil, shadowVectorMinute, func() uint32 { return 0 }); taken {
		t.Error("taken without a clock")
	}
	if _, taken := ShadowHourSample(func() time.Time { return mark }, shadowVectorMinute, nil); taken {
		t.Error("taken without a load")
	}
	if _, taken := ShadowHourSample(func() time.Time { return mark }, -60, func() uint32 { return 0 }); taken {
		t.Error("taken for a mark below zero")
	}
}

func TestShadowClosedSampleReadsTheClockAroundOneLoad(t *testing.T) {
	start := time.Unix(testStart+17*60, 0)
	cases := []struct {
		name     string
		readings []time.Time
		taken    bool
	}{
		{"in one minute", []time.Time{start, start.Add(59 * time.Second)}, true},
		{"across two minutes", []time.Time{start.Add(59 * time.Second), start.Add(time.Minute)}, false},
	}
	for _, c := range cases {
		log := &shadowClockLog{readings: c.readings, facts: shadowVectorFacts | shadowFactsClosed}
		minute, facts, taken := ShadowClosedSample(log.now, log.load)
		if taken != c.taken || strings.Join(log.events, " ") != "clock load clock" {
			t.Errorf("%s: taken %v, %v", c.name, taken, log.events)
		}
		if taken && (minute != shadowVectorMinute+17 || facts != shadowVectorFacts|shadowFactsClosed) {
			t.Errorf("%s: minute %d, facts %08x", c.name, minute, facts)
		}
	}
	if _, _, taken := ShadowClosedSample(nil, func() uint32 { return shadowFactsClosed }); taken {
		t.Error("taken without a clock")
	}
	if _, _, taken := ShadowClosedSample(func() time.Time { return start }, nil); taken {
		t.Error("taken without a load")
	}
}

// The sample at a run's ending hour mark straddles the end under the clock
// bound; only the next hour's sample lies wholly after it. A sample dates a
// fact inside a run only when its whole interval is inside.
func TestShadowSampleBoundsAroundARunEnd(t *testing.T) {
	end := testStart // an hour mark: the first second of shadowVectorMinute
	earliest, latest, ok := ShadowSampleBounds(shadowVectorMinute)
	if !ok || !(earliest < end && latest > end) {
		t.Fatalf("the sample at the end mark lies in [%d, %d]", earliest, latest)
	}
	earliest, _, ok = ShadowSampleBounds(shadowVectorMinute + 60)
	if !ok || earliest <= end {
		t.Fatalf("the next hour's sample begins at %d", earliest)
	}
	// The open sample of 12:00 and the closed one of 12:05 bound a first
	// yes between them to 11:55 to 12:11.
	from, _, _ := ShadowSampleBounds(shadowVectorMinute)
	_, to, _ := ShadowSampleBounds(shadowVectorMinute + 5)
	if from != testStart-5*60 || to != testStart+6*60+5*60 {
		t.Fatalf("bounded to [%d, %d]", from, to)
	}
}
