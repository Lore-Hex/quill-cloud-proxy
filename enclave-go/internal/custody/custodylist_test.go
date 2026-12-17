package custody

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// rawList writes a custody list from raw JSON values, so that a test can get
// any of them wrong.
func rawList(schema, plane, issuedAt, expiresAt, digests string) []byte {
	return []byte(fmt.Sprintf(`{"schema":%s,"plane":%s,"issued_at":%s,"expires_at":%s,"image_digests":%s}`,
		schema, plane, issuedAt, expiresAt, digests))
}

func quoted(values ...string) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = `"` + value + `"`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// manyDigests returns n distinct digests in ascending order.
func manyDigests(n int) []string {
	digests := make([]string, n)
	for i := range digests {
		digests[i] = testDigest(fmt.Sprintf("image %d", i))
	}
	slices.Sort(digests)
	return digests
}

func TestParseCustodyList(t *testing.T) {
	a, b := testDigest("a"), testDigest("b")
	document := listDocument(1000, 1000+listLifetime, b, a)
	list, err := ParseCustodyList(document)
	if err != nil {
		t.Fatalf("ParseCustodyList: %v", err)
	}
	sorted := []string{a, b}
	slices.Sort(sorted)
	if list.IssuedAt() != 1000 || list.ExpiresAt() != 1000+listLifetime || !slices.Equal(list.Digests(), sorted) {
		t.Fatalf("parsed %d %d %v", list.IssuedAt(), list.ExpiresAt(), list.Digests())
	}
	if !bytes.Equal(list.Document(), document) || list.SHA256() != sha256.Sum256(document) {
		t.Fatalf("the list must keep its exact bytes and their hash")
	}
	if !list.Contains(a) || !list.Contains(b) || list.Contains(testDigest("c")) || list.Contains("") {
		t.Fatalf("Contains is wrong")
	}
	// What a caller gets is a copy.
	list.Digests()[0] = "changed"
	list.Document()[0] = 'X'
	if !list.Contains(a) || !bytes.Equal(list.Document(), document) {
		t.Fatalf("a caller changed the list")
	}
}

func TestParseCustodyListRefusals(t *testing.T) {
	a, b := testDigest("a"), testDigest("b")
	low, high := a, b
	if low > high {
		low, high = high, low
	}
	good := func() []string {
		return []string{`"tr.custody-accepted/1"`, `"gcp"`, "1000", "2000", quoted(low, high)}
	}
	cases := []struct {
		name   string
		change func(f []string) []byte
	}{
		{"the Stage D schema", func(f []string) []byte {
			f[0] = `"tr.stage-d-accepted/1"`
			return rawList(f[0], f[1], f[2], f[3], f[4])
		}},
		{"another schema version", func(f []string) []byte {
			f[0] = `"tr.custody-accepted/2"`
			return rawList(f[0], f[1], f[2], f[3], f[4])
		}},
		{"another plane", func(f []string) []byte { f[1] = `"aws"`; return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"issued_at zero", func(f []string) []byte { f[2] = "0"; return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"issued_at as text", func(f []string) []byte { f[2] = `"1000"`; return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"issued_at with a fraction", func(f []string) []byte { f[2] = "1000.5"; return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"expires_at equal to issued_at", func(f []string) []byte { f[3] = "1000"; return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"expires_at before issued_at", func(f []string) []byte { f[3] = "999"; return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"a lifetime one second over 15 days", func(f []string) []byte {
			f[3] = fmt.Sprint(1000 + maxListLifetimeSeconds + 1)
			return rawList(f[0], f[1], f[2], f[3], f[4])
		}},
		{"no digest", func(f []string) []byte { f[4] = "[]"; return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"65 digests", func(f []string) []byte {
			f[4] = quoted(manyDigests(maxListDigests + 1)...)
			return rawList(f[0], f[1], f[2], f[3], f[4])
		}},
		{"a digest in upper case", func(f []string) []byte {
			f[4] = quoted("sha256:" + strings.ToUpper(low[7:]))
			return rawList(f[0], f[1], f[2], f[3], f[4])
		}},
		{"a digest without its prefix", func(f []string) []byte { f[4] = quoted(low[7:]); return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"a digest that is short", func(f []string) []byte { f[4] = quoted(low[:70]); return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"a digest that is not text", func(f []string) []byte { f[4] = "[7]"; return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"digests out of order", func(f []string) []byte { f[4] = quoted(high, low); return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"a digest twice", func(f []string) []byte { f[4] = quoted(low, low); return rawList(f[0], f[1], f[2], f[3], f[4]) }},
		{"no schema", func([]string) []byte {
			return []byte(`{"plane":"gcp","issued_at":1000,"expires_at":2000,"image_digests":` + quoted(low) + `}`)
		}},
		{"no plane", func([]string) []byte {
			return []byte(`{"schema":"tr.custody-accepted/1","issued_at":1000,"expires_at":2000,"image_digests":` + quoted(low) + `}`)
		}},
		{"no issued_at", func([]string) []byte {
			return []byte(`{"schema":"tr.custody-accepted/1","plane":"gcp","expires_at":2000,"image_digests":` + quoted(low) + `}`)
		}},
		{"no expires_at", func([]string) []byte {
			return []byte(`{"schema":"tr.custody-accepted/1","plane":"gcp","issued_at":1000,"image_digests":` + quoted(low) + `}`)
		}},
		{"no image_digests", func([]string) []byte {
			return []byte(`{"schema":"tr.custody-accepted/1","plane":"gcp","issued_at":1000,"expires_at":2000}`)
		}},
		{"a sixth key", func([]string) []byte {
			return []byte(`{"schema":"tr.custody-accepted/1","plane":"gcp","issued_at":1000,"expires_at":2000,"image_digests":` + quoted(low) + `,"sequence":7}`)
		}},
		{"a key twice", func([]string) []byte {
			return []byte(`{"schema":"tr.custody-accepted/1","plane":"gcp","issued_at":1000,"issued_at":1000,"expires_at":2000,"image_digests":` + quoted(low) + `}`)
		}},
		{"a key in upper case", func([]string) []byte {
			return []byte(`{"schema":"tr.custody-accepted/1","plane":"gcp","Issued_at":1000,"expires_at":2000,"image_digests":` + quoted(low) + `}`)
		}},
		{"a second document after it", func(f []string) []byte {
			return append(rawList(f[0], f[1], f[2], f[3], f[4]), rawList(f[0], f[1], f[2], f[3], f[4])...)
		}},
		{"an array", func(f []string) []byte {
			return append(append([]byte("["), rawList(f[0], f[1], f[2], f[3], f[4])...), ']')
		}},
		{"the Stage D policy", func([]string) []byte {
			return []byte(`{"schema":"tr.stage-d-accepted/1","plane":"gcp","sequence":1626,"kind":"transitional","issued_at":"2026-12-08T17:21:43Z","image_digests":` + quoted(low) + `}`)
		}},
	}
	if _, err := ParseCustodyList(rawList(good()[0], good()[1], good()[2], good()[3], good()[4])); err != nil {
		t.Fatalf("the well-formed list was refused: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if list, err := ParseCustodyList(tc.change(good())); err == nil {
				t.Fatalf("the list was accepted: %+v", list)
			}
		})
	}

	// The edges that are still inside.
	edge := good()
	edge[3] = fmt.Sprint(1000 + maxListLifetimeSeconds)
	edge[4] = quoted(manyDigests(maxListDigests)...)
	if _, err := ParseCustodyList(rawList(edge[0], edge[1], edge[2], edge[3], edge[4])); err != nil {
		t.Fatalf("a list of 64 digests valid for exactly 15 days was refused: %v", err)
	}
}

func TestParseCustodyListSizeLimit(t *testing.T) {
	document := listDocument(1000, 2000, testDigest("a"))
	atLimit := append(bytes.Clone(document), bytes.Repeat([]byte(" "), maxListDocumentBytes-len(document))...)
	if _, err := ParseCustodyList(atLimit); err != nil {
		t.Fatalf("a list of exactly 16 KiB was refused: %v", err)
	}
	if _, err := ParseCustodyList(append(atLimit, ' ')); !errors.Is(err, errTooLarge) {
		t.Fatalf("a list one byte over 16 KiB: err = %v, want errTooLarge", err)
	}
}

func TestNewListStateNeedsItsArguments(t *testing.T) {
	signer := newTestSigner()
	clock := newFakeClock()
	if _, err := NewListState(testDigest("a"), signer, clock.Now); err != nil {
		t.Fatalf("NewListState: %v", err)
	}
	if _, err := NewListState("sha256:abc", signer, clock.Now); err == nil {
		t.Errorf("an ill-formed digest was accepted")
	}
	if _, err := NewListState(testDigest("a"), nil, clock.Now); err == nil {
		t.Errorf("a missing verifier was accepted")
	}
	if _, err := NewListState(testDigest("a"), signer, nil); err == nil {
		t.Errorf("a missing clock was accepted")
	}
}

// listFixture is one instance's list state in a test fleet.
type listFixture struct {
	t     *testing.T
	fleet *testFleet
	lists *ListState
	self  string
}

func newListFixture(t *testing.T) *listFixture {
	t.Helper()
	fleet := newTestFleet(t)
	self := testDigest("self")
	lists, err := NewListState(self, fleet.signer, fleet.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return &listFixture{t: t, fleet: fleet, lists: lists, self: self}
}

func (f *listFixture) offer(document, bundle []byte) (bool, error) {
	return f.lists.Offer(context.Background(), document, bundle)
}

// signedAt is a list issued at issuedAt, valid 14 days, signed then.
func (f *listFixture) signedAt(issuedAt int64, digests ...string) (document, bundle []byte) {
	return f.fleet.publishAt(issuedAt, digests...)
}

func (f *listFixture) acceptedIssuedAt() int64 {
	f.t.Helper()
	list, _, err := f.lists.Accepted()
	if err != nil {
		f.t.Fatalf("Accepted: %v", err)
	}
	return list.IssuedAt()
}

func TestTheFirstListMustNameThisInstance(t *testing.T) {
	f := newListFixture(t)
	if _, _, err := f.lists.Accepted(); RefusalReason(err) != ReasonNoAcceptedList {
		t.Fatalf("Accepted before any list: err = %v, want no_accepted_list", err)
	}
	now := f.fleet.clock.Unix()

	document, bundle := f.signedAt(now, testDigest("other"))
	adopted, err := f.offer(document, bundle)
	if adopted || RefusalReason(err) != ReasonSelfNotListed {
		t.Fatalf("a first list without this instance: adopted=%v err=%v, want self_not_listed", adopted, err)
	}
	if _, _, err := f.lists.Accepted(); RefusalReason(err) != ReasonNoAcceptedList {
		t.Fatalf("a refused list became the accepted one")
	}

	document, bundle = f.signedAt(now, testDigest("other"), f.self)
	adopted, err = f.offer(document, bundle)
	if !adopted || err != nil {
		t.Fatalf("a first list with this instance: adopted=%v err=%v", adopted, err)
	}
	list, gotBundle, err := f.lists.Accepted()
	if err != nil || !bytes.Equal(list.Document(), document) || !bytes.Equal(gotBundle, bundle) {
		t.Fatalf("Accepted does not return the accepted list and its bundle: %v", err)
	}
}

func TestListsOnlyMoveForward(t *testing.T) {
	f := newListFixture(t)
	now := f.fleet.clock.Unix()
	document, bundle := f.signedAt(now, f.self)
	if adopted, err := f.offer(document, bundle); !adopted || err != nil {
		t.Fatalf("first list: %v %v", adopted, err)
	}

	// The same bytes again change nothing and are no error.
	if adopted, err := f.offer(document, bundle); adopted || err != nil {
		t.Fatalf("the accepted list offered again: adopted=%v err=%v, want false, nil", adopted, err)
	}

	// The same issue time with other bytes is a conflict.
	conflicting, conflictingBundle := f.signedAt(now, f.self, testDigest("other"))
	adopted, err := f.offer(conflicting, conflictingBundle)
	if adopted || RefusalReason(err) != ReasonListConflict {
		t.Fatalf("another list with the same issue time: adopted=%v err=%v, want list_conflict", adopted, err)
	}
	if list, _, _ := f.lists.Accepted(); !bytes.Equal(list.Document(), document) {
		t.Fatalf("a conflicting list replaced the accepted one")
	}

	// A newer list is accepted even though it no longer names this
	// instance; only the first one has to.
	f.fleet.clock.Advance(hour)
	newer, newerBundle := f.signedAt(now+3600, testDigest("other"))
	if adopted, err := f.offer(newer, newerBundle); !adopted || err != nil {
		t.Fatalf("a newer list: adopted=%v err=%v", adopted, err)
	}
	if got := f.acceptedIssuedAt(); got != now+3600 {
		t.Fatalf("accepted issued_at = %d, want %d", got, now+3600)
	}

	// The instance never goes back: an older list is refused, valid as it
	// is, also the one it had accepted before.
	adopted, err = f.offer(document, bundle)
	if adopted || RefusalReason(err) != ReasonListStale {
		t.Fatalf("an older list: adopted=%v err=%v, want list_stale", adopted, err)
	}
	between, betweenBundle := f.signedAt(now+1800, f.self)
	adopted, err = f.offer(between, betweenBundle)
	if adopted || RefusalReason(err) != ReasonListStale {
		t.Fatalf("a list issued between the two: adopted=%v err=%v, want list_stale", adopted, err)
	}
	if got := f.acceptedIssuedAt(); got != now+3600 {
		t.Fatalf("an older list changed the accepted one: issued_at %d", got)
	}
	oneLater, oneLaterBundle := f.signedAt(now+3601, f.self)
	if adopted, err := f.offer(oneLater, oneLaterBundle); !adopted || err != nil {
		t.Fatalf("a list one second newer: adopted=%v err=%v", adopted, err)
	}
}

func TestAListIsConsideredOnlyWithAValidSignature(t *testing.T) {
	f := newListFixture(t)
	now := f.fleet.clock.Unix()
	document, bundle := f.signedAt(now, f.self)

	cases := map[string][2][]byte{
		"signed by another workflow": {document, f.fleet.signer.sign("aws", document, now)},
		"another bundle format":      {document, []byte(`{"cert":"...","signature":"..."}`)},
		"a bundle for other bytes":   {document, f.fleet.signer.sign(gcpWorkflow, append(bytes.Clone(document), ' '), now)},
		"a changed byte in the list": {bytes.Replace(document, []byte(f.self), []byte(testDigest("x")), 1), bundle},
		"a changed integrated time":  {document, bytes.Replace(bundle, []byte(fmt.Sprint(now)), []byte(fmt.Sprint(now+1)), 1)},
	}
	for name, pair := range cases {
		adopted, err := f.offer(pair[0], pair[1])
		if adopted || RefusalReason(err) != ReasonSignatureInvalid {
			t.Errorf("%s: adopted=%v err=%v, want signature_invalid", name, adopted, err)
		}
	}
	f.fleet.signer.setDown(true)
	adopted, err := f.offer(document, bundle)
	if adopted || RefusalReason(err) != ReasonSignatureInvalid {
		t.Fatalf("with the check unavailable: adopted=%v err=%v, want signature_invalid", adopted, err)
	}
	f.fleet.signer.setDown(false)
	if _, _, err := f.lists.Accepted(); RefusalReason(err) != ReasonNoAcceptedList {
		t.Fatalf("a list was accepted without a valid signature")
	}

	// The verifier's own words stay out of the refusal's text.
	_, err = f.offer(document, f.fleet.signer.sign("aws", document, now))
	if strings.Contains(err.Error(), "workflow") || err.Error() != "custody: refused: signature_invalid" {
		t.Fatalf("the refusal's text is %q", err)
	}
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Unwrap() == nil {
		t.Fatalf("the verifier's error must stay reachable through Unwrap")
	}

	// The signature is checked before the list is read: bytes that are no
	// list at all and carry no valid signature are refused for the signature.
	adopted, err = f.offer([]byte("not a list"), bundle)
	if adopted || RefusalReason(err) != ReasonSignatureInvalid {
		t.Fatalf("unsigned bytes that are no list: adopted=%v err=%v, want signature_invalid", adopted, err)
	}
	// Signed bytes that are no custody list are refused for their form. The
	// same workflow signs the Stage D policy; it is not a custody list.
	stageD := []byte(`{"schema":"tr.stage-d-accepted/1","plane":"gcp","sequence":1626,"kind":"final","issued_at":"2026-12-08T17:21:43Z","image_digests":["` + f.self + `"]}`)
	adopted, err = f.offer(stageD, f.fleet.signer.sign(gcpWorkflow, stageD, now))
	if adopted || RefusalReason(err) != ReasonMalformed {
		t.Fatalf("a signed Stage D policy: adopted=%v err=%v, want malformed", adopted, err)
	}
	if _, _, err := f.lists.Accepted(); RefusalReason(err) != ReasonNoAcceptedList {
		t.Fatalf("something that is no custody list was accepted")
	}
}

func TestAListDatedAheadOfItsLogTimeIsRefused(t *testing.T) {
	f := newListFixture(t)
	now := f.fleet.clock.Unix()
	// Issued 301 seconds after the log saw its signature. The clock is past
	// the issue time, so only the log rule can refuse it.
	f.fleet.clock.Advance(hour)
	document := listDocument(now+301, now+301+listLifetime, f.self)
	adopted, err := f.offer(document, f.fleet.signer.sign(gcpWorkflow, document, now))
	if adopted || RefusalReason(err) != ReasonIssuedAheadOfLog {
		t.Fatalf("issued 301 s ahead of the log: adopted=%v err=%v, want issued_ahead_of_log", adopted, err)
	}
	document = listDocument(now+300, now+300+listLifetime, f.self)
	if adopted, err := f.offer(document, f.fleet.signer.sign(gcpWorkflow, document, now)); !adopted || err != nil {
		t.Fatalf("issued 300 s ahead of the log: adopted=%v err=%v", adopted, err)
	}
}

func TestAListDatedAheadOfTheClockIsRefused(t *testing.T) {
	f := newListFixture(t)
	now := f.fleet.clock.Unix()
	// The log saw the signature at the issue time, so only the clock rule
	// can refuse it.
	document, bundle := f.signedAt(now+301, f.self)
	adopted, err := f.offer(document, bundle)
	if adopted || RefusalReason(err) != ReasonListNotYetValid {
		t.Fatalf("issued 301 s ahead of the clock: adopted=%v err=%v, want list_not_yet_valid", adopted, err)
	}
	f.fleet.clock.Advance(time.Second)
	if adopted, err := f.offer(document, bundle); !adopted || err != nil {
		t.Fatalf("issued 300 s ahead of the clock: adopted=%v err=%v", adopted, err)
	}
}

func TestAnExpiredListIsRefused(t *testing.T) {
	f := newListFixture(t)
	now := f.fleet.clock.Unix()
	document, bundle := f.signedAt(now, f.self)
	f.fleet.clock.Set(now + listLifetime)
	adopted, err := f.offer(document, bundle)
	if adopted || RefusalReason(err) != ReasonListExpired {
		t.Fatalf("a list at its expires_at: adopted=%v err=%v, want list_expired", adopted, err)
	}

	g := newListFixture(t)
	g.fleet.clock.Set(now + listLifetime - 1)
	document, bundle = g.signedAt(now, g.self)
	if adopted, err := g.offer(document, bundle); !adopted || err != nil {
		t.Fatalf("a list one second before its expires_at: adopted=%v err=%v", adopted, err)
	}
}

func TestAnExpiredAcceptedListAuthorizesNothingAndStaysTheFloor(t *testing.T) {
	f := newListFixture(t)
	now := f.fleet.clock.Unix()
	// An older list that outlives the accepted one: issued earlier, valid
	// for 15 days.
	older := listDocument(now-10, now-10+maxListLifetimeSeconds, f.self)
	olderBundle := f.fleet.signer.sign(gcpWorkflow, older, now-10)
	// The accepted list is valid for one hour.
	accepted := listDocument(now, now+3600, f.self)
	acceptedBundle := f.fleet.signer.sign(gcpWorkflow, accepted, now)
	if adopted, err := f.offer(accepted, acceptedBundle); !adopted || err != nil {
		t.Fatalf("first list: %v %v", adopted, err)
	}

	f.fleet.clock.Set(now + 3599)
	if _, _, err := f.lists.Accepted(); err != nil {
		t.Fatalf("one second before expires_at: %v", err)
	}
	f.fleet.clock.Set(now + 3600)
	list, bundle, err := f.lists.Accepted()
	if RefusalReason(err) != ReasonListExpired || list != nil || bundle != nil {
		t.Fatalf("at expires_at: list=%v err=%v, want nothing and list_expired", list, err)
	}

	// The expired list is still the floor: the older list, though unexpired,
	// does not come back.
	adopted, err := f.offer(older, olderBundle)
	if adopted || RefusalReason(err) != ReasonListStale {
		t.Fatalf("an older, unexpired list after the accepted one expired: adopted=%v err=%v, want list_stale", adopted, err)
	}
	if _, _, err := f.lists.Accepted(); RefusalReason(err) != ReasonListExpired {
		t.Fatalf("the instance went back to an older list")
	}
	// Offered again, the expired list is refused as expired.
	if adopted, err := f.offer(accepted, acceptedBundle); adopted || RefusalReason(err) != ReasonListExpired {
		t.Fatalf("the expired list offered again: adopted=%v err=%v, want list_expired", adopted, err)
	}
	// A newer list ends the wait; it need not name this instance.
	newer, newerBundle := f.signedAt(now+3600, testDigest("other"))
	if adopted, err := f.offer(newer, newerBundle); !adopted || err != nil {
		t.Fatalf("a newer list: adopted=%v err=%v", adopted, err)
	}
	if _, _, err := f.lists.Accepted(); err != nil {
		t.Fatalf("Accepted after a newer list: %v", err)
	}
}

func TestAClockThatStepsBackDoesNotReviveAList(t *testing.T) {
	f := newListFixture(t)
	now := f.fleet.clock.Unix()
	document := listDocument(now, now+3600, f.self)
	bundle := f.fleet.signer.sign(gcpWorkflow, document, now)
	if adopted, err := f.offer(document, bundle); !adopted || err != nil {
		t.Fatalf("first list: %v %v", adopted, err)
	}
	f.fleet.clock.Set(now + 3600)
	if _, _, err := f.lists.Accepted(); RefusalReason(err) != ReasonListExpired {
		t.Fatalf("at expires_at: err = %v, want list_expired", err)
	}
	// The platform clock steps back an hour.
	f.fleet.clock.Set(now)
	if _, _, err := f.lists.Accepted(); RefusalReason(err) != ReasonListExpired {
		t.Fatalf("after the platform clock stepped back: err = %v, want list_expired", err)
	}
	// Nor does a list that had expired become acceptable again.
	other := newListFixture(t)
	other.fleet.clock.Set(now + 3600)
	if _, _, err := other.lists.Accepted(); RefusalReason(err) != ReasonNoAcceptedList {
		t.Fatal(err)
	}
	other.fleet.clock.Set(now)
	expired := listDocument(now, now+3600, other.self)
	if adopted, err := other.offer(expired, other.fleet.signer.sign(gcpWorkflow, expired, now)); adopted || RefusalReason(err) != ReasonListExpired {
		t.Fatalf("an expired list after the clock stepped back: adopted=%v err=%v, want list_expired", adopted, err)
	}
}

func TestAListAndItsBundleMustFitTheirLimits(t *testing.T) {
	f := newListFixture(t)
	now := f.fleet.clock.Unix()
	document, _ := f.signedAt(now, f.self)

	// A list one byte over 16 KiB, correctly signed, never reaches the
	// verifier.
	padded := append(bytes.Clone(document), bytes.Repeat([]byte(" "), maxListDocumentBytes-len(document)+1)...)
	adopted, err := f.offer(padded, f.fleet.signer.sign(gcpWorkflow, padded, now))
	if adopted || RefusalReason(err) != ReasonTooLarge || f.fleet.signer.callCount() != 0 {
		t.Fatalf("a list over 16 KiB: adopted=%v err=%v verifier calls=%d, want too_large and none", adopted, err, f.fleet.signer.callCount())
	}
	// Nor does a bundle one byte over 64 KiB.
	adopted, err = f.offer(document, make([]byte, maxListBundleBytes+1))
	if adopted || RefusalReason(err) != ReasonTooLarge || f.fleet.signer.callCount() != 0 {
		t.Fatalf("a bundle over 64 KiB: adopted=%v err=%v verifier calls=%d, want too_large and none", adopted, err, f.fleet.signer.callCount())
	}
	// Nor does a list without a bundle.
	adopted, err = f.offer(document, nil)
	if adopted || RefusalReason(err) != ReasonMalformed || f.fleet.signer.callCount() != 0 {
		t.Fatalf("a list without a bundle: adopted=%v err=%v verifier calls=%d, want malformed and none", adopted, err, f.fleet.signer.callCount())
	}
	// A bundle of exactly 64 KiB is handed to the verifier.
	if _, err := f.offer(document, make([]byte, maxListBundleBytes)); RefusalReason(err) != ReasonSignatureInvalid || f.fleet.signer.callCount() != 1 {
		t.Fatalf("a bundle of exactly 64 KiB: err=%v verifier calls=%d", err, f.fleet.signer.callCount())
	}
	// A list of exactly 16 KiB is accepted.
	atLimit := padded[:maxListDocumentBytes]
	if adopted, err := f.offer(atLimit, f.fleet.signer.sign(gcpWorkflow, atLimit, now)); !adopted || err != nil {
		t.Fatalf("a list of exactly 16 KiB: adopted=%v err=%v", adopted, err)
	}
}

// A list and its bundle at their limits fit into a request, with a card at
// its limit and a full have list.
func TestTheLimitsFitInsideEachOther(t *testing.T) {
	fleet := newTestFleet(t)
	a := fleet.start("a", testDigest("a"), "us-central1-a")
	document := listDocument(fleet.clock.Unix(), fleet.clock.Unix()+listLifetime, testDigest("a"))
	document = append(document, bytes.Repeat([]byte(" "), maxListDocumentBytes-len(document))...)
	a.lists.list, _ = ParseCustodyList(document)
	a.lists.bundle = make([]byte, maxListBundleBytes)
	for i := range maxEpochs {
		id := EpochID{byte(i >> 8), byte(i)}
		record := recordAt(fleet.clock.Unix(), 0)
		record.EpochID = id
		a.keyring.epochs[id] = &heldEpoch{record: record}
	}
	token := bytes.Repeat([]byte("a"), maxTokenBytes)
	request, _, err := a.handoff.BuildRequest(token)
	if err != nil {
		t.Fatalf("BuildRequest at every limit: %v", err)
	}
	if len(request) > maxRequestBytes {
		t.Fatalf("a request at every limit is %d bytes, over %d", len(request), maxRequestBytes)
	}
	t.Logf("a request at every limit is %d bytes of %d", len(request), maxRequestBytes)
	if _, err := decodeRequest(request); err != nil {
		t.Fatalf("a request at every limit does not parse: %v", err)
	}

	// And a response with a full keyring, the same list and a token at its
	// limit fits the response limit.
	holder := fleet.start("h", testDigest("a"), "europe-west4-b")
	holder.lists.list, holder.lists.bundle = a.lists.list, a.lists.bundle
	for range maxEpochs {
		holder.mustCreate()
	}
	asker := fleet.start("r", testDigest("a"), "asia-northeast1-c")
	asker.lists.list, asker.lists.bundle = a.lists.list, a.lists.bundle
	request, _ = asker.mustRequest()
	response, _, err := holder.handoff.Answer(t.Context(), request, token)
	if err != nil {
		t.Fatalf("Answer at every limit: %v", err)
	}
	if len(response) > maxResponseBytes {
		t.Fatalf("a response at every limit is %d bytes, over %d", len(response), maxResponseBytes)
	}
	t.Logf("a response at every limit is %d bytes of %d", len(response), maxResponseBytes)
}

func TestCustodyListNamesOnly(t *testing.T) {
	a := testDigest("a")
	b := testDigest("b")
	c := testDigest("c")

	cases := []struct {
		name    string
		digests []string
		query   string
		want    bool
	}{
		{
			name:    "one image matching the digest",
			digests: []string{a},
			query:   a,
			want:    true,
		},
		{
			name:    "one image of another digest",
			digests: []string{b},
			query:   a,
			want:    false,
		},
		{
			name:    "two images including the digest",
			digests: []string{a, b},
			query:   a,
			want:    false,
		},
		{
			name:    "two images excluding the digest",
			digests: []string{b, c},
			query:   a,
			want:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			list, err := ParseCustodyList(listDocument(testStart, testStart+listLifetime, tc.digests...))
			if err != nil {
				t.Fatalf("ParseCustodyList: %v", err)
			}
			if got := list.NamesOnly(tc.query); got != tc.want {
				t.Fatalf("NamesOnly(%q) = %v, want %v", tc.query, got, tc.want)
			}
		})
	}

	var nilList *CustodyList
	if nilList.NamesOnly(a) {
		t.Fatalf("nil CustodyList.NamesOnly returned true, want false")
	}
}
