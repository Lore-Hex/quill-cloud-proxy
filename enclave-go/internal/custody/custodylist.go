package custody

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// CustodyList is a parsed custody list: the signed list of image digests
// that may receive a key. It is not the Stage D policy and does not read
// one. A CustodyList is immutable.
type CustodyList struct {
	issuedAt  int64
	expiresAt int64
	digests   []string
	document  []byte
	sum       [sha256.Size]byte
}

// custodyListWire is the custody list's JSON: exactly these five keys.
type custodyListWire struct {
	Schema       string   `json:"schema"`
	Plane        string   `json:"plane"`
	IssuedAt     int64    `json:"issued_at"`
	ExpiresAt    int64    `json:"expires_at"`
	ImageDigests []string `json:"image_digests"`
}

// ParseCustodyList parses a custody list strictly: exactly the five keys of
// tr.custody-accepted/1, plane gcp, issued_at above zero, expires_at after
// issued_at by at most 15 days, and 1 to 64 well-formed image digests,
// sorted and without duplicates. It says nothing about the signature.
func ParseCustodyList(document []byte) (*CustodyList, error) {
	var wire custodyListWire
	if err := decodeStrict(document, maxListDocumentBytes, &wire); err != nil {
		return nil, err
	}
	if wire.Schema != custodyListSchema {
		return nil, errors.New("custody: custody list: unknown schema")
	}
	if wire.Plane != custodyListPlane {
		return nil, errors.New("custody: custody list: unknown plane")
	}
	if wire.IssuedAt <= 0 {
		return nil, errors.New("custody: custody list: issued_at is not positive")
	}
	if wire.ExpiresAt <= wire.IssuedAt {
		return nil, errors.New("custody: custody list: expires_at is not after issued_at")
	}
	if wire.ExpiresAt-wire.IssuedAt > maxListLifetimeSeconds {
		return nil, errors.New("custody: custody list: lifetime is over 15 days")
	}
	if len(wire.ImageDigests) == 0 {
		return nil, errors.New("custody: custody list: no image digest")
	}
	if len(wire.ImageDigests) > maxListDigests {
		return nil, errors.New("custody: custody list: more than 64 image digests")
	}
	for i, digest := range wire.ImageDigests {
		if !validDigest(digest) {
			return nil, errors.New("custody: custody list: ill-formed image digest")
		}
		if i > 0 && wire.ImageDigests[i-1] > digest {
			return nil, errors.New("custody: custody list: image digests are not sorted")
		}
		if i > 0 && wire.ImageDigests[i-1] == digest {
			return nil, errors.New("custody: custody list: an image digest appears twice")
		}
	}
	return &CustodyList{
		issuedAt:  wire.IssuedAt,
		expiresAt: wire.ExpiresAt,
		digests:   wire.ImageDigests,
		document:  bytes.Clone(document),
		sum:       sha256.Sum256(document),
	}, nil
}

// IssuedAt returns the list's issue time in Unix seconds. Lists are ordered
// by it; there is no other sequence number.
func (l *CustodyList) IssuedAt() int64 { return l.issuedAt }

// ExpiresAt returns the time, in Unix seconds, from which the list
// authorizes nothing.
func (l *CustodyList) ExpiresAt() int64 { return l.expiresAt }

// Contains reports whether the list names digest.
func (l *CustodyList) Contains(digest string) bool {
	_, found := slices.BinarySearch(l.digests, digest)
	return found
}

// NamesOnly reports whether the list names digest and no other image.
func (l *CustodyList) NamesOnly(digest string) bool {
	return l != nil && len(l.digests) == 1 && l.digests[0] == digest
}

// Digests returns a copy of the image digests, sorted.
func (l *CustodyList) Digests() []string { return slices.Clone(l.digests) }

// Document returns a copy of the list's exact bytes.
func (l *CustodyList) Document() []byte { return bytes.Clone(l.document) }

// SHA256 returns the SHA-256 of the list's exact bytes.
func (l *CustodyList) SHA256() [sha256.Size]byte { return l.sum }

// ListVerifier checks a custody list's signature. It verifies the bundle
// over the exact bytes of document, for the publish workflow's identity, and
// returns the transparency log's signed integrated time of that signature.
// It judges nothing else: parsing and acceptance are this package's.
type ListVerifier interface {
	VerifyCustodyList(ctx context.Context, document, bundle []byte) (integrated time.Time, err error)
}

// ListState is the one custody list an instance has accepted. It never goes
// back to an older list. It is made by NewListState and is safe for
// concurrent use.
//
// ListState owns the custody lock (mu), which serializes list acceptance,
// epoch creation, export, import, request building and document building so
// that each runs as one step at one reading of the clock. Lock order across
// the package is always: custody lock first, then the keyring's own lock
// (Keyring.mu). Nothing takes the custody lock while holding Keyring.mu.
// The one outside thing read under the custody lock is the clock the caller
// supplied (one reading per step), which must behave as a clock and must
// not call back into this package; the randomness source, the verifiers,
// RefreshList, HPKE sealing or opening, and signing never run under it.
type ListState struct {
	accepted atomic.Bool // historical progress, readable without the custody lock

	self     string
	verifier ListVerifier
	// clock is the one clock of this instance's custody state. The keyring
	// and the hand-off made with this list state read it too.
	clock *steadyClock
	now   func() time.Time

	mu     sync.Mutex // the custody lock
	list   *CustodyList
	bundle []byte
}

// HasAccepted reports whether any list has ever been accepted, including one
// carried by a peer. It is only a progress observation, not authorization, and
// performs one atomic load without a lock or clock reading.
func (s *ListState) HasAccepted() bool { return s.accepted.Load() }

// lockCustody takes the custody lock. Callers that also take Keyring.mu must
// take the custody lock first.
func (s *ListState) lockCustody() { s.mu.Lock() }

// unlockCustody releases the custody lock.
func (s *ListState) unlockCustody() { s.mu.Unlock() }

// NewListState returns a state with no accepted list. selfDigest is this
// instance's own image digest, which the first list it accepts must name.
// now is the platform clock. The state makes the instance's one custody
// clock over it, which never goes back.
func NewListState(selfDigest string, verifier ListVerifier, now func() time.Time) (*ListState, error) {
	if !validDigest(selfDigest) {
		return nil, errors.New("custody: list state needs this instance's image digest")
	}
	if verifier == nil || now == nil {
		return nil, errors.New("custody: list state needs a list verifier and a clock")
	}
	clock := &steadyClock{}
	return &ListState{self: selfDigest, verifier: verifier, clock: clock, now: clock.over(now)}, nil
}

// listRelation says how an offered list relates to the accepted one.
type listRelation int

const (
	// listFirst: no list has been accepted yet.
	listFirst listRelation = iota
	// listOlder: its issued_at is below the accepted list's.
	listOlder
	// listSame: same issued_at, same bytes.
	listSame
	// listConflicting: same issued_at, different bytes.
	listConflicting
	// listNewer: its issued_at is above the accepted list's.
	listNewer
)

// Offer considers a list for acceptance. Where the list came from does not
// matter; only its signature does. It reports whether the list became the
// accepted one. A list identical to the accepted one changes nothing and is
// no error; every other list that is not adopted is refused with a *Refusal:
//
//   - too_large: the list is over 16 KiB or its bundle over 64 KiB, so an
//     instance never accepts a list it could not put into a request;
//   - malformed: there is no bundle;
//   - signature_invalid: the verifier refused it, checked before anything
//     else is read;
//   - malformed: it does not parse strictly;
//   - issued_ahead_of_log: issued_at is more than five minutes ahead of the
//     log's integrated time of its own signature;
//   - list_not_yet_valid: issued_at is more than five minutes ahead of this
//     instance's clock;
//   - list_expired: expires_at has passed;
//   - self_not_listed: no list is accepted yet and this one does not name
//     this instance's own digest;
//   - list_stale: issued_at is below the accepted list's;
//   - list_conflict: issued_at equals the accepted list's and the bytes
//     differ, which the caller logs.
func (s *ListState) Offer(ctx context.Context, document, bundle []byte) (adopted bool, err error) {
	verified, err := s.verifyList(ctx, document, bundle)
	if err != nil {
		return false, err
	}
	s.lockCustody()
	defer s.unlockCustody()
	verdict, err := s.commitListLocked(verified, s.now().Unix())
	return verdict.adopted, err
}

// verifiedList is a custody list whose signature has verified and whose
// bytes have parsed strictly, ready to be judged under the custody lock.
type verifiedList struct {
	list       *CustodyList
	bundle     []byte
	integrated time.Time
}

// listVerdict is what committing a verified list came to.
type listVerdict struct {
	// relation is how the list related to the accepted one when it was
	// judged.
	relation listRelation
	// adopted reports that the list became the accepted one.
	adopted bool
}

// verifyList checks size limits, verifies the list's signature and parses it
// strictly. It runs outside the custody lock.
func (s *ListState) verifyList(ctx context.Context, document, bundle []byte) (verifiedList, error) {
	if len(document) > maxListDocumentBytes {
		return verifiedList{}, refuse(ReasonTooLarge)
	}
	if len(bundle) > maxListBundleBytes {
		return verifiedList{}, refuse(ReasonTooLarge)
	}
	if len(bundle) == 0 {
		return verifiedList{}, refuseOwn(ReasonMalformed, errors.New("custody: custody list: no bundle"))
	}
	integrated, err := s.verifier.VerifyCustodyList(ctx, document, bundle)
	if err != nil {
		return verifiedList{}, refuseForeign(ReasonSignatureInvalid, err)
	}
	list, err := ParseCustodyList(document)
	if err != nil {
		return verifiedList{}, refuseOwn(ReasonMalformed, err)
	}
	return verifiedList{list: list, bundle: bytes.Clone(bundle), integrated: integrated}, nil
}

// commitListLocked judges a verified list against the currently accepted one
// at now and adopts it if the acceptance rules allow. The caller holds the
// custody lock.
func (s *ListState) commitListLocked(verified verifiedList, now int64) (listVerdict, error) {
	var verdict listVerdict
	var err error
	verdict.relation = s.relationLocked(verified.list)
	switch {
	case verified.list.issuedAt > verified.integrated.Unix()+clockSkewSeconds:
		err = refuse(ReasonIssuedAheadOfLog)
	case verified.list.issuedAt > now+clockSkewSeconds:
		err = refuse(ReasonListNotYetValid)
	case now >= verified.list.expiresAt:
		err = refuse(ReasonListExpired)
	case verdict.relation == listFirst && !verified.list.Contains(s.self):
		err = refuse(ReasonSelfNotListed)
	case verdict.relation == listOlder:
		err = refuse(ReasonListStale)
	case verdict.relation == listConflicting:
		err = refuse(ReasonListConflict)
	case verdict.relation == listSame:
		// The accepted list, offered again: nothing changes.
	default:
		// A first list that names this instance, or a newer list.
		s.list = verified.list
		s.bundle = bytes.Clone(verified.bundle)
		s.accepted.Store(true)
		verdict.adopted = true
	}
	return verdict, err
}

// relationLocked compares an offered list with the accepted one. The
// accepted list stays the floor after it has expired: an instance waits for
// a newer list and never returns to an older one.
func (s *ListState) relationLocked(list *CustodyList) listRelation {
	switch {
	case s.list == nil:
		return listFirst
	case list.issuedAt > s.list.issuedAt:
		return listNewer
	case list.issuedAt < s.list.issuedAt:
		return listOlder
	case bytes.Equal(list.document, s.list.document):
		return listSame
	default:
		return listConflicting
	}
}

// Accepted returns the accepted list and its bundle while the list
// authorizes something. Otherwise the error is a *Refusal: no_accepted_list
// when no list has been accepted, list_expired when the accepted list has
// passed expires_at. An expired list is not returned: it authorizes nothing.
func (s *ListState) Accepted() (list *CustodyList, bundle []byte, err error) {
	s.lockCustody()
	defer s.unlockCustody()
	return s.acceptedWithBundleLocked(s.now().Unix())
}

// acceptedLocked returns the accepted list if it exists and is unexpired at
// now. The caller holds the custody lock.
func (s *ListState) acceptedLocked(now int64) (*CustodyList, error) {
	if s.list == nil {
		return nil, refuse(ReasonNoAcceptedList)
	}
	if now >= s.list.expiresAt {
		return nil, refuse(ReasonListExpired)
	}
	return s.list, nil
}

// acceptedWithBundleLocked returns the accepted list and a copy of its
// bundle if it exists and is unexpired at now. The caller holds the custody
// lock.
func (s *ListState) acceptedWithBundleLocked(now int64) (*CustodyList, []byte, error) {
	list, err := s.acceptedLocked(now)
	if err != nil {
		return nil, nil, err
	}
	return list, bytes.Clone(s.bundle), nil
}

// latestLocked returns the accepted list whether or not it has expired, or
// nil. The caller holds the custody lock.
func (s *ListState) latestLocked() *CustodyList {
	return s.list
}

// latest returns the accepted list whether or not it has expired, or nil.
// It is for saying which list an instance has accepted, never for deciding
// what that list allows: Accepted does that.
func (s *ListState) latest() *CustodyList {
	s.lockCustody()
	defer s.unlockCustody()
	return s.latestLocked()
}
