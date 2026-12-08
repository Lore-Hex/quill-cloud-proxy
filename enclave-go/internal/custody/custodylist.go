package custody

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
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
type ListState struct {
	self     string
	verifier ListVerifier
	// clock is the one clock of this instance's custody state. The keyring
	// and the hand-off made with this list state read it too.
	clock *steadyClock
	now   func() time.Time

	mu     sync.Mutex
	list   *CustodyList
	bundle []byte
}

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
	// listUnjudged: the list did not verify or did not parse.
	listUnjudged listRelation = iota
	// listFirst: no list has been accepted yet.
	listFirst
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
	verdict, err := s.consider(ctx, document, bundle)
	return verdict.adopted, err
}

// listVerdict is what considering a list came to.
type listVerdict struct {
	// relation is how the list related to the accepted one when it was
	// judged.
	relation listRelation
	// adopted reports that the list became the accepted one.
	adopted bool
	// usable reports that, at the moment of judging and after it, the
	// accepted list is unexpired.
	usable bool
}

// consider verifies, parses and judges one list, at one moment and under one
// lock. Besides Offer's results it reports how the list related to the
// accepted one and whether the accepted list is usable afterwards, which the
// hand-off's accept path needs.
func (s *ListState) consider(ctx context.Context, document, bundle []byte) (listVerdict, error) {
	verdict := listVerdict{relation: listUnjudged}
	if len(document) > maxListDocumentBytes {
		return verdict, refuse(ReasonTooLarge)
	}
	if len(bundle) > maxListBundleBytes {
		return verdict, refuse(ReasonTooLarge)
	}
	if len(bundle) == 0 {
		return verdict, refuseOwn(ReasonMalformed, errors.New("custody: custody list: no bundle"))
	}
	integrated, err := s.verifier.VerifyCustodyList(ctx, document, bundle)
	if err != nil {
		return verdict, refuseForeign(ReasonSignatureInvalid, err)
	}
	list, err := ParseCustodyList(document)
	if err != nil {
		return verdict, refuseOwn(ReasonMalformed, err)
	}

	// The clock is read under the lock, so that lists are judged in the
	// order of the times they are judged at.
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().Unix()
	verdict.relation = s.relationLocked(list)
	switch {
	case list.issuedAt > integrated.Unix()+clockSkewSeconds:
		err = refuse(ReasonIssuedAheadOfLog)
	case list.issuedAt > now+clockSkewSeconds:
		err = refuse(ReasonListNotYetValid)
	case now >= list.expiresAt:
		err = refuse(ReasonListExpired)
	case verdict.relation == listFirst && !list.Contains(s.self):
		err = refuse(ReasonSelfNotListed)
	case verdict.relation == listOlder:
		err = refuse(ReasonListStale)
	case verdict.relation == listConflicting:
		err = refuse(ReasonListConflict)
	case verdict.relation == listSame:
		// The accepted list, offered again: nothing changes.
	default:
		// A first list that names this instance, or a newer list.
		s.list = list
		s.bundle = bytes.Clone(bundle)
		verdict.adopted = true
	}
	verdict.usable = s.list != nil && now < s.list.expiresAt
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
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().Unix()
	if s.list == nil {
		return nil, nil, refuse(ReasonNoAcceptedList)
	}
	if now >= s.list.expiresAt {
		return nil, nil, refuse(ReasonListExpired)
	}
	return s.list, bytes.Clone(s.bundle), nil
}

// latest returns the accepted list whether or not it has expired, or nil.
// It is for saying which list an instance has accepted, never for deciding
// what that list allows: Accepted does that.
func (s *ListState) latest() *CustodyList {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.list
}
