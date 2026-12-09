package custody

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"sync"
)

// seedPlaceholder is all that formatting a Seed ever shows.
const seedPlaceholder = "custody.Seed(hidden)"

var (
	errSeedGone     = errors.New("custody: the seed is destroyed")
	errSeedEncoding = errors.New("custody: a seed cannot be encoded")
	errSeedSize     = errors.New("custody: a seed must be 32 bytes")
)

// Seed is the secret of one epoch. It is opaque: no method returns its
// bytes, every fmt verb prints a fixed placeholder, and encoding/json and
// the text and binary marshalers return an error. Seed deliberately does
// not implement slog.LogValuer so that this package does not import
// log/slog; logging a Seed through log/slog hits MarshalText or
// MarshalJSON (printing an !ERROR:... value) or, inside a composite value
// on a text handler, fmt formatting (printing the placeholder or only the
// closure address for an unexported field), never the seed bytes.
//
// A Seed is a handle. Copies share the same bytes, so destroying one copy
// destroys them all, and a destroyed seed derives and serializes nothing.
//
// Only these functions touch the bytes: newSeed and importSeed write them,
// extract feeds them to HKDF, equal compares them in constant time, destroy
// zeroes them, and encodeBundle, the hand-off's bundle encoder, is the one
// place that serializes them. A source test pins that list and
// encodeBundle's single caller.
type Seed struct {
	// box reaches the bytes. It is a function on purpose: the bytes sit in
	// its closure, where no printer and no encoder can walk. A plain pointer
	// would not do: when a verb does not fit a pointer, as %s does not, fmt
	// follows the pointer and prints what it finds, also for a pointer in an
	// unexported field of some other struct.
	box func() *seedBox
}

// seedBox is the state of a seed, reached only through Seed.box.
type seedBox struct {
	mu       sync.Mutex
	material [seedSize]byte
	gone     bool
}

// boxed makes the handle of a box.
func boxed(box *seedBox) Seed {
	return Seed{box: func() *seedBox { return box }}
}

// newSeed reads a fresh seed from random. If reading fails after writing
// some bytes, it clears the seed array before returning the error.
func newSeed(random io.Reader) (Seed, error) {
	box := &seedBox{}
	if _, err := io.ReadFull(random, box.material[:]); err != nil {
		clear(box.material[:])
		box.gone = true
		return Seed{}, fmt.Errorf("custody: read seed randomness: %w", err)
	}
	return boxed(box), nil
}

// importSeed copies a seed that arrived in a bundle. The caller zeroes raw.
func importSeed(raw []byte) (Seed, error) {
	if len(raw) != seedSize {
		return Seed{}, errSeedSize
	}
	box := &seedBox{}
	copy(box.material[:], raw)
	return boxed(box), nil
}

// extract returns HKDF-Extract(SHA-256, ikm = seed, salt = salt).
func (s Seed) extract(salt []byte) ([]byte, error) {
	if s.box == nil {
		return nil, errSeedGone
	}
	box := s.box()
	box.mu.Lock()
	defer box.mu.Unlock()
	if box.gone {
		return nil, errSeedGone
	}
	return hkdf.Extract(sha256.New, box.material[:], salt)
}

// equal compares two seeds in constant time. A destroyed seed equals nothing.
func (s Seed) equal(other Seed) bool {
	if s.box == nil || other.box == nil {
		return false
	}
	ours, theirs := s.box(), other.box()
	if ours == theirs {
		ours.mu.Lock()
		defer ours.mu.Unlock()
		return !ours.gone
	}
	// Copy one side under its own lock, so that two locks are never held
	// together.
	var copied [seedSize]byte
	defer clear(copied[:])
	theirs.mu.Lock()
	theirsGone := theirs.gone
	copied = theirs.material
	theirs.mu.Unlock()

	ours.mu.Lock()
	defer ours.mu.Unlock()
	if theirsGone || ours.gone {
		return false
	}
	return subtle.ConstantTimeCompare(ours.material[:], copied[:]) == 1
}

// destroy zeroes the seed. Every copy of the handle is destroyed with it.
func (s Seed) destroy() {
	if s.box == nil {
		return
	}
	box := s.box()
	box.mu.Lock()
	defer box.mu.Unlock()
	clear(box.material[:])
	box.gone = true
}

// Format implements fmt.Formatter: every verb prints the placeholder.
func (Seed) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, seedPlaceholder)
}

// Format implements fmt.Formatter for the state too, for a print that is
// handed it directly.
func (*seedBox) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, seedPlaceholder)
}

// String returns the placeholder.
func (Seed) String() string { return seedPlaceholder }

// GoString returns the placeholder.
func (Seed) GoString() string { return seedPlaceholder }

// MarshalJSON refuses: a seed is never JSON-encoded.
func (Seed) MarshalJSON() ([]byte, error) { return nil, errSeedEncoding }

// MarshalText refuses: a seed is never text-encoded.
func (Seed) MarshalText() ([]byte, error) { return nil, errSeedEncoding }

// MarshalBinary refuses: a seed is never binary-encoded.
func (Seed) MarshalBinary() ([]byte, error) { return nil, errSeedEncoding }
