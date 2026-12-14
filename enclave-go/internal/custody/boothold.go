package custody

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Boot-hold interlock (docs/design/sealed-batches.md, "Operations", "Future
// boot rules for per-action interlock").
//
// A protected keyring constructed with NewKeyringWithBootHold starts with
// epoch creation and first advertisement held, even before manager startup or
// any operator drain read. Serving already-advertised epochs, imports,
// hand-off, wrapping, signing, possession proofs and expiry continue unchanged.
//
// Clearance requires a short-lived (<= 120 seconds), domain-separated Ed25519
// permit verified against the pinned independent authority, bound to the
// trusted release context (generation, reservation digest and independently
// reconciled prior-actions digest), this instance's verified identity claims
// and pinned boot id, an exact nonempty sorted set of live held epochs, and a
// fresh locally generated single-use 32-byte challenge. Operator drain
// (SetDraining) retains an unconditional veto, including unknown before first
// read, and immediately consumes any active grant and pending challenge.

const (
	// MaxBootHoldPermitWindow is the strict upper bound on both a boot-hold
	// clearance permit window (expires_at - not_before) and a local challenge.
	MaxBootHoldPermitWindow = maxBootHoldPermitDuration

	// LabelBootHoldPermit is the Appendix A domain-separation label signed by
	// the pinned independent Ed25519 authority.
	LabelBootHoldPermit = labelBootHoldPermit

	// LabelBootHoldChallenge is the Appendix A domain-separation label hashed
	// to derive a locally generated single-use boot-hold challenge nonce.
	LabelBootHoldChallenge = labelBootHoldChallenge
)

var (
	// ErrBootHoldNotConfigured is returned when a boot-hold operation is
	// called on a keyring constructed without boot hold.
	ErrBootHoldNotConfigured = errors.New("custody: keyring was not constructed with boot hold")

	// ErrBootHoldContextRegression is returned when a trusted context refresh
	// does not strictly advance the release generation.
	ErrBootHoldContextRegression = errors.New("custody: boot hold context generation must advance")

	errBootHoldAuthority     = errors.New("custody: boot hold authority must be a non-zero 32-byte Ed25519 public key")
	errBootHoldContext       = errors.New("custody: boot hold context needs a positive generation and non-zero digests")
	errBootHoldInstanceID    = errors.New("custody: boot hold instance id must be a canonical non-zero decimal uint64")
	errBootHoldZone          = errors.New("custody: boot hold zone is ill-formed")
	errBootHoldBootID        = errors.New("custody: boot hold boot id must be non-zero")
	errBootHoldHashText      = errors.New("custody: a SHA-256 or challenge value must be 64 lowercase hex digits")
	errBootHoldSpelling      = errors.New("custody: a boot hold permit is not in its one spelling")
	errBootHoldVersion       = errors.New("custody: boot hold permit: unknown version")
	errBootHoldWindow        = errors.New("custody: boot hold permit: validity window must be 1 to 120 seconds")
	errBootHoldEpochs        = errors.New("custody: boot hold permit: required_epochs must hold 1 to 256 sorted unique ids")
	errBootHoldSignatureSize = errors.New("custody: boot hold permit: the signature is not 64 bytes")
	errBootHoldZeroRandom    = errors.New("custody: boot hold randomness source returned all zeros")
	errBootHoldChallengeSeq  = errors.New("custody: boot hold challenge sequence exhausted")
)

// BootHoldAuthority pins the externally supplied independent Ed25519 public
// key that verifies boot-hold clearance permits. It holds an immutable value
// copy of the 32-byte public key and never holds private key material or an
// arbitrary callback.
type BootHoldAuthority struct {
	key [ed25519.PublicKeySize]byte
	set bool
}

// NewBootHoldAuthority validates and copies an externally supplied 32-byte
// Ed25519 public key. Mutating the caller's slice afterwards has no effect.
func NewBootHoldAuthority(publicKey ed25519.PublicKey) (BootHoldAuthority, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return BootHoldAuthority{}, errBootHoldAuthority
	}
	var out BootHoldAuthority
	copy(out.key[:], publicKey)
	if isZeroHash32(out.key) {
		return BootHoldAuthority{}, errBootHoldAuthority
	}
	out.set = true
	return out, nil
}

// Valid reports whether the authority holds a validated non-zero Ed25519
// public key.
func (a BootHoldAuthority) Valid() bool {
	return a.set && !isZeroHash32(a.key)
}

// PublicKey returns a fresh copy of the pinned 32-byte Ed25519 public key, or
// nil when unset.
func (a BootHoldAuthority) PublicKey() ed25519.PublicKey {
	if !a.Valid() {
		return nil
	}
	return bytes.Clone(a.key[:])
}

// BootHoldContext is the trusted immutable release context that a boot-hold
// clearance permit must bind. It is supplied at construction or updated via
// UpdateBootHoldContext with a strictly increasing generation, and is never
// learned from a permit.
type BootHoldContext struct {
	generation         int64
	reservationDigest  [sha256.Size]byte
	priorActionsDigest [sha256.Size]byte
	set                bool
}

// NewBootHoldContext validates and constructs an immutable BootHoldContext.
// generation must be in [1, 2^53], and both SHA-256 digests must be non-zero.
func NewBootHoldContext(generation int64, reservationDigest, priorActionsDigest [sha256.Size]byte) (BootHoldContext, error) {
	if generation < 1 || generation > maxInteger || isZeroHash32(reservationDigest) || isZeroHash32(priorActionsDigest) {
		return BootHoldContext{}, errBootHoldContext
	}
	return BootHoldContext{
		generation:         generation,
		reservationDigest:  reservationDigest,
		priorActionsDigest: priorActionsDigest,
		set:                true,
	}, nil
}

// Valid reports whether the context holds a validated generation and non-zero
// digests.
func (c BootHoldContext) Valid() bool {
	return c.set && c.generation >= 1 && c.generation <= maxInteger &&
		!isZeroHash32(c.reservationDigest) && !isZeroHash32(c.priorActionsDigest)
}

// Generation returns the trusted release generation.
func (c BootHoldContext) Generation() int64 { return c.generation }

// ReservationDigest returns a copy of the trusted reservation SHA-256 digest.
func (c BootHoldContext) ReservationDigest() [sha256.Size]byte { return c.reservationDigest }

// PriorActionsDigest returns a copy of the independently reconciled
// prior-actions SHA-256 digest.
func (c BootHoldContext) PriorActionsDigest() [sha256.Size]byte { return c.priorActionsDigest }

// CheckBootHoldContextAdvance checks that next is valid and strictly advances
// generation beyond current, preventing context regression.
func CheckBootHoldContextAdvance(current, next BootHoldContext) error {
	if !current.Valid() || !next.Valid() {
		return errBootHoldContext
	}
	if next.generation <= current.generation {
		return refuseOwn(ReasonBootHoldContextMismatch, ErrBootHoldContextRegression)
	}
	return nil
}

// BootHoldOptions configures the protected boot-hold interlock for
// NewKeyringWithBootHold. Every field except SteadyNow is required.
type BootHoldOptions struct {
	// Authority is the pinned independent Ed25519 public key.
	Authority BootHoldAuthority
	// Context is the initial trusted immutable release context.
	Context BootHoldContext
	// SelfInstanceID is this instance's verified local VM instance id.
	SelfInstanceID string
	// BootID is this process's pinned non-zero boot id.
	BootID BootID
	// SteadyNow, if set, returns a time reading whose monotonic component
	// tracks steady elapsed time independently of wall-clock rollbacks (for
	// example time.Now). When nil, time.Now is used directly, never
	// KeyringOptions.Now.
	SteadyNow func() time.Time
}

// BootHoldChallenge is a locally generated single-use random 32-byte challenge
// bound to the keyring's current trusted context and identity. Its 32-byte
// Nonce matches BuildPossessionAnswer so an external issuer can request a
// fresh possession proof with the exact same nonce.
type BootHoldChallenge struct {
	Nonce      [possessionNonceSize]byte
	Generation int64
	BootID     BootID
	IssuedAt   int64
	ExpiresAt  int64
}

// BootHoldPermit is a parsed, validated boot-hold clearance decision.
type BootHoldPermit struct {
	Generation         int64
	ReservationDigest  [sha256.Size]byte
	PriorActionsDigest [sha256.Size]byte
	InstanceID         string
	Zone               string
	ImageDigest        string
	BootID             BootID
	Challenge          [possessionNonceSize]byte
	RequiredEpochs     []EpochID
	NotBefore          int64
	ExpiresAt          int64
}

// steadyElapsed tracks strictly nondecreasing elapsed duration using the
// monotonic component of readings returned by base (when present), so a frozen
// or rolled-back wall clock cannot stall or reverse lease expiry.
type steadyElapsed struct {
	mu      sync.Mutex
	started bool
	last    time.Time
	elapsed time.Duration
}

// read samples base outside its mutex for panic safety, then advances elapsed
// monotonically whenever sample progresses past last.
func (s *steadyElapsed) read(base func() time.Time) time.Duration {
	sample := base()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started {
		s.started = true
		s.last = sample
		return 0
	}
	if delta := sample.Sub(s.last); delta > 0 {
		if math.MaxInt64-s.elapsed < delta {
			s.elapsed = math.MaxInt64
		} else {
			s.elapsed += delta
		}
		s.last = sample
	}
	return s.elapsed
}

// addDurationClamped returns base + d for non-negative d, saturating at
// math.MaxInt64 instead of overflowing.
func addDurationClamped(base, d time.Duration) time.Duration {
	if d <= 0 {
		return base
	}
	if math.MaxInt64-base < d {
		return math.MaxInt64
	}
	return base + d
}

// bootHoldState holds the protected interlock state on a Keyring. Immutable
// identity and authority fields are set once at construction; mutable fields
// are guarded by Keyring.mu.
type bootHoldState struct {
	authority      BootHoldAuthority
	selfInstanceID string
	selfZone       string
	selfDigest     string
	bootID         BootID

	steadyBase func() time.Time
	steady     steadyElapsed

	// Mutable state guarded by Keyring.mu.
	operatorDrainKnown bool
	context            BootHoldContext
	revokedGen         int64
	challengeSeq       int64
	pendingChallenge   *bootHoldChallenge
	grant              *bootHoldGrant
}

func (h *bootHoldState) readSteady() time.Duration {
	return h.steady.read(h.steadyBase)
}

type bootHoldChallenge struct {
	nonce         [possessionNonceSize]byte
	contextGen    int64
	issuedWall    time.Time
	issuedUnix    int64
	expiresUnix   int64
	issuedSteady  time.Duration
	expiresSteady time.Duration
}

type bootHoldGrant struct {
	contextGen         int64
	reservationDigest  [sha256.Size]byte
	priorActionsDigest [sha256.Size]byte
	requiredEpochs     []EpochID
	notBeforeWall      int64
	expiresWall        int64
	expiresSteady      time.Duration
}

// hash32Hex encodes 32 raw bytes as exactly 64 lowercase hex digits in JSON.
type hash32Hex [sha256.Size]byte

func (h hash32Hex) MarshalJSON() ([]byte, error) {
	out := make([]byte, 0, 2+hex.EncodedLen(len(h)))
	out = append(out, '"')
	out = hex.AppendEncode(out, h[:])
	return append(out, '"'), nil
}

func (h *hash32Hex) UnmarshalJSON(data []byte) error {
	var raw [sha256.Size]byte
	if len(data) != 2+hex.EncodedLen(len(raw)) || data[0] != '"' || data[len(data)-1] != '"' ||
		parseHex(raw[:], data[1:len(data)-1]) != nil {
		return errBootHoldHashText
	}
	*h = hash32Hex(raw)
	return nil
}

// bootHoldPermitWire is the one canonical JSON wire spelling of a boot-hold
// clearance permit:
//
//	{"v":1,"generation":<1..2^53>,"reservation_sha256":"<64 hex>",
//	 "prior_actions_sha256":"<64 hex>","instance_id":"..","zone":"..",
//	 "image_digest":"sha256:<64 hex>","boot_id":"<32 hex>",
//	 "challenge":"<64 hex>","required_epochs":["<32 hex>",...],
//	 "not_before":<unix>,"expires_at":<unix>,"sig":"<base64 of 64 bytes>"}
type bootHoldPermitWire struct {
	V                  int64     `json:"v"`
	Generation         int64     `json:"generation"`
	ReservationSHA256  hash32Hex `json:"reservation_sha256"`
	PriorActionsSHA256 hash32Hex `json:"prior_actions_sha256"`
	InstanceID         string    `json:"instance_id"`
	Zone               string    `json:"zone"`
	ImageDigest        string    `json:"image_digest"`
	BootID             BootID    `json:"boot_id"`
	Challenge          hash32Hex `json:"challenge"`
	RequiredEpochs     []EpochID `json:"required_epochs"`
	NotBefore          int64     `json:"not_before"`
	ExpiresAt          int64     `json:"expires_at"`
	Sig                b64       `json:"sig"`
}

// isZeroHash32 reports whether all 32 bytes are zero.
func isZeroHash32(sum [sha256.Size]byte) bool {
	var zero [sha256.Size]byte
	return subtle.ConstantTimeCompare(sum[:], zero[:]) == 1
}

// validInstanceID reports whether id is a canonical non-zero decimal uint64
// GCP VM instance identifier (digits 0-9, no leading zero, 1..math.MaxUint64).
func validInstanceID(id string) bool {
	if len(id) == 0 || len(id) > maxInstanceIDLength {
		return false
	}
	if id[0] < '1' || id[0] > '9' {
		return false
	}
	for i := 1; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	v, err := strconv.ParseUint(id, 10, 64)
	return err == nil && v > 0
}

// validateBootHoldPermitFields checks every static bound on a permit's fields.
func validateBootHoldPermitFields(p BootHoldPermit) error {
	if p.Generation < 1 || p.Generation > maxInteger ||
		isZeroHash32(p.ReservationDigest) || isZeroHash32(p.PriorActionsDigest) {
		return errBootHoldContext
	}
	if !validInstanceID(p.InstanceID) {
		return errBootHoldInstanceID
	}
	if regionOf(p.Zone) == "" {
		return errBootHoldZone
	}
	if !validDigest(p.ImageDigest) {
		return errors.New("custody: boot hold permit: image_digest is ill-formed")
	}
	if p.BootID == (BootID{}) {
		return errBootHoldBootID
	}
	if len(p.RequiredEpochs) == 0 || len(p.RequiredEpochs) > maxEpochs {
		return errBootHoldEpochs
	}
	for i := 1; i < len(p.RequiredEpochs); i++ {
		if bytes.Compare(p.RequiredEpochs[i-1][:], p.RequiredEpochs[i][:]) >= 0 {
			return errBootHoldEpochs
		}
	}
	if p.NotBefore < 1 || p.NotBefore > maxInteger || p.ExpiresAt <= p.NotBefore || p.ExpiresAt > maxInteger {
		return errBootHoldWindow
	}
	if p.ExpiresAt-p.NotBefore > maxBootHoldPermitSeconds {
		return errBootHoldWindow
	}
	return nil
}

// BootHoldPermitSigningInput validates every field of permit and returns the
// exact domain-separated canonical bytes that the pinned independent Ed25519
// authority signs.
func BootHoldPermitSigningInput(permit BootHoldPermit) ([]byte, error) {
	if err := validateBootHoldPermitFields(permit); err != nil {
		return nil, err
	}
	return bootHoldPermitInput(permit)
}

// EncodeBootHoldPermit validates permit and signature and serializes them into
// the one canonical compact JSON wire spelling. It takes no signing key.
func EncodeBootHoldPermit(permit BootHoldPermit, signature []byte) ([]byte, error) {
	if err := validateBootHoldPermitFields(permit); err != nil {
		return nil, err
	}
	if len(signature) != ed25519.SignatureSize {
		return nil, errBootHoldSignatureSize
	}
	wire := bootHoldPermitWire{
		V:                  bootHoldPermitVersion,
		Generation:         permit.Generation,
		ReservationSHA256:  hash32Hex(permit.ReservationDigest),
		PriorActionsSHA256: hash32Hex(permit.PriorActionsDigest),
		InstanceID:         permit.InstanceID,
		Zone:               permit.Zone,
		ImageDigest:        permit.ImageDigest,
		BootID:             permit.BootID,
		Challenge:          hash32Hex(permit.Challenge),
		RequiredEpochs:     slices.Clone(permit.RequiredEpochs),
		NotBefore:          permit.NotBefore,
		ExpiresAt:          permit.ExpiresAt,
		Sig:                bytes.Clone(signature),
	}
	encoded, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("custody: encode boot hold permit: %w", err)
	}
	if len(encoded) > maxBootHoldPermitBytes {
		return nil, errTooLarge
	}
	return encoded, nil
}

// VerifyBootHoldPermit strictly parses a boot-hold permit in its one wire
// spelling, enforces all structural bounds (including the <= 120 second window
// and nonempty sorted unique required_epochs), and verifies its Ed25519
// signature against authority. It checks neither local time nor keyring state.
func VerifyBootHoldPermit(authority BootHoldAuthority, data []byte) (BootHoldPermit, error) {
	if !authority.Valid() {
		return BootHoldPermit{}, errBootHoldAuthority
	}
	if len(data) > maxBootHoldPermitBytes {
		return BootHoldPermit{}, refuse(ReasonTooLarge)
	}
	var wire bootHoldPermitWire
	if err := decodeStrict(data, maxBootHoldPermitBytes, &wire); err != nil {
		if errors.Is(err, errTooLarge) {
			return BootHoldPermit{}, refuse(ReasonTooLarge)
		}
		return BootHoldPermit{}, refuseOwn(ReasonMalformed, err)
	}
	if wire.V != bootHoldPermitVersion {
		return BootHoldPermit{}, refuseOwn(ReasonMalformed, errBootHoldVersion)
	}
	if len(wire.Sig) != ed25519.SignatureSize {
		return BootHoldPermit{}, refuseOwn(ReasonMalformed, errBootHoldSignatureSize)
	}
	permit := BootHoldPermit{
		Generation:         wire.Generation,
		ReservationDigest:  [sha256.Size]byte(wire.ReservationSHA256),
		PriorActionsDigest: [sha256.Size]byte(wire.PriorActionsSHA256),
		InstanceID:         wire.InstanceID,
		Zone:               wire.Zone,
		ImageDigest:        wire.ImageDigest,
		BootID:             wire.BootID,
		Challenge:          [possessionNonceSize]byte(wire.Challenge),
		RequiredEpochs:     slices.Clone(wire.RequiredEpochs),
		NotBefore:          wire.NotBefore,
		ExpiresAt:          wire.ExpiresAt,
	}
	if err := validateBootHoldPermitFields(permit); err != nil {
		return BootHoldPermit{}, refuseOwn(ReasonMalformed, err)
	}
	if again, err := json.Marshal(wire); err != nil || !bytes.Equal(again, data) {
		return BootHoldPermit{}, refuseOwn(ReasonMalformed, errBootHoldSpelling)
	}
	input, err := bootHoldPermitInput(permit)
	if err != nil {
		return BootHoldPermit{}, refuseOwn(ReasonMalformed, err)
	}
	if !ed25519.Verify(authority.key[:], input, wire.Sig) {
		return BootHoldPermit{}, refuse(ReasonSignatureInvalid)
	}
	return permit, nil
}

// NewKeyringWithBootHold returns a protected keyring that holds epoch creation
// and first advertisement from construction until cleared by a verified
// short-lived permit from hold.Authority bound to hold.Context, verified local
// identity claims, pinned boot id, live held epochs and a fresh single-use
// challenge, while operator drain is known false.
//
// It never falls back to an unprotected keyring.
func NewKeyringWithBootHold(options KeyringOptions, hold BootHoldOptions) (*Keyring, error) {
	if options.Now == nil || options.Rand == nil || options.Lists == nil {
		return nil, errors.New("custody: keyring needs a clock, a randomness source and a list state")
	}
	if options.SelfDigest != options.Lists.self {
		return nil, errors.New("custody: keyring and list state disagree on this instance's image digest")
	}
	if regionOf(options.SelfZone) == "" {
		return nil, errBootHoldZone
	}
	if !hold.Authority.Valid() {
		return nil, errBootHoldAuthority
	}
	if !hold.Context.Valid() {
		return nil, errBootHoldContext
	}
	if !validInstanceID(hold.SelfInstanceID) {
		return nil, errBootHoldInstanceID
	}
	if hold.BootID == (BootID{}) {
		return nil, errBootHoldBootID
	}
	steadyBase := hold.SteadyNow
	if steadyBase == nil {
		steadyBase = time.Now
	}
	return &Keyring{
		now:        options.Lists.clock.over(options.Now),
		self:       options.SelfDigest,
		selfRegion: regionOf(options.SelfZone),
		lists:      options.Lists,
		rand:       options.Rand,
		epochs:     map[EpochID]*heldEpoch{},
		heard:      map[string]int64{},
		bootHold: &bootHoldState{
			authority:      hold.Authority,
			selfInstanceID: hold.SelfInstanceID,
			selfZone:       options.SelfZone,
			selfDigest:     options.SelfDigest,
			bootID:         hold.BootID,
			steadyBase:     steadyBase,
			context:        hold.Context,
		},
	}, nil
}

// HasBootHold reports whether this keyring was constructed with the protected
// boot-hold interlock.
func (k *Keyring) HasBootHold() bool {
	return k.bootHold != nil
}

// BootHoldContext returns the current trusted release context and true for a
// protected keyring, or the zero value and false for a legacy keyring.
func (k *Keyring) BootHoldContext() (BootHoldContext, bool) {
	if k.bootHold == nil {
		return BootHoldContext{}, false
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.bootHold.context, true
}

// IssueBootHoldChallenge draws a fresh locally generated single-use 32-byte
// challenge derived under LabelBootHoldChallenge from this keyring's pinned
// boot id, a strictly increasing per-keyring counter, the current trusted
// generation and 32 fresh non-zero random bytes. Any previous unconsumed
// challenge is immediately replaced.
//
// It refuses while operator drain is unknown or active, or while the current
// generation has been explicitly revoked.
func (k *Keyring) IssueBootHoldChallenge() (BootHoldChallenge, error) {
	if k.bootHold == nil {
		return BootHoldChallenge{}, ErrBootHoldNotConfigured
	}
	var entropy [possessionNonceSize]byte
	err := func() error {
		k.randMu.Lock()
		defer k.randMu.Unlock()
		_, readErr := io.ReadFull(k.rand, entropy[:])
		return readErr
	}()
	if err != nil {
		return BootHoldChallenge{}, fmt.Errorf("custody: read boot hold challenge randomness: %w", err)
	}
	if isZeroHash32(entropy) {
		return BootHoldChallenge{}, errBootHoldZeroRandom
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.bootHold.operatorDrainKnown || k.draining {
		return BootHoldChallenge{}, refuse(ReasonDraining)
	}
	gen := k.bootHold.context.generation
	if k.bootHold.revokedGen >= gen {
		return BootHoldChallenge{}, refuse(ReasonBootHoldRevoked)
	}
	if k.bootHold.challengeSeq >= maxInteger {
		return BootHoldChallenge{}, errBootHoldChallengeSeq
	}
	now := k.now()
	nowUnix := now.Unix()
	if nowUnix < 1 || nowUnix > maxInteger-maxBootHoldPermitSeconds {
		return BootHoldChallenge{}, errors.New("custody: boot hold clock is out of range")
	}
	steady := k.bootHold.readSteady()
	nextSeq := k.bootHold.challengeSeq + 1
	nonce, err := bootHoldChallengeNonce(k.bootHold.bootID, nextSeq, gen, entropy)
	if err != nil {
		return BootHoldChallenge{}, err
	}
	if isZeroHash32(nonce) {
		return BootHoldChallenge{}, errBootHoldZeroRandom
	}
	k.bootHold.challengeSeq = nextSeq
	expiresUnix := nowUnix + maxBootHoldPermitSeconds
	k.bootHold.pendingChallenge = &bootHoldChallenge{
		nonce:         nonce,
		contextGen:    gen,
		issuedWall:    now,
		issuedUnix:    nowUnix,
		expiresUnix:   expiresUnix,
		issuedSteady:  steady,
		expiresSteady: addDurationClamped(steady, maxBootHoldPermitDuration),
	}
	return BootHoldChallenge{
		Nonce:      nonce,
		Generation: gen,
		BootID:     k.bootHold.bootID,
		IssuedAt:   nowUnix,
		ExpiresAt:  expiresUnix,
	}, nil
}

// ApplyBootHoldPermit verifies a signed boot-hold clearance permit against the
// pinned Ed25519 authority, checks every identity, trusted context, single-use
// challenge, challenge-bounded time window, operator drain, explicit
// revocation, and exact live held epoch set condition, and installs a
// short-lived (<= 120 seconds) clearance lease bounded by both steady elapsed
// time from challenge issue and nondecreasing wall time.
//
// An invalid or refused permit never extends an existing lease. Signature
// verification runs outside keyring locks.
func (k *Keyring) ApplyBootHoldPermit(permitBytes []byte) (BootHoldPermit, error) {
	if k.bootHold == nil {
		return BootHoldPermit{}, ErrBootHoldNotConfigured
	}
	permit, err := VerifyBootHoldPermit(k.bootHold.authority, permitBytes)
	if err != nil {
		return BootHoldPermit{}, err
	}
	if permit.InstanceID != k.bootHold.selfInstanceID ||
		permit.Zone != k.bootHold.selfZone ||
		permit.ImageDigest != k.bootHold.selfDigest ||
		permit.BootID != k.bootHold.bootID {
		return BootHoldPermit{}, refuse(ReasonBootHoldIdentityMismatch)
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	nowUnix := now.Unix()
	steady := k.bootHold.readSteady()
	if !k.bootHold.operatorDrainKnown || k.draining {
		return BootHoldPermit{}, refuse(ReasonDraining)
	}
	ctx := k.bootHold.context
	if k.bootHold.revokedGen >= ctx.generation {
		return BootHoldPermit{}, refuse(ReasonBootHoldRevoked)
	}
	if permit.Generation != ctx.generation ||
		subtle.ConstantTimeCompare(permit.ReservationDigest[:], ctx.reservationDigest[:]) != 1 ||
		subtle.ConstantTimeCompare(permit.PriorActionsDigest[:], ctx.priorActionsDigest[:]) != 1 {
		return BootHoldPermit{}, refuse(ReasonBootHoldContextMismatch)
	}
	ch := k.bootHold.pendingChallenge
	if ch == nil {
		return BootHoldPermit{}, refuse(ReasonBootHoldChallengeInvalid)
	}
	if ch.contextGen != ctx.generation ||
		nowUnix >= ch.expiresUnix ||
		now.Sub(ch.issuedWall) >= maxBootHoldPermitDuration ||
		steady >= ch.expiresSteady {
		k.bootHold.pendingChallenge = nil
		return BootHoldPermit{}, refuse(ReasonBootHoldChallengeInvalid)
	}
	if subtle.ConstantTimeCompare(permit.Challenge[:], ch.nonce[:]) != 1 {
		return BootHoldPermit{}, refuse(ReasonBootHoldChallengeInvalid)
	}
	// Consume the matched challenge immediately so it is strictly single-use.
	k.bootHold.pendingChallenge = nil

	// The permit validity window must lie wholly within the challenge window
	// [ch.issuedUnix, ch.expiresUnix].
	if permit.NotBefore < ch.issuedUnix || permit.ExpiresAt > ch.expiresUnix {
		return BootHoldPermit{}, refuse(ReasonBootHoldWindow)
	}
	if nowUnix < permit.NotBefore {
		return BootHoldPermit{}, refuse(ReasonBootHoldNotYetValid)
	}
	if nowUnix >= permit.ExpiresAt {
		return BootHoldPermit{}, refuse(ReasonBootHoldExpired)
	}
	// Cap steady expiry from challenge issue (even when wall time stalled
	// while permit receipt was delayed) as well as from current wall remaining.
	issueBudget := time.Unix(permit.ExpiresAt, 0).Sub(ch.issuedWall)
	wallRemaining := time.Unix(permit.ExpiresAt, 0).Sub(now)
	if issueBudget <= 0 || wallRemaining <= 0 {
		return BootHoldPermit{}, refuse(ReasonBootHoldExpired)
	}
	expiresSteady := ch.expiresSteady
	if fromIssue := addDurationClamped(ch.issuedSteady, issueBudget); fromIssue < expiresSteady {
		expiresSteady = fromIssue
	}
	if fromWall := addDurationClamped(steady, wallRemaining); fromWall < expiresSteady {
		expiresSteady = fromWall
	}
	if steady >= expiresSteady {
		return BootHoldPermit{}, refuse(ReasonBootHoldExpired)
	}

	// At apply time, permit.RequiredEpochs (already validated nonempty, sorted
	// and unique) must exactly match ALL live held epochs.
	for _, id := range permit.RequiredEpochs {
		if _, err := k.liveLocked(id, nowUnix); err != nil {
			return BootHoldPermit{}, refuse(ReasonBootHoldMissingEpoch)
		}
	}
	liveCount := 0
	for _, epoch := range k.epochs {
		if nowUnix < epoch.record.OpenNotAfter {
			liveCount++
		}
	}
	if liveCount != len(permit.RequiredEpochs) {
		return BootHoldPermit{}, refuse(ReasonBootHoldEpochMismatch)
	}
	k.bootHold.grant = &bootHoldGrant{
		contextGen:         permit.Generation,
		reservationDigest:  permit.ReservationDigest,
		priorActionsDigest: permit.PriorActionsDigest,
		requiredEpochs:     slices.Clone(permit.RequiredEpochs),
		notBeforeWall:      permit.NotBefore,
		expiresWall:        permit.ExpiresAt,
		expiresSteady:      expiresSteady,
	}
	permit.RequiredEpochs = slices.Clone(permit.RequiredEpochs)
	return permit, nil
}

// UpdateBootHoldContext advances the trusted release context to next,
// immediately returning the keyring to hold and consuming any active clearance
// grant and pending challenge. A context whose generation does not strictly
// advance beyond the current generation is refused.
func (k *Keyring) UpdateBootHoldContext(next BootHoldContext) error {
	if k.bootHold == nil {
		return ErrBootHoldNotConfigured
	}
	if !next.Valid() {
		return errBootHoldContext
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := CheckBootHoldContextAdvance(k.bootHold.context, next); err != nil {
		return err
	}
	k.bootHold.context = next
	k.bootHold.grant = nil
	k.bootHold.pendingChallenge = nil
	return nil
}

// RevokeBootHold immediately consumes any active boot-hold clearance grant and
// any pending challenge, returning the keyring to hold and preventing further
// clearance until UpdateBootHoldContext installs a strictly higher generation.
func (k *Keyring) RevokeBootHold() error {
	if k.bootHold == nil {
		return ErrBootHoldNotConfigured
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.bootHold.context.generation > k.bootHold.revokedGen {
		k.bootHold.revokedGen = k.bootHold.context.generation
	}
	k.bootHold.grant = nil
	k.bootHold.pendingChallenge = nil
	return nil
}

// bootHoldClearedLocked reports whether a protected keyring currently has an
// active, valid, unexpired clearance lease whose required epochs are all live
// and held, whose current generation has not been revoked, and whose operator
// drain is known false. Caller holds k.mu.
func (k *Keyring) bootHoldClearedLocked(wallUnix int64, steady time.Duration) bool {
	h := k.bootHold
	if h == nil {
		return true
	}
	if !h.operatorDrainKnown || k.draining {
		return false
	}
	if h.revokedGen >= h.context.generation {
		return false
	}
	g := h.grant
	if g == nil {
		return false
	}
	if g.contextGen != h.context.generation ||
		subtle.ConstantTimeCompare(g.reservationDigest[:], h.context.reservationDigest[:]) != 1 ||
		subtle.ConstantTimeCompare(g.priorActionsDigest[:], h.context.priorActionsDigest[:]) != 1 {
		return false
	}
	if wallUnix < g.notBeforeWall || wallUnix >= g.expiresWall {
		return false
	}
	if steady >= g.expiresSteady {
		return false
	}
	if len(g.requiredEpochs) == 0 {
		return false
	}
	for _, id := range g.requiredEpochs {
		if _, err := k.liveLocked(id, wallUnix); err != nil {
			return false
		}
	}
	return true
}

// effectiveDrainingLocked reports whether epoch creation and first
// advertisement are currently held (by operator drain, unknown operator drain
// on a protected keyring, or active boot hold). Caller holds k.mu.
func (k *Keyring) effectiveDrainingLocked(wallUnix int64, steady time.Duration) bool {
	if k.draining {
		return true
	}
	if k.bootHold != nil && !k.bootHoldClearedLocked(wallUnix, steady) {
		return true
	}
	return false
}
