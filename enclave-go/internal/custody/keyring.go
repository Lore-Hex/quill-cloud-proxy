package custody

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

var (
	// ErrEpochNotHeld is returned by a keyring operation for an epoch the
	// keyring does not hold, or holds past its open_not_after. The two are
	// one error on purpose: once a sweep has run they cannot be told apart.
	ErrEpochNotHeld = errors.New("custody: the epoch is not held or has reached open_not_after")

	// ErrPermitEnded is returned by a key operation whose caller's Permit
	// has ended by the moment the operation would use the key.
	ErrPermitEnded = errors.New("custody: the caller's permit for the operation has ended")

	// ErrUnknownKeyID is returned by NewRecipient when the epoch has no key
	// with the given id.
	ErrUnknownKeyID = errors.New("custody: no held epoch has a key with this id")

	// ErrSealWindowClosed is returned by NewRecipient when the epoch's seal
	// window ended two minutes ago or more.
	ErrSealWindowClosed = errors.New("custody: the epoch's seal window has closed")
)

// KeyringOptions configures a Keyring. Every field but SelfZone is required.
type KeyringOptions struct {
	// Now is the platform clock. The keyring reads it through the custody
	// clock of Lists, which never goes back, and judges every deadline
	// against that, at every use.
	Now func() time.Time
	// Rand is the randomness source: crypto/rand.Reader in production.
	Rand io.Reader
	// SelfDigest is this instance's own image digest, from its own launcher
	// token.
	SelfDigest string
	// SelfZone is this instance's own zone, from its own launcher token, as
	// in us-central1-a. Its region counts as holding whatever this keyring
	// holds. Without a zone of that shape no region is covered that way.
	SelfZone string
	// Lists is the instance's custody list state. An epoch is made only
	// under an accepted, unexpired list that names SelfDigest.
	Lists *ListState
}

// Permit is a caller's own bound on one key operation: where the caller's
// permission for the act ends on each of two clocks. CustodyEnd is a time of
// this keyring's own clock, the one CurrentTime reads; RunningEnd is a
// reading of the caller's running clock, Running. A key operation that is
// given a permit uses the key only if, right before the key is used, with
// the keyring's lock held and after any randomness the operation needs, one
// reading of the keyring's clock is before both the epoch's open_not_after
// and CustodyEnd, and then a reading of the running clock is before
// RunningEnd. The keyring's clock is read first, and the running clock
// once the keyring's clock has answered. Stands, when the caller gives it,
// is asked last: whether the caller has learned of nothing since it decided
// the act that ends its right to it at no set time. A permit can only refuse
// what the keyring would otherwise do, and one without a running clock
// permits nothing.
//
// The keyring calls nothing of the caller's but the running clock and
// Stands, and those with its lock held: they must not wait for anything and
// must not take this keyring's lock.
type Permit struct {
	CustodyEnd time.Time
	Running    func() time.Duration
	RunningEnd time.Duration
	Stands     func() bool
}

// lastsAt reports whether the permit holds at now, a reading of the
// keyring's clock taken after every other wait of the operation. It reads
// the running clock after that reading, and asks Stands last.
func (p Permit) lastsAt(now time.Time) bool {
	if p.Running == nil || !now.Before(p.CustodyEnd) || p.Running() >= p.RunningEnd {
		return false
	}
	return p.Stands == nil || p.Stands()
}

// Keyring is the set of epochs an instance holds. It only grows, by union,
// and an epoch leaves it only at open_not_after. Every operation refuses an
// epoch from its open_not_after on, whether or not a sweep has run. A
// Keyring is made by NewKeyring and is safe for concurrent use.
type Keyring struct {
	now        func() time.Time
	self       string
	selfRegion string
	lists      *ListState

	randMu sync.Mutex
	rand   io.Reader

	mu     sync.RWMutex
	epochs map[EpochID]*heldEpoch
	// swept holds the ids of epochs destroyed since the last Sweep call.
	swept []EpochID
	// heard maps a region to the time of the last valid request seen from
	// another boot in it.
	heard map[string]int64
	// unheard is set when a request came from a region that could not be
	// remembered because heard was full; unheardAt is when.
	unheard   bool
	unheardAt int64
	// draining is the operator drain state: no epoch is made and none starts to
	// be advertised.
	draining bool
	// bootHold is non-nil only when constructed via NewKeyringWithBootHold.
	bootHold *bootHoldState
}

// heldEpoch is one epoch in the keyring: its record, its seed, the keys
// derived from them once, and what this instance knows about its spread.
type heldEpoch struct {
	record EpochRecord
	seed   Seed
	keys   *epochKeys
	// heldSince is when this keyring made or first imported the epoch.
	heldSince int64
	// regions are the regions in which another holder is known, at most
	// maxKnownRegions.
	regions map[string]struct{}
	// advertised is set when this instance starts to advertise the epoch
	// for sealing. It is never cleared.
	advertised bool
}

// epochHandle is an epoch on its way out of or into the keyring during a
// hand-off: a record and a seed handle, never seed bytes.
type epochHandle struct {
	record EpochRecord
	seed   Seed
}

// NewKeyring returns an empty keyring.
func NewKeyring(options KeyringOptions) (*Keyring, error) {
	if options.Now == nil || options.Rand == nil || options.Lists == nil {
		return nil, errors.New("custody: keyring needs a clock, a randomness source and a list state")
	}
	// The list state has checked its digest's form; this one must be it.
	if options.SelfDigest != options.Lists.self {
		return nil, errors.New("custody: keyring and list state disagree on this instance's image digest")
	}
	return &Keyring{
		now:        options.Lists.clock.over(options.Now),
		self:       options.SelfDigest,
		selfRegion: regionOf(options.SelfZone),
		lists:      options.Lists,
		rand:       options.Rand,
		epochs:     map[EpochID]*heldEpoch{},
		heard:      map[string]int64{},
	}, nil
}

// Create makes a new epoch and returns its record. The lifetimes are the
// compiled ones: seal_not_after is created_at plus 7 days, open_not_after is
// 35 days later. The epoch starts pending: this instance does not advertise
// it until it has spread.
//
// Create refuses, with a *Refusal, when there is no accepted list
// (no_accepted_list), when that list has expired (list_expired), when the
// list does not name this instance's own digest at that moment
// (self_not_listed), when the list names any other image besides this
// instance's own (list_transitional), while the instance is draining
// (draining), and when the keyring is at capacity (capacity).
func (k *Keyring) Create() (EpochRecord, error) {
	// Draw the epoch id and seed before taking the custody lock so the
	// caller's randomness source never runs under it. Destroy the seed on
	// every refusal or error before it is stored in the keyring.
	var id EpochID
	seed, err := k.freshEpoch(&id)
	if err != nil {
		return EpochRecord{}, err
	}
	stored := false
	var keys *epochKeys
	defer func() {
		if !stored {
			seed.destroy()
			if keys != nil {
				keys.wipe()
			}
		}
	}()

	// Read the clock, judge the accepted list and create the epoch in one
	// step under the custody lock. Lock order: custody lock first, then
	// k.mu.
	k.lists.lockCustody()
	defer k.lists.unlockCustody()
	now := k.now().Unix()
	list, err := k.lists.acceptedLocked(now)
	if err != nil {
		return EpochRecord{}, err
	}
	if !list.Contains(k.self) {
		return EpochRecord{}, refuse(ReasonSelfNotListed)
	}
	if !list.NamesOnly(k.self) {
		return EpochRecord{}, refuse(ReasonListTransitional)
	}

	record := EpochRecord{
		Version:             epochVersion,
		EpochID:             id,
		CreatedAt:           now,
		SealNotAfter:        now + sealWindowSeconds,
		OpenNotAfter:        now + sealWindowSeconds + openWindowSeconds,
		Rule:                RuleReleaseListV1,
		GenesisDigest:       k.self,
		GenesisListIssuedAt: list.IssuedAt(),
	}
	if err := record.validate(); err != nil {
		return EpochRecord{}, err
	}
	keys, err = deriveEpochKeys(seed, record)
	if err != nil {
		return EpochRecord{}, err
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	commitNow := now
	var commitSteady time.Duration
	if k.bootHold != nil {
		commitNow = k.now().Unix()
		commitSteady = k.bootHold.readSteady()
	}
	k.sweepLocked(commitNow)
	if k.draining {
		// Checked under the lock that guards the keyring, so that no epoch
		// is added once the drain state is set.
		return EpochRecord{}, refuse(ReasonDraining)
	}
	if k.bootHold != nil {
		// Revalidate the accepted custody list and record window with commitNow
		// under the already-held custody and keyring locks so a list or record
		// that expired during key derivation cannot be committed.
		commitList, err := k.lists.acceptedLocked(commitNow)
		if err != nil {
			return EpochRecord{}, err
		}
		if !commitList.Contains(k.self) {
			return EpochRecord{}, refuse(ReasonSelfNotListed)
		}
		if !commitList.NamesOnly(k.self) {
			return EpochRecord{}, refuse(ReasonListTransitional)
		}
		if commitNow < record.CreatedAt || commitNow >= record.SealNotAfter || commitNow >= record.OpenNotAfter {
			return EpochRecord{}, refuse(ReasonEpochExpired)
		}
		if !k.bootHoldClearedLocked(commitNow, commitSteady) {
			if k.bootHold.grant != nil {
				k.bootHold.grant = nil
			}
			return EpochRecord{}, refuse(ReasonBootHold)
		}
	}
	if len(k.epochs) >= maxEpochs {
		return EpochRecord{}, refuse(ReasonCapacity)
	}
	if _, taken := k.epochs[id]; taken {
		return EpochRecord{}, errors.New("custody: the new epoch id is already in use")
	}
	k.epochs[id] = &heldEpoch{record: record, seed: seed, keys: keys, heldSince: commitNow, regions: map[string]struct{}{}}
	stored = true
	return record, nil
}

// SetDraining sets or clears the operator drain state. The deploy puts an
// instance it is about to delete into it. While draining, an instance makes no
// epoch and does not start to advertise one: an epoch it already advertises
// stays advertised, and a pending one stays pending until the state is cleared.
// On a protected boot-hold keyring, operator drain retains an unconditional
// veto (including unknown before the first SetDraining call), and setting
// draining immediately consumes any active clearance grant and pending
// challenge so old permits or challenges can never clear on later withdrawal.
// Nothing else changes: it still answers requests, imports, opens, wraps,
// signs and sweeps. Draining is never an input to who may receive a key.
func (k *Keyring) SetDraining(draining bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.draining = draining
	if k.bootHold != nil {
		wasKnown := k.bootHold.operatorDrainKnown
		k.bootHold.operatorDrainKnown = true
		if draining || !wasKnown {
			k.bootHold.grant = nil
			k.bootHold.pendingChallenge = nil
		}
	}
}

// Draining reports whether the instance is in the effective drain state
// (operator drain, or an active boot hold on a protected keyring).
func (k *Keyring) Draining() bool {
	if k.bootHold == nil {
		k.mu.RLock()
		defer k.mu.RUnlock()
		return k.draining
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.effectiveDrainingLocked(k.now().Unix(), k.bootHold.readSteady())
}

// freshEpoch reads an epoch id and then a seed from the randomness source.
func (k *Keyring) freshEpoch(id *EpochID) (Seed, error) {
	k.randMu.Lock()
	defer k.randMu.Unlock()
	if _, err := io.ReadFull(k.rand, id[:]); err != nil {
		return Seed{}, fmt.Errorf("custody: read epoch id randomness: %w", err)
	}
	return newSeed(k.rand)
}

// Public returns every held, unexpired epoch, sorted by created_at and then
// id. Each is marked as advertised or not, and the preferred one is marked.
func (k *Keyring) Public() []EpochPublic {
	out, _ := k.publicAt(k.now().Unix())
	return out
}

// Sealable returns the epochs this instance advertises for sealing: held,
// inside their seal window, and spread. They are sorted by created_at and
// then id. A held epoch inside its seal window that is not in this list is
// pending.
func (k *Keyring) Sealable() []EpochPublic {
	all, _ := k.publicAt(k.now().Unix())
	sealable := all[:0]
	for _, epoch := range all {
		if epoch.Advertised {
			sealable = append(sealable, epoch)
		}
	}
	return sealable
}

// Preferred returns the epoch clients should seal to: the newest advertised
// epoch inside its seal window, ties broken by the lowest id.
func (k *Keyring) Preferred() (EpochPublic, bool) {
	all, _ := k.publicAt(k.now().Unix())
	for _, epoch := range all {
		if epoch.Preferred {
			return epoch, true
		}
	}
	return EpochPublic{}, false
}

// Has reports whether the keyring holds the epoch and the epoch has not
// reached open_not_after.
func (k *Keyring) Has(id EpochID) bool {
	_, err := k.live(id)
	return err == nil
}

// live returns the reading of the keyring's clock it judged at, and nil if
// the keyring holds the epoch and the epoch has not reached open_not_after,
// ErrEpochNotHeld otherwise. It copies the epoch's deadline under the lock,
// lets the lock go, and only then reads the clock and decides: a call that
// waited for the keyring is answered by the time it has had it, not by the
// time it asked, and the clock is not read with the keyring locked. Only
// Sweep removes an epoch, and only one past its deadline, so a deadline
// copied under the lock still holds when the clock is read.
func (k *Keyring) live(id EpochID) (time.Time, error) {
	k.mu.RLock()
	epoch, held := k.epochs[id]
	var openNotAfter int64
	if held {
		openNotAfter = epoch.record.OpenNotAfter
	}
	k.mu.RUnlock()
	now := k.now()
	if !held || now.Unix() >= openNotAfter {
		return time.Time{}, ErrEpochNotHeld
	}
	return now, nil
}

// NeedsEpoch reports whether the keyring holds no epoch inside its seal
// window, advertised or pending.
func (k *Keyring) NeedsEpoch() bool {
	now := k.now().Unix()
	k.mu.RLock()
	defer k.mu.RUnlock()
	for _, epoch := range k.epochs {
		if now < epoch.record.SealNotAfter {
			return false
		}
	}
	return true
}

// NeedsRotation reports whether no held epoch has more than 24 hours of seal
// window left.
func (k *Keyring) NeedsRotation() bool {
	now := k.now().Unix()
	k.mu.RLock()
	defer k.mu.RUnlock()
	for _, epoch := range k.epochs {
		if epoch.record.SealNotAfter-now > rotationMarginSeconds {
			return false
		}
	}
	return true
}

// Sweep destroys the seed and every derived key of each epoch at or past
// open_not_after, and returns the ids destroyed since the last call, sorted.
// Sweep is cleanup only: the deadline is enforced where a key is used.
func (k *Keyring) Sweep() []EpochID {
	now := k.now().Unix()
	k.mu.Lock()
	defer k.mu.Unlock()
	k.sweepLocked(now)
	destroyed := k.swept
	k.swept = nil
	slices.SortFunc(destroyed, func(a, b EpochID) int { return bytes.Compare(a[:], b[:]) })
	return destroyed
}

// sweepLocked destroys every epoch at or past open_not_after.
func (k *Keyring) sweepLocked(now int64) {
	for id, epoch := range k.epochs {
		if now < epoch.record.OpenNotAfter {
			continue
		}
		epoch.seed.destroy()
		epoch.keys.wipe()
		delete(k.epochs, id)
		k.swept = append(k.swept, id)
	}
}

// liveLocked returns a held epoch that has not reached open_not_after. This
// is where the deadline is checked for every key operation. Every key
// operation reads now with k.mu held, after any wait for the lock and right
// before the key is used: a call that waited is answered by the time it has
// the lock, not by the time it asked. Has, which uses no key, reads it just
// after the lock instead (live). An operation for a caller's act judges the
// caller's permit at the same moment (usableLocked).
func (k *Keyring) liveLocked(id EpochID, now int64) (*heldEpoch, error) {
	epoch, held := k.epochs[id]
	if !held {
		return nil, ErrEpochNotHeld
	}
	if now >= epoch.record.OpenNotAfter {
		return nil, ErrEpochNotHeld
	}
	return epoch, nil
}

// usableLocked returns the held epoch whose key an operation for a caller's
// act is about to use, and the moment, in Unix seconds, it was judged at:
// one reading of the keyring's clock, taken now, with k.mu held and after
// every other wait of the operation, is before the epoch's open_not_after
// and before the permit's CustodyEnd, and then the running clock is before
// the permit's RunningEnd and the caller still stands by the act. Nothing
// that waits comes between this and the use of the key.
func (k *Keyring) usableLocked(id EpochID, permit Permit) (*heldEpoch, int64, error) {
	now := k.now()
	epoch, err := k.liveLocked(id, now.Unix())
	if err != nil {
		return nil, 0, err
	}
	if !permit.lastsAt(now) {
		return nil, 0, ErrPermitEnded
	}
	return epoch, now.Unix(), nil
}

// liveSortedLocked returns the held, unexpired epochs sorted by created_at
// and then id.
func (k *Keyring) liveSortedLocked(now int64) []*heldEpoch {
	live := make([]*heldEpoch, 0, len(k.epochs))
	for _, epoch := range k.epochs {
		if now < epoch.record.OpenNotAfter {
			live = append(live, epoch)
		}
	}
	slices.SortFunc(live, func(a, b *heldEpoch) int { return compareRecords(a.record, b.record) })
	return live
}

// compareRecords orders epochs by created_at and then id.
func compareRecords(a, b EpochRecord) int {
	if a.CreatedAt != b.CreatedAt {
		if a.CreatedAt < b.CreatedAt {
			return -1
		}
		return 1
	}
	return bytes.Compare(a.EpochID[:], b.EpochID[:])
}

// publicAt returns the public view of every held epoch that is unexpired at
// the effective evaluation time, sorted, with the advertised and the preferred
// ones marked, together with the effective time used. Looking is what starts
// an epoch being advertised, so this takes the write lock. On a protected
// keyring, fresh time is read under k.mu and used for liveness, advertisement
// timing and boot-hold gating.
func (k *Keyring) publicAt(now int64) ([]EpochPublic, int64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	effectiveNow := now
	canAdvertise := !k.draining
	if k.bootHold != nil {
		commitNow := k.now().Unix()
		commitSteady := k.bootHold.readSteady()
		effectiveNow = max(now, commitNow)
		canAdvertise = !k.effectiveDrainingLocked(effectiveNow, commitSteady)
		if !canAdvertise && k.bootHold.grant != nil {
			k.bootHold.grant = nil
		}
	}
	live := k.liveSortedLocked(effectiveNow)
	advertised := make([]bool, len(live))
	var preferred *heldEpoch
	for i, epoch := range live {
		advertised[i] = k.advertisedLocked(epoch, effectiveNow, canAdvertise)
		if !advertised[i] {
			continue
		}
		if preferred == nil || epoch.record.CreatedAt > preferred.record.CreatedAt {
			// At the same created_at the earlier one stays: live is sorted
			// by created_at and then id, so it has the lower id.
			preferred = epoch
		}
	}
	out := make([]EpochPublic, 0, len(live))
	for i, epoch := range live {
		out = append(out, EpochPublic{
			Record: epoch.record,
			Keys: []PublicKeyInfo{
				{KeyID: epoch.keys.x25519ID, Suite: SuiteX25519, PublicKey: bytes.Clone(epoch.keys.x25519Public)},
				{KeyID: epoch.keys.xwingID, Suite: SuiteXWing, PublicKey: bytes.Clone(epoch.keys.xwingPublic)},
			},
			ResultSigningKey: bytes.Clone(epoch.keys.resultPublic),
			PossessionKey:    bytes.Clone(epoch.keys.possessionPublic),
			Advertised:       advertised[i],
			Preferred:        epoch == preferred,
		})
	}
	return out, effectiveNow
}

// heldIDs returns the id of every held epoch unexpired at now, in ascending
// order: the have list of a request.
func (k *Keyring) heldIDs(now int64) []EpochID {
	k.mu.RLock()
	defer k.mu.RUnlock()
	ids := make([]EpochID, 0, len(k.epochs))
	for id, epoch := range k.epochs {
		if now < epoch.record.OpenNotAfter {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b EpochID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

// Recipient opens what a client sealed to one epoch key. It wraps the
// library's HPKE context so that every Open checks the epoch's deadline
// again. A Recipient is safe for concurrent use, but ciphertexts open only
// in the order they were sealed.
type Recipient struct {
	keyring *Keyring
	epoch   EpochID

	mu sync.Mutex
	// open is the library context's Open. The context holds the keys of
	// this one sealed message, and stays in the closure.
	open func(aad, ciphertext []byte) ([]byte, error)
}

// Open decrypts the next ciphertext of the context with its additional
// data. It returns ErrEpochNotHeld from the epoch's open_not_after on, and
// ErrPermitEnded once the caller's permit has ended.
func (r *Recipient) Open(permit Permit, aad, ciphertext []byte) ([]byte, error) {
	// The deadline and then the permit are judged once the context is this
	// call's, after the keyring's lock was let go, right before it opens,
	// with one reading of the keyring's clock and then the running clock: a
	// call that waited for another's open, or for the keyring, is judged
	// after the wait.
	r.mu.Lock()
	defer r.mu.Unlock()
	now, err := r.keyring.live(r.epoch)
	if err != nil {
		return nil, err
	}
	if !permit.lastsAt(now) {
		return nil, ErrPermitEnded
	}
	plaintext, err := r.open(aad, ciphertext)
	if err != nil {
		return nil, errors.New("custody: the ciphertext does not open")
	}
	return plaintext, nil
}

// NewRecipient opens an HPKE recipient context for the key with the given
// id of the epoch with the given id: the key of no other epoch is used. It
// works for any held epoch inside its seal window, advertised here or still
// pending: a peer may have advertised it. It returns ErrEpochNotHeld when
// the keyring does not hold the epoch or the epoch has reached its
// open_not_after, ErrUnknownKeyID when the epoch has no key with that id,
// ErrSealWindowClosed from two minutes after the epoch's seal_not_after,
// and ErrPermitEnded when the caller's permit has ended.
func (k *Keyring) NewRecipient(id EpochID, keyID string, permit Permit, enc, info []byte) (*Recipient, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	epoch, now, err := k.usableLocked(id, permit)
	if err != nil {
		return nil, err
	}
	if keyID != epoch.keys.x25519ID && keyID != epoch.keys.xwingID {
		return nil, ErrUnknownKeyID
	}
	if now >= epoch.record.SealNotAfter+recipientGraceSeconds {
		return nil, ErrSealWindowClosed
	}
	secret := epoch.keys.secret()
	key := secret.x25519
	if keyID == epoch.keys.xwingID {
		key = secret.xwing
	}
	inner, err := hpke.NewRecipient(enc, key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, errors.New("custody: the encapsulation is not valid for this key")
	}
	return &Recipient{keyring: k, epoch: id, open: inner.Open}, nil
}

// WrapDEK wraps a 32-byte data key under an epoch with AES-256-GCM, a random
// 12-byte nonce and the caller's additional data. The output is the nonce
// followed by the ciphertext. The epoch and the permit are judged after the
// randomness has been read and the keyring's lock is held.
func (k *Keyring) WrapDEK(id EpochID, permit Permit, dek, aad []byte) ([]byte, error) {
	if len(dek) != dekSize {
		return nil, errors.New("custody: a data key must be 32 bytes")
	}
	nonce := make([]byte, wrapNonceSize, wrapNonceSize+dekSize+wrapTagSize)
	err := func() error {
		k.randMu.Lock()
		defer k.randMu.Unlock()
		_, readErr := io.ReadFull(k.rand, nonce)
		return readErr
	}()
	if err != nil {
		return nil, fmt.Errorf("custody: read nonce randomness: %w", err)
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	epoch, _, err := k.usableLocked(id, permit)
	if err != nil {
		return nil, err
	}
	return epoch.keys.secret().wrap.Seal(nonce, nonce, dek, aad), nil
}

// UnwrapDEK opens a data key that WrapDEK wrapped under the same epoch with
// the same additional data, within the caller's permit.
func (k *Keyring) UnwrapDEK(id EpochID, permit Permit, wrapped, aad []byte) ([]byte, error) {
	if len(wrapped) != wrapNonceSize+dekSize+wrapTagSize {
		return nil, errors.New("custody: a wrapped data key must be 60 bytes")
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	epoch, _, err := k.usableLocked(id, permit)
	if err != nil {
		return nil, err
	}
	dek, err := epoch.keys.secret().wrap.Open(nil, wrapped[:wrapNonceSize], wrapped[wrapNonceSize:], aad)
	if err != nil {
		return nil, errors.New("custody: the wrapped data key does not open")
	}
	return dek, nil
}

// ResultSigningPublicKey returns a copy of the public key for verifying
// the result signatures of this held epoch. Reading one key leaves the
// advertisement decision alone.
func (k *Keyring) ResultSigningPublicKey(id EpochID, permit Permit) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	epoch, _, err := k.usableLocked(id, permit)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(epoch.keys.resultPublic), nil
}

// Sign signs message with the epoch's Ed25519 result-signing key, within
// the caller's permit. The caller builds the message; bytes chosen by a
// party outside the enclave are never passed here as they are.
func (k *Keyring) Sign(id EpochID, permit Permit, message []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	epoch, _, err := k.usableLocked(id, permit)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(epoch.keys.secret().resultSign, message), nil
}

// MAC returns the HMAC-SHA-256 of message under the epoch's job record key,
// within the caller's permit.
func (k *Keyring) MAC(id EpochID, permit Permit, message []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	epoch, _, err := k.usableLocked(id, permit)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, epoch.keys.secret().recordMAC)
	_, _ = mac.Write(message)
	return mac.Sum(nil), nil
}

// ProvePossession signs the possession message of one epoch with that
// epoch's possession key: the nonce, the boot id, the epoch id and the time
// at, in Unix seconds. The possession key signs nothing else, so this takes
// the message's parts and never bytes to sign as they are.
func (k *Keyring) ProvePossession(id EpochID, nonce [32]byte, boot BootID, at int64) ([]byte, error) {
	message, err := possessionMessage(nonce, boot, id, at)
	if err != nil {
		return nil, err
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	epoch, err := k.liveLocked(id, k.now().Unix())
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(epoch.keys.secret().possession, message), nil
}

// possessionProofs signs, at the keyring's own time, the possession message
// of every held, unexpired epoch, in ascending id order. It returns that
// time and the drain state with the proofs. A steady lease that ends
// during the check is conservatively reported as draining. On a
// protected keyring, boot must match the keyring's pinned boot id.
func (k *Keyring) possessionProofs(nonce [possessionNonceSize]byte, boot BootID) (at int64, draining bool, proofs []possessionProof, err error) {
	if k.bootHold != nil && boot != k.bootHold.bootID {
		return 0, false, nil, refuse(ReasonBootHoldIdentityMismatch)
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	// Take the proof timestamp after the boot hold's clock has
	// answered. An epoch may have ended while that clock waited.
	var steady time.Duration
	if k.bootHold != nil {
		steady = k.bootHold.readSteady()
	}
	at = k.now().Unix()
	draining = k.effectiveDrainingLocked(at, steady)
	live := k.liveSortedLocked(at)
	slices.SortFunc(live, func(a, b *heldEpoch) int { return bytes.Compare(a.record.EpochID[:], b.record.EpochID[:]) })
	proofs = make([]possessionProof, 0, len(live))
	for _, epoch := range live {
		message, err := possessionMessage(nonce, boot, epoch.record.EpochID, at)
		if err != nil {
			return 0, false, nil, err
		}
		proofs = append(proofs, possessionProof{
			epoch:     epoch.record.EpochID,
			signature: ed25519.Sign(epoch.keys.secret().possession, message),
		})
	}
	// The custody clock can itself wait. Do not report a clearance
	// whose steady lease ended during that wait or while signing.
	if !draining && k.bootHold != nil {
		draining = k.effectiveDrainingLocked(at, k.bootHold.readSteady())
	}
	return at, draining, proofs, nil
}

// exportable returns every held epoch unexpired at now as a record and a
// seed handle, sorted by created_at and then id. Only the hand-off's answer
// path calls it; a source test pins that.
func (k *Keyring) exportable(now int64) []epochHandle {
	k.mu.RLock()
	defer k.mu.RUnlock()
	live := k.liveSortedLocked(now)
	handles := make([]epochHandle, 0, len(live))
	for _, epoch := range live {
		handles = append(handles, epochHandle{record: epoch.record, seed: epoch.seed})
	}
	return handles
}

// EpochRefusal names an incoming epoch that was not imported, and why:
// epoch_conflict, epoch_expired, epoch_not_yet_valid, capacity or
// epoch_unusable.
type EpochRefusal struct {
	EpochID EpochID
	Reason  string
}

// importOutcome is what a merge did.
type importOutcome struct {
	added   []EpochID
	skipped []EpochID
	refused []EpochRefusal
	total   int
}

// merge imports epochs that arrived in a verified bundle. The caller has
// checked every record's form; merge applies the rules that depend on the
// clock and on what is held, to each epoch on its own and in created_at and
// then id order:
//
//   - an epoch bound to a rule this build does not implement is skipped;
//   - an epoch at or past open_not_after is refused (epoch_expired);
//   - an epoch made more than five minutes ahead of this clock is refused
//     (epoch_not_yet_valid);
//   - an epoch already held must have an equal record and an equal seed,
//     compared in constant time; otherwise it is refused and the held one
//     stays (epoch_conflict);
//   - a new epoch is imported while there is room; at capacity it is
//     refused (capacity), and no held epoch is dropped for it;
//   - a new epoch whose keys cannot be derived is refused (epoch_unusable).
//
// Every epoch of the bundle that is held afterwards, new or not, is also
// held by the bundle's sender: its region, if it has one, is recorded.
// Deadlines are judged at now, supplied by the caller under the custody lock.
func (k *Keyring) merge(incoming []epochHandle, senderRegion string, now int64) importOutcome {
	ordered := slices.Clone(incoming)
	slices.SortStableFunc(ordered, func(a, b epochHandle) int { return compareRecords(a.record, b.record) })

	k.mu.Lock()
	defer k.mu.Unlock()
	k.sweepLocked(now)
	var outcome importOutcome
	for _, epoch := range ordered {
		id := epoch.record.EpochID
		if _, implemented := ruleByID(epoch.record.Rule); !implemented {
			outcome.skipped = append(outcome.skipped, id)
			continue
		}
		if now >= epoch.record.OpenNotAfter {
			outcome.refused = append(outcome.refused, EpochRefusal{EpochID: id, Reason: ReasonEpochExpired})
			continue
		}
		if epoch.record.CreatedAt > now+clockSkewSeconds {
			outcome.refused = append(outcome.refused, EpochRefusal{EpochID: id, Reason: ReasonEpochNotYetValid})
			continue
		}
		if held, ok := k.epochs[id]; ok {
			if held.record != epoch.record || !held.seed.equal(epoch.seed) {
				outcome.refused = append(outcome.refused, EpochRefusal{EpochID: id, Reason: ReasonEpochConflict})
				continue
			}
			held.knownIn(senderRegion)
			continue
		}
		if len(k.epochs) >= maxEpochs {
			outcome.refused = append(outcome.refused, EpochRefusal{EpochID: id, Reason: ReasonCapacity})
			continue
		}
		keys, err := deriveEpochKeys(epoch.seed, epoch.record)
		if err != nil {
			outcome.refused = append(outcome.refused, EpochRefusal{EpochID: id, Reason: ReasonEpochUnusable})
			continue
		}
		added := &heldEpoch{record: epoch.record, seed: epoch.seed, keys: keys, heldSince: now, regions: map[string]struct{}{}}
		added.knownIn(senderRegion)
		k.epochs[id] = added
		outcome.added = append(outcome.added, id)
	}
	outcome.total = len(k.epochs)
	return outcome
}

// Records returns a copy of the held epoch records for scheduling. It reads
// no clock and makes no authorization or advertisement decision; callers must
// compare deadlines with their pass's time. Key operations still check expiry.
func (k *Keyring) Records() []EpochRecord {
	k.mu.RLock()
	defer k.mu.RUnlock()
	records := make([]EpochRecord, 0, len(k.epochs))
	for _, epoch := range k.epochs {
		records = append(records, epoch.record)
	}
	return records
}

// CurrentTime reads the same nondecreasing clock used by every key operation.
func (k *Keyring) CurrentTime() time.Time { return k.now() }
