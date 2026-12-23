package batch

import (
	"errors"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// A holder stops itself (design, "When an epoch counts as lost"). An instance
// may use an epoch for format 3 jobs only while it has a permission for that
// epoch. A permission comes from a holder mark write that the store
// acknowledged, and it lasts 30 minutes from the moment the instance sent
// that write, not from the moment the answer came, and never past the
// epoch's own end, its open_not_after. It is measured on two clocks and the
// earlier end counts.
//
// The permission is decided once per act, last: after every wait the code
// puts before the act, for every epoch the act uses together, on both
// clocks, and with nothing waited for between that decision and the act.
// An act takes the ends of the permissions it needs from the table first
// (until), which may wait for the table's lock and the keyring's, and reads
// the clocks against them afterwards, right before it acts (HeldUntil). An
// act of the keyring is given the ends, and the keyring reads the clocks
// itself, with its own lock held, right before it uses the key. An end that
// was taken early is safe to hold on to: a later mark write only moves an
// end later, so an older end can only refuse more.

// heldPermissionFor is how long a permission lasts from the sending of the
// mark write that grants it.
const heldPermissionFor = 30 * time.Minute

// HeldEpoch is one epoch of the held keyring, as far as the batch service
// has to know it.
type HeldEpoch struct {
	ID format3.EpochID
	// CreatedAt is the epoch's created_at, in Unix seconds. Step 1 orders
	// epochs by it and then by id, and whoever has to take the newest
	// usable epoch goes by the same two: the order cannot be told from the
	// deadlines, and Held promises none.
	CreatedAt int64
	// SealNotAfter and OpenNotAfter are the epoch's two deadlines, in Unix
	// seconds.
	SealNotAfter int64
	OpenNotAfter int64
	// Advertised says that this instance offers the epoch for sealing.
	Advertised bool
	// Preferred marks the epoch that step 1 prefers for sealing.
	Preferred bool
}

// ErrHeldEpochNotHeld is the error of a HeldKeyring's or a SealedKeyring's
// key operation that may not be made at the moment of the operation: the
// keyring does not hold the epoch, the epoch has reached its
// open_not_after, or the HeldUntil the operation was given has ended. An
// implementation returns it as it is or wrapped.
var ErrHeldEpochNotHeld = errors.New("batch: the held keyring does not hold the epoch")

// HeldKeyring is the custody keyring as the gateway's main package hands it
// to this package. This package imports no custody package.
//
// What an implementation has to keep to:
//
//   - It is safe for use by many goroutines at once.
//   - Held and Has answer from memory: they wait for nothing.
//   - A key operation for an epoch that Has would say no to at that moment
//     does nothing and returns an error for which
//     errors.Is(err, ErrHeldEpochNotHeld) holds. So does one whose
//     HeldUntil has ended at that moment: each key operation judges the
//     HeldUntil it is given after every wait of its own (its lock, its
//     randomness), right before it uses the key, as HeldUntil says.
//   - Any other error of UnwrapDEK means that the wrapped bytes are not a
//     data key wrapped under that epoch with that additional data. Any other
//     error of WrapDEK or MAC means that the operation itself failed.
//   - WrapDEK returns 60 bytes, UnwrapDEK the 32-byte data key, MAC 32 bytes.
//     It keeps none of the slices it is given and changes none, and what it
//     returns belongs to the caller alone.
type HeldKeyring interface {
	// Held returns the epochs the keyring holds that have not reached their
	// open_not_after, in no order that a caller may rely on.
	Held() []HeldEpoch
	// Has reports whether the keyring holds the epoch and the epoch has not
	// reached its open_not_after.
	Has(epoch format3.EpochID) bool
	// WrapDEK, UnwrapDEK and MAC are step 1's operations, each within the
	// HeldUntil of the act it is made for.
	WrapDEK(epoch format3.EpochID, until HeldUntil, dek, aad []byte) ([]byte, error)
	UnwrapDEK(epoch format3.EpochID, until HeldUntil, wrapped, aad []byte) ([]byte, error)
	MAC(epoch format3.EpochID, until HeldUntil, message []byte) ([]byte, error)
}

// HeldClocks are the two clocks a permission is measured on.
type HeldClocks struct {
	// Running returns the reading of a clock that keeps running while the
	// instance is suspended and that cannot be set. Only differences
	// between its readings mean anything. An implementation that cannot
	// read its clock returns the largest duration, which is past the end of
	// every permission.
	Running func() time.Duration
	// Custody returns step 1's clock, which follows the platform's time and
	// never goes back.
	Custody func() time.Time
}

// heldInstant is a reading of both clocks, or an end on each.
type heldInstant struct {
	running time.Duration
	custody time.Time
}

// read reads both clocks: the custody clock first, since a call to it may
// wait, and the running clock last, once the custody clock has answered.
func (c HeldClocks) read() heldInstant {
	custody := c.Custody()
	return heldInstant{running: c.Running(), custody: custody}
}

// HeldUntil is how long an act may still be made: on each clock, the
// earliest end of the permissions of the epochs the act uses (each of which
// ends at its epoch's open_not_after at the latest), and the clocks those
// ends are measured on. It is taken when the act begins; whatever has to
// decide the act reads the clocks against it after the act's last wait,
// right before the act: the custody clock first, and the running clock
// last, once the custody clock has answered. A key operation of a
// HeldKeyring or a SealedKeyring is given one and does the same with its
// own lock held and after any randomness it reads. A HeldUntil without
// both clocks permits nothing.
type HeldUntil struct {
	Clocks HeldClocks
	// Custody and Running are the ends on the two clocks: the act may be
	// made while Clocks.Custody() reads before Custody and Clocks.Running()
	// reads less than Running.
	Custody time.Time
	Running time.Duration
	// Stands, when it is set, is asked last: whether nothing has come up,
	// since the act was decided, that ends the right to it at no set time
	// (storageOperation.decideSignature). The keyring asks it with its own
	// lock held, so it takes no lock and waits for nothing.
	Stands func() bool
}

// lasts reports whether the act may be made at this moment.
func (u HeldUntil) lasts() bool {
	if u.Clocks.Custody == nil || u.Clocks.Running == nil {
		return false
	}
	if !u.Clocks.Custody().Before(u.Custody) || u.Clocks.Running() >= u.Running {
		return false
	}
	return u.Stands == nil || u.Stands()
}

// heldPermissions holds, for each epoch, the end of the instance's
// permission on each clock. A process starts with none.
type heldPermissions struct {
	clocks HeldClocks

	mu   sync.Mutex
	ends map[format3.EpochID]heldInstant
}

func newHeldPermissions(clocks HeldClocks) *heldPermissions {
	return &heldPermissions{clocks: clocks, ends: map[format3.EpochID]heldInstant{}}
}

// sending returns the moment a mark write is about to be sent. The caller
// reads it before it hands the write to the store.
func (p *heldPermissions) sending() heldInstant {
	return p.clocks.read()
}

// acknowledged records that the store acknowledged a mark write for the
// epoch that was sent at the given moment: the permission then lasts until
// 30 minutes after that moment on each clock, and on the custody clock no
// longer than the epoch's open_not_after. An earlier permission that ends
// later is kept: a permission is never cut short by a later write. Nothing
// is checked here against the present: an answer that came later than the
// 30 minutes records an end that has already passed, and grants nothing.
func (p *heldPermissions) acknowledged(held HeldEpoch, sent heldInstant) {
	epoch := held.ID
	end := heldInstant{running: sent.running + heldPermissionFor, custody: sent.custody.Add(heldPermissionFor)}
	if open := time.Unix(held.OpenNotAfter, 0); open.Before(end.custody) {
		end.custody = open
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if old, ok := p.ends[epoch]; ok {
		if old.running > end.running {
			end.running = old.running
		}
		if old.custody.After(end.custody) {
			end.custody = old.custody
		}
	}
	p.ends[epoch] = end
}

// until returns, for an act that uses the epochs, how long it may still be
// made: on each clock the earliest end of their permissions. It is false
// when one of them has no permission. It copies the ends under the table's
// lock and reads no clock.
func (p *heldPermissions) until(epochs ...format3.EpochID) (HeldUntil, bool) {
	if len(epochs) == 0 {
		return HeldUntil{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	until := HeldUntil{Clocks: p.clocks}
	for i, epoch := range epochs {
		end, ok := p.ends[epoch]
		if !ok {
			return HeldUntil{}, false
		}
		if i == 0 || end.running < until.Running {
			until.Running = end.running
		}
		if i == 0 || end.custody.Before(until.Custody) {
			until.Custody = end.custody
		}
	}
	return until, true
}

// has reports whether the instance has a permission for each of the epochs
// at this moment: on both clocks the present is before the end of each. The
// clocks are read once the ends are in hand, after any wait for the lock: a
// check that waited for the table is answered by the time it has it, not by
// the time it asked.
func (p *heldPermissions) has(epochs ...format3.EpochID) bool {
	until, ok := p.until(epochs...)
	return ok && until.lasts()
}

// forget drops the permissions of epochs the keyring no longer holds.
func (p *heldPermissions) forget(held map[format3.EpochID]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for epoch := range p.ends {
		if !held[epoch] {
			delete(p.ends, epoch)
		}
	}
}

// permittedKeys is the held key with the permission in front of it: the
// heldKeys that the format 3 code is given. Every operation takes the ends
// of the permissions of all the epochs it uses (until), refuses with
// errHeldKeyUnavailable when one of them is not held, has no permission or
// has ended, and hands the ends to the keyring, which judges them again
// with its own lock held, right before it uses the key. Then the keyring
// says "not held", and that is "not usable now" as well. Every other error
// is the keyring's, passed on as it is.
type permittedKeys struct {
	keyring     HeldKeyring
	permissions *heldPermissions
}

// until asks the keyring whether it holds each epoch, which may wait for
// the keyring's lock, and then takes the ends of their permissions from the
// table, which may wait for the table's. It decides nothing on a clock: the
// caller does that with the HeldUntil, after its own last wait.
func (k *permittedKeys) until(epoch format3.EpochID, also ...format3.EpochID) (HeldUntil, bool) {
	epochs := make([]format3.EpochID, 0, 1+len(also))
	epochs = append(epochs, epoch)
	for _, other := range also {
		if !containsEpoch(epochs, other) {
			epochs = append(epochs, other)
		}
	}
	for _, held := range epochs {
		if !k.keyring.Has(held) {
			return HeldUntil{}, false
		}
	}
	return k.permissions.until(epochs...)
}

// containsEpoch reports whether the epoch is one of the epochs.
func containsEpoch(epochs []format3.EpochID, epoch format3.EpochID) bool {
	for _, known := range epochs {
		if known == epoch {
			return true
		}
	}
	return false
}

func (k *permittedKeys) permit(epoch format3.EpochID, also ...format3.EpochID) (func() bool, bool) {
	until, ok := k.until(epoch, also...)
	if !ok {
		return nil, false
	}
	return until.lasts, true
}

func (k *permittedKeys) MayUse(epoch format3.EpochID, also ...format3.EpochID) bool {
	until, ok := k.until(epoch, also...)
	return ok && until.lasts()
}

// keyringError turns the keyring's "not held" into the format 3 code's "not
// usable now" and leaves every other error as it is.
func keyringError(err error) error {
	if err != nil && errors.Is(err, ErrHeldEpochNotHeld) {
		return errHeldKeyUnavailable
	}
	return err
}

func (k *permittedKeys) WrapDEK(epoch format3.EpochID, dek, aad []byte) ([]byte, error) {
	until, ok := k.until(epoch)
	if !ok || !until.lasts() {
		return nil, errHeldKeyUnavailable
	}
	wrapped, err := k.keyring.WrapDEK(epoch, until, dek, aad)
	return wrapped, keyringError(err)
}

func (k *permittedKeys) UnwrapDEK(epoch format3.EpochID, wrapped, aad []byte, also ...format3.EpochID) ([]byte, error) {
	until, ok := k.until(epoch, also...)
	if !ok || !until.lasts() {
		return nil, errHeldKeyUnavailable
	}
	dek, err := k.keyring.UnwrapDEK(epoch, until, wrapped, aad)
	return dek, keyringError(err)
}

func (k *permittedKeys) MAC(epoch format3.EpochID, message []byte, also ...format3.EpochID) ([]byte, error) {
	until, ok := k.until(epoch, also...)
	if !ok || !until.lasts() {
		return nil, errHeldKeyUnavailable
	}
	mac, err := k.keyring.MAC(epoch, until, message)
	return mac, keyringError(err)
}
