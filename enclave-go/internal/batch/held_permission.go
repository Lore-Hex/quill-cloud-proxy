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
// that write, not from the moment the answer came. It is measured on two
// clocks and the earlier end counts.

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

// ErrHeldEpochNotHeld is the error of a HeldKeyring's key operation for an
// epoch that Has would say no to at the moment of the operation: the keyring
// does not hold it, or it has reached its open_not_after. An implementation
// returns it as it is or wrapped.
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
//     errors.Is(err, ErrHeldEpochNotHeld) holds.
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
	// WrapDEK, UnwrapDEK and MAC are step 1's operations.
	WrapDEK(epoch format3.EpochID, dek, aad []byte) ([]byte, error)
	UnwrapDEK(epoch format3.EpochID, wrapped, aad []byte) ([]byte, error)
	MAC(epoch format3.EpochID, message []byte) ([]byte, error)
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

// heldInstant is a reading of both clocks.
type heldInstant struct {
	running time.Duration
	custody time.Time
}

func (c HeldClocks) read() heldInstant {
	return heldInstant{running: c.Running(), custody: c.Custody()}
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
// 30 minutes after that moment on each clock. An earlier permission that
// ends later is kept: a permission is never cut short by a later write.
// Nothing is checked here against the present: an answer that came later
// than the 30 minutes records an end that has already passed, and has
// grants nothing.
func (p *heldPermissions) acknowledged(epoch format3.EpochID, sent heldInstant) {
	end := heldInstant{running: sent.running + heldPermissionFor, custody: sent.custody.Add(heldPermissionFor)}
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

// has reports whether the instance has a permission for the epoch at this
// moment: on both clocks the present is before the permission's end. The
// clocks are read once the end is in hand, after any wait for the lock: a
// check that waited for the table is answered by the time it has it, not by
// the time it asked.
func (p *heldPermissions) has(epoch format3.EpochID) bool {
	p.mu.Lock()
	end, ok := p.ends[epoch]
	p.mu.Unlock()
	if !ok {
		return false
	}
	now := p.clocks.read()
	return now.running < end.running && now.custody.Before(end.custody)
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
// heldKeys that the format 3 code is given. Every operation asks at its own
// moment whether the keyring holds the epoch and the instance has a
// permission for it, and refuses with errHeldKeyUnavailable when not. The
// keyring can lose the epoch between that question and its own operation:
// then the keyring says so, and that is "not usable now" as well. Every
// other error is the keyring's, passed on as it is.
type permittedKeys struct {
	keyring     HeldKeyring
	permissions *heldPermissions
}

func (k *permittedKeys) MayUse(epoch format3.EpochID) bool {
	return k.keyring.Has(epoch) && k.permissions.has(epoch)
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
	if !k.MayUse(epoch) {
		return nil, errHeldKeyUnavailable
	}
	wrapped, err := k.keyring.WrapDEK(epoch, dek, aad)
	return wrapped, keyringError(err)
}

func (k *permittedKeys) UnwrapDEK(epoch format3.EpochID, wrapped, aad []byte) ([]byte, error) {
	if !k.MayUse(epoch) {
		return nil, errHeldKeyUnavailable
	}
	dek, err := k.keyring.UnwrapDEK(epoch, wrapped, aad)
	return dek, keyringError(err)
}

func (k *permittedKeys) MAC(epoch format3.EpochID, message []byte) ([]byte, error) {
	if !k.MayUse(epoch) {
		return nil, errHeldKeyUnavailable
	}
	mac, err := k.keyring.MAC(epoch, message)
	return mac, keyringError(err)
}
