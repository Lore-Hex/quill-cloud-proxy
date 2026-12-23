package custody

import (
	"bytes"
	"crypto/ed25519"
	"slices"
)

// EpochHeld is a held epoch's record and the advertisement decision already
// made by custody. It contains no key material.
type EpochHeld struct {
	Record EpochRecord
	// Advertised says that the instance offers the epoch for sealing now:
	// custody has already decided to advertise it (the latch is read, never
	// evaluated) and the epoch is inside its seal window, as advertisedLocked
	// reports it.
	Advertised bool
	// Preferred marks the newest advertised epoch still inside its seal
	// window, with ties resolved by the lowest id, as in publicAt.
	Preferred bool
}

// HeldSnapshot returns unexpired held metadata sorted by created_at and id.
// It reads the custody clock once, copies no keys, and neither evaluates nor
// changes advertisement. Open expiry is the same as Has, even before Sweep.
// As in Has, the records and latches are copied under the lock and the clock
// is read after the lock is let go: a call that waited for the keyring is
// answered by the time it has had it, and the clock is not read with the
// keyring locked.
func (k *Keyring) HeldSnapshot() []EpochHeld {
	k.mu.RLock()
	held := make([]EpochHeld, 0, len(k.epochs))
	for _, epoch := range k.epochs {
		held = append(held, EpochHeld{Record: epoch.record, Advertised: epoch.advertised})
	}
	k.mu.RUnlock()
	now := k.now().Unix()
	out := make([]EpochHeld, 0, len(held))
	for _, epoch := range held {
		if now < epoch.Record.OpenNotAfter {
			out = append(out, epoch)
		}
	}
	slices.SortFunc(out, func(a, b EpochHeld) int { return compareRecords(a.Record, b.Record) })
	preferred := -1
	for i := range out {
		out[i].Advertised = out[i].Advertised && now < out[i].Record.SealNotAfter
		if out[i].Advertised &&
			(preferred < 0 || out[i].Record.CreatedAt > out[preferred].Record.CreatedAt) {
			preferred = i
		}
	}
	if preferred >= 0 {
		out[preferred].Preferred = true
	}
	return out
}

// EpochOfKey returns the record of the live epoch whose sealing key of
// the suite has the id. It reads memory and changes nothing: it does not
// evaluate advertisement, and it does not judge the seal window, which a
// caller that must answer for a closed window has to see for itself.
//
// The records of the epochs with the key are copied under the lock and the
// clock is read after the lock is let go, as in Has.
func (k *Keyring) EpochOfKey(suite, keyID string) (EpochRecord, bool) {
	k.mu.RLock()
	var withKey []EpochRecord
	for _, epoch := range k.epochs {
		if (suite == SuiteX25519 && keyID == epoch.keys.x25519ID) ||
			(suite == SuiteXWing && keyID == epoch.keys.xwingID) {
			withKey = append(withKey, epoch.record)
		}
	}
	k.mu.RUnlock()
	now := k.now().Unix()
	// The first live one by created_at and id, as the live epochs are
	// ordered.
	var found EpochRecord
	ok := false
	for _, record := range withKey {
		if now < record.OpenNotAfter && (!ok || compareRecords(record, found) < 0) {
			found, ok = record, true
		}
	}
	return found, ok
}

// ResultSigningKey returns a copy of the result-signing public key of the
// live epoch id, the key its Sign signatures verify under. It reads memory
// and changes nothing, as EpochOfKey; an epoch not held, or at or after its
// open_not_after, is ErrEpochNotHeld.
func (k *Keyring) ResultSigningKey(id EpochID) (ed25519.PublicKey, error) {
	// Copy the public key and its deadline together. As in Has, sample
	// the clock after waiting for the keyring, with the lock released.
	k.mu.RLock()
	epoch, held := k.epochs[id]
	var public ed25519.PublicKey
	var end int64
	if held {
		public, end = bytes.Clone(epoch.keys.resultPublic), epoch.record.OpenNotAfter
	}
	k.mu.RUnlock()
	if !held || k.now().Unix() >= end {
		return nil, ErrEpochNotHeld
	}
	return public, nil
}
