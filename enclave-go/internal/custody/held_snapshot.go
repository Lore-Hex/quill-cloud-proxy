package custody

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
func (k *Keyring) HeldSnapshot() []EpochHeld {
	now := k.now().Unix()
	k.mu.RLock()
	defer k.mu.RUnlock()
	live := k.liveSortedLocked(now)
	out := make([]EpochHeld, len(live))
	preferred := -1
	for i, epoch := range live {
		out[i] = EpochHeld{Record: epoch.record, Advertised: epoch.advertised && now < epoch.record.SealNotAfter}
		if out[i].Advertised &&
			(preferred < 0 || epoch.record.CreatedAt > out[preferred].Record.CreatedAt) {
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
func (k *Keyring) EpochOfKey(suite, keyID string) (EpochRecord, bool) {
	now := k.now().Unix()
	k.mu.RLock()
	defer k.mu.RUnlock()
	for _, epoch := range k.liveSortedLocked(now) {
		if (suite == SuiteX25519 && keyID == epoch.keys.x25519ID) ||
			(suite == SuiteXWing && keyID == epoch.keys.xwingID) {
			return epoch.record, true
		}
	}
	return EpochRecord{}, false
}
