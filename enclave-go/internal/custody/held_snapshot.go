package custody

// EpochHeld is a held epoch's record and the advertisement decision already
// made by custody. It contains no key material.
type EpochHeld struct {
	Record EpochRecord
	// Advertised is the stored latch, including after the seal window ends.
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
		out[i] = EpochHeld{Record: epoch.record, Advertised: epoch.advertised}
		if epoch.advertised && now < epoch.record.SealNotAfter &&
			(preferred < 0 || epoch.record.CreatedAt > out[preferred].Record.CreatedAt) {
			preferred = i
		}
	}
	if preferred >= 0 {
		out[preferred].Preferred = true
	}
	return out
}
