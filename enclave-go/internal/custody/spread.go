package custody

// An epoch is advertised for sealing only once it has spread. This file holds
// that rule: what an instance remembers about where an epoch is held and
// which regions it hears from, and when it starts to offer an epoch to
// clients. None of it is an input to who may receive a key.

// advertisedLocked reports whether this instance advertises the epoch for
// sealing at now, and latches the answer once it is yes. An epoch is
// advertised only inside its seal window. It starts to be advertised when
// it has spread and canAdvertise is true (the instance is neither draining nor
// under boot hold), and from then on stays advertised whatever is heard later.
func (k *Keyring) advertisedLocked(epoch *heldEpoch, now int64, canAdvertise bool) bool {
	if now >= epoch.record.SealNotAfter {
		return false
	}
	if !epoch.advertised && canAdvertise && k.spreadLocked(epoch, now) {
		epoch.advertised = true
	}
	return epoch.advertised
}

// spreadLocked reports whether an epoch may start to be advertised at now.
// Both must hold: this instance has held it for at least 30 minutes, or the
// epoch was made at least 12 hours ago; and for every region from which a
// valid request was seen in the last 30 minutes, a holder of the epoch is
// known in that region, this instance's own region being covered by itself.
// An instance that hears from nobody therefore advertises a new epoch after
// the 30 minutes.
//
// The 30 minutes are the time a new epoch is given to spread. An old one has
// had it, so a new instance that imports one does not wait them out again.
//
// What is known about holders is evidence from the past: it says that the
// epoch was held in a region when an instance there signed, and it is kept
// for as long as the epoch is. It does not expire, on purpose.
func (k *Keyring) spreadLocked(epoch *heldEpoch, now int64) bool {
	if now-epoch.heldSince < advertiseAfterSeconds && now-epoch.record.CreatedAt < oldEpochSeconds {
		return false
	}
	if k.unheard && now-k.unheardAt <= heardWindowSeconds {
		return false
	}
	for region, at := range k.heard {
		if now-at > heardWindowSeconds {
			continue
		}
		if region == k.selfRegion {
			continue
		}
		if _, known := epoch.regions[region]; !known {
			return false
		}
	}
	return true
}

// heardRequest records a request from another boot that passed the holder's
// checks 1 to 6, whether or not it is then answered: a valid request was
// seen from its sender's region at now, and that region holds every epoch
// the request lists in have. Evidence without a region is ignored.
func (k *Keyring) heardRequest(region string, have []EpochID, now int64) {
	if region == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.rememberHeardLocked(region, now)
	for _, id := range have {
		if epoch, err := k.liveLocked(id, now); err == nil {
			epoch.knownIn(region)
		}
	}
}

// rememberHeardLocked records that a valid request came from region at now.
func (k *Keyring) rememberHeardLocked(region string, now int64) {
	if _, known := k.heard[region]; !known && len(k.heard) >= maxHeardRegions {
		for old, at := range k.heard {
			if now-at > heardWindowSeconds {
				delete(k.heard, old)
			}
		}
		if len(k.heard) >= maxHeardRegions {
			// The region cannot be remembered, so it cannot be checked
			// either: nothing starts to be advertised for a while.
			k.unheard, k.unheardAt = true, now
			return
		}
	}
	k.heard[region] = now
}

// knownIn records that a holder of the epoch is known in region.
func (e *heldEpoch) knownIn(region string) {
	if region == "" {
		return
	}
	if _, known := e.regions[region]; known {
		return
	}
	if len(e.regions) >= maxKnownRegions {
		return
	}
	e.regions[region] = struct{}{}
}

// regionOf returns the region of a zone: the zone without its last
// "-<letter>" part, as us-central1 for us-central1-a. A zone of any other
// shape has no region and gives "".
func regionOf(zone string) string {
	n := len(zone)
	if n < 3 || n > maxZoneLength {
		return ""
	}
	if zone[n-2] != '-' || zone[n-1] < 'a' || zone[n-1] > 'z' {
		return ""
	}
	region := zone[:n-2]
	for i := 0; i < len(region); i++ {
		c := region[i]
		switch {
		case c >= 'a' && c <= 'z':
		case (c >= '0' && c <= '9' || c == '-') && i > 0:
		default:
			return ""
		}
	}
	return region
}
