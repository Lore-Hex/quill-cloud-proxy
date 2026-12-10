package manager

import (
	"context"
	"time"
)

type cleanupKind int

const (
	cleanupNone cleanupKind = iota
	cleanupRetire
	cleanupAge
)

type ageStepKind int

const (
	ageStepNone ageStepKind = iota
	ageStepList
	ageStepDelete
)

type agePassState struct {
	active       bool
	startPrefix  int
	prefixOffset int
	listed       bool
	pending      []ObjectInfo
}

type cleanupLoopState struct {
	tick    int
	agePass agePassState
	lastRan cleanupKind
}

const cleanupPrefixCount = 3

type cleanupPrefix struct {
	prefix  string
	maxSize int64
}

func cleanupPrefixes() [cleanupPrefixCount]cleanupPrefix {
	return [cleanupPrefixCount]cleanupPrefix{
		{prefix: prefixRequests, maxSize: maxRequestObjectBytes},
		{prefix: prefixResponses, maxSize: maxResponseObjectBytes},
		{prefix: prefixLocks, maxSize: maxLockObjectBytes},
	}
}

type pendingDelete struct {
	name       string
	generation int64
	op         string
}

func (m *Manager) enqueueDeletes(items []pendingDelete) {
	if len(items) == 0 {
		return
	}
	m.deleteMu.Lock()
	added := false
	for _, item := range items {
		if len(m.pendingDeletes) >= maxPendingDeletes {
			break
		}
		m.pendingDeletes = append(m.pendingDeletes, item)
		added = true
	}
	m.deleteMu.Unlock()
	if added {
		select {
		case m.deleteWakeCh <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) hasPendingDeletes() bool {
	m.deleteMu.Lock()
	has := len(m.pendingDeletes) > 0
	m.deleteMu.Unlock()
	return has
}

func (m *Manager) pruneDeleteTimesLocked(now time.Time) {
	kept := m.deleteTimes[:0]
	for _, at := range m.deleteTimes {
		if now.Sub(at) < deleteRateWindow {
			kept = append(kept, at)
		}
	}
	m.deleteTimes = kept
}

// hasDeleteBudget reports whether at least one slot remains in the rolling
// manager-wide 100/minute deletion budget.
func (m *Manager) hasDeleteBudget(now time.Time) bool {
	m.deleteMu.Lock()
	defer m.deleteMu.Unlock()
	m.pruneDeleteTimesLocked(now)
	return len(m.deleteTimes) < cleanupMaxDeletes
}

// Reservations sample under deleteMu, after any sweep or lock wait, so a slot
// cannot age out before a minute has passed since it was taken.
// allowDelete consumes one slot of the manager-wide 100/minute deletion budget.
func (m *Manager) allowDelete() bool {
	m.deleteMu.Lock()
	defer m.deleteMu.Unlock()
	now := m.now()
	m.pruneDeleteTimesLocked(now)
	if len(m.deleteTimes) >= cleanupMaxDeletes {
		return false
	}
	m.deleteTimes = append(m.deleteTimes, now)
	return true
}

// popPendingDeleteIfAllowed pops the oldest queued deletion and consumes one
// slot of the manager-wide deletion budget atomically.
func (m *Manager) popPendingDeleteIfAllowed() (pendingDelete, bool) {
	m.deleteMu.Lock()
	defer m.deleteMu.Unlock()
	if len(m.pendingDeletes) == 0 {
		return pendingDelete{}, false
	}
	now := m.now()
	m.pruneDeleteTimesLocked(now)
	if len(m.deleteTimes) >= cleanupMaxDeletes {
		return pendingDelete{}, false
	}
	item := m.pendingDeletes[0]
	copy(m.pendingDeletes, m.pendingDeletes[1:])
	m.pendingDeletes[len(m.pendingDeletes)-1] = pendingDelete{}
	m.pendingDeletes = m.pendingDeletes[:len(m.pendingDeletes)-1]
	m.deleteTimes = append(m.deleteTimes, now)
	return item, true
}

// nextDeleteSlotAt returns the earliest instant at or after now when a slot in
// the shared 100/minute deletion budget will be available.
func (m *Manager) nextDeleteSlotAt(now time.Time) time.Time {
	m.deleteMu.Lock()
	defer m.deleteMu.Unlock()
	m.pruneDeleteTimesLocked(now)
	if len(m.deleteTimes) < cleanupMaxDeletes {
		return now
	}
	return m.deleteTimes[0].Add(deleteRateWindow)
}

func (s *cleanupLoopState) startAgePass() {
	s.agePass = agePassState{
		active:      true,
		startPrefix: s.tick % cleanupPrefixCount,
	}
	s.tick++
}

func (s *cleanupLoopState) nextAgeStep() ageStepKind {
	if !s.agePass.active {
		return ageStepNone
	}
	if !s.agePass.listed {
		return ageStepList
	}
	if len(s.agePass.pending) > 0 {
		return ageStepDelete
	}
	return ageStepNone
}

func (s *cleanupLoopState) currentAgeTarget() cleanupPrefix {
	prefixes := cleanupPrefixes()
	return prefixes[(s.agePass.startPrefix+s.agePass.prefixOffset)%len(prefixes)]
}

func (s *cleanupLoopState) advanceAgePrefix() {
	s.agePass.prefixOffset++
	s.agePass.listed = false
	s.agePass.pending = nil
	if s.agePass.prefixOffset >= cleanupPrefixCount {
		s.agePass = agePassState{}
	}
}

func (s *cleanupLoopState) popAgePending() ObjectInfo {
	obj := s.agePass.pending[0]
	s.agePass.pending[0] = ObjectInfo{}
	s.agePass.pending = s.agePass.pending[1:]
	if len(s.agePass.pending) == 0 {
		s.advanceAgePrefix()
	}
	return obj
}

func (m *Manager) runKeyringSweep() {
	destroyed := m.keyringRef.Sweep()
	for _, id := range destroyed {
		m.logf("custody.epoch_destroyed epoch_id=%s", id.String())
	}
	if len(destroyed) > 0 {
		m.wakeDoc()
	}
}

func (m *Manager) stepAgePassList(ctx context.Context, s *cleanupLoopState, now time.Time) {
	target := s.currentAgeTarget()
	objects, err := m.store.List(ctx, target.prefix, "", cleanupListLimit)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		m.counts.countOpError("cleanup_list")
		s.advanceAgePrefix()
		return
	}
	var eligible []ObjectInfo
	for _, obj := range objects {
		tooOld := now.Sub(obj.Created) > cleanupMaxAge
		tooLarge := obj.Size > target.maxSize
		if tooOld || tooLarge {
			eligible = append(eligible, obj)
		}
	}
	if len(eligible) == 0 {
		s.advanceAgePrefix()
		return
	}
	s.agePass.listed = true
	s.agePass.pending = eligible
}

// cleanupLoop schedules one store call at a time across three duties:
//   - periodic Keyring.Sweep (local, checked before every store call so it runs
//     at most one store call late);
//   - queued retirement deletions from requestsOutLoop;
//   - the incremental age/size cleanup pass over the three drop prefixes.
//
// When both a queued retirement delete and an age-pass step are allowed, they
// alternate one for one. All deletions share the 100/minute manager-wide limit.
func (m *Manager) cleanupLoop(ctx context.Context) {
	s := &m.cleanupState
	nextSweepAt := m.now().Add(sweepInterval)
	for {
		if ctx.Err() != nil {
			return
		}

		// Before every store call, check whether the sweep's time has come.
		m.loopPass("cleanup")
		now := m.now()
		if !now.Before(nextSweepAt) {
			m.runKeyringSweep()
			if !s.agePass.active {
				s.startAgePass()
			}
			nextSweepAt = nextSweepAt.Add(sweepInterval)
			if !nextSweepAt.After(now) {
				nextSweepAt = now.Add(sweepInterval)
			}
		}
		if ctx.Err() != nil {
			return
		}

		retireHasWork := m.hasPendingDeletes()
		ageStep := s.nextAgeStep()
		hasBudget := m.hasDeleteBudget(now)

		retireReady := retireHasWork && hasBudget
		ageReady := ageStep == ageStepList || (ageStep == ageStepDelete && hasBudget)

		var chosen cleanupKind
		switch {
		case retireReady && ageReady:
			if s.lastRan == cleanupRetire {
				chosen = cleanupAge
			} else {
				chosen = cleanupRetire
			}
		case retireReady:
			chosen = cleanupRetire
		case ageReady:
			chosen = cleanupAge
		}

		switch chosen {
		case cleanupRetire:
			item, ok := m.popPendingDeleteIfAllowed()
			if !ok {
				if !m.waitLoop(ctx, "cleanup", loopWaitFloor) {
					return
				}
				continue
			}
			s.lastRan = cleanupRetire
			delErr := m.store.Delete(ctx, item.name, item.generation)
			if ctx.Err() != nil {
				return
			}
			if delErr != nil {
				switch item.op {
				case "delete_request":
					m.counts.countOpError("delete_request")
				case "delete_response":
					m.counts.countOpError("delete_response")
				default:
					m.counts.countOpError("cleanup_delete")
				}
			}
			continue

		case cleanupAge:
			if ageStep == ageStepList {
				s.lastRan = cleanupAge
				m.stepAgePassList(ctx, s, now)
				continue
			}
			if !m.allowDelete() {
				if !m.waitLoop(ctx, "cleanup", loopWaitFloor) {
					return
				}
				continue
			}
			s.lastRan = cleanupAge
			obj := s.popAgePending()
			delErr := m.store.Delete(ctx, obj.Name, obj.Generation)
			if ctx.Err() != nil {
				return
			}
			if delErr != nil {
				m.counts.countOpError("cleanup_delete")
			}
			continue
		}

		// Neither duty can run a store call right now: sleep until the next
		// sweep time or the next available delete budget slot, whichever is first.
		nextWake := nextSweepAt
		if retireHasWork || ageStep == ageStepDelete {
			if availAt := m.nextDeleteSlotAt(now); availAt.Before(nextWake) {
				nextWake = availAt
			}
		}
		// This idle path performs no store I/O; productive steps start another
		// pass. Local sweep/lock time can delay reclamation, which is safe:
		// core operations reject expired keys and ages are judged conservatively.
		// Keep the pass sample for the sweep/budget wake, not reservation times.
		timer := m.loopTimer("cleanup", nextWake.Sub(now))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-m.deleteWakeCh:
			timer.Stop()
		case <-timer.C:
		}
	}
}
