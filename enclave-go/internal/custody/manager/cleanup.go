package manager

import (
	"context"
	"time"
)

type cleanupLoopState struct {
	tick int
}

type cleanupPrefix struct {
	prefix  string
	maxSize int64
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
func (m *Manager) hasDeleteBudget() bool {
	now := m.now()
	m.deleteMu.Lock()
	defer m.deleteMu.Unlock()
	m.pruneDeleteTimesLocked(now)
	return len(m.deleteTimes) < cleanupMaxDeletes
}

// allowDelete consumes one slot of the manager-wide 100/minute deletion budget.
func (m *Manager) allowDelete() bool {
	now := m.now()
	m.deleteMu.Lock()
	defer m.deleteMu.Unlock()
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
	now := m.now()
	m.deleteMu.Lock()
	defer m.deleteMu.Unlock()
	if len(m.pendingDeletes) == 0 {
		return pendingDelete{}, false
	}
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

func (m *Manager) nextPendingDeleteWake(now time.Time) (time.Time, bool) {
	m.deleteMu.Lock()
	defer m.deleteMu.Unlock()
	if len(m.pendingDeletes) == 0 {
		return time.Time{}, false
	}
	m.pruneDeleteTimesLocked(now)
	if len(m.deleteTimes) < cleanupMaxDeletes {
		return now, true
	}
	return m.deleteTimes[0].Add(deleteRateWindow), true
}

func (m *Manager) drainPendingDeletes(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		item, ok := m.popPendingDeleteIfAllowed()
		if !ok {
			return
		}
		delErr := m.store.Delete(ctx, item.name, item.generation)
		if ctx.Err() != nil {
			return
		}
		if delErr != nil {
			m.counts.addOpError(item.op)
		}
	}
}

func (m *Manager) cleanupLoop(ctx context.Context) {
	nextSweepAt := m.now().Add(sweepInterval)
	for {
		if ctx.Err() != nil {
			return
		}
		m.drainPendingDeletes(ctx)
		if ctx.Err() != nil {
			return
		}
		now := m.now()
		if !now.Before(nextSweepAt) {
			m.sweepAndClean(ctx)
			if ctx.Err() != nil {
				return
			}
			nextSweepAt = m.now().Add(sweepInterval)
		}

		now = m.now()
		nextWake := nextSweepAt
		if availAt, hasPending := m.nextPendingDeleteWake(now); hasPending && availAt.Before(nextWake) {
			nextWake = availAt
		}
		delay := nextWake.Sub(now)
		if delay <= 0 {
			continue
		}
		timer := time.NewTimer(delay)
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

func (m *Manager) sweepAndClean(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}

	destroyed := m.keyringRef.Sweep()
	for _, id := range destroyed {
		m.logf("custody.epoch_destroyed epoch_id=%s", id.String())
	}
	if len(destroyed) > 0 {
		m.wakeDoc()
	}

	// Empty the retirement delete queue first before scanning prefixes.
	m.drainPendingDeletes(ctx)
	if ctx.Err() != nil {
		return
	}

	prefixes := [3]cleanupPrefix{
		{prefix: prefixRequests, maxSize: maxRequestObjectBytes},
		{prefix: prefixResponses, maxSize: maxResponseObjectBytes},
		{prefix: prefixLocks, maxSize: maxLockObjectBytes},
	}
	start := m.cleanupState.tick % len(prefixes)
	m.cleanupState.tick++

	for offset := 0; offset < len(prefixes); offset++ {
		if ctx.Err() != nil || !m.hasDeleteBudget() {
			return
		}
		target := prefixes[(start+offset)%len(prefixes)]
		objects, err := m.store.List(ctx, target.prefix, "", cleanupListLimit)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			m.counts.addOpError("cleanup_list")
			continue
		}
		now := m.now()
		for _, obj := range objects {
			if ctx.Err() != nil {
				return
			}
			tooOld := now.Sub(obj.Created) > cleanupMaxAge
			tooLarge := obj.Size > target.maxSize
			if !tooOld && !tooLarge {
				continue
			}
			if !m.allowDelete() {
				return
			}
			delErr := m.store.Delete(ctx, obj.Name, obj.Generation)
			if ctx.Err() != nil {
				return
			}
			if delErr != nil {
				m.counts.addOpError("cleanup_delete")
			}
		}
	}
}
