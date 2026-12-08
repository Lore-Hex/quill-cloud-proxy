package manager

import "context"

type cleanupLoopState struct {
	tick int
}

type cleanupPrefix struct {
	prefix  string
	maxSize int64
}

func (m *Manager) cleanupLoop(ctx context.Context) {
	for {
		if !waitTimer(ctx, sweepInterval) {
			return
		}
		m.sweepAndClean(ctx)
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

	prefixes := [3]cleanupPrefix{
		{prefix: prefixRequests, maxSize: maxRequestObjectBytes},
		{prefix: prefixResponses, maxSize: maxResponseObjectBytes},
		{prefix: prefixLocks, maxSize: maxLockObjectBytes},
	}
	start := m.cleanupState.tick % len(prefixes)
	m.cleanupState.tick++

	deleted := 0
	for offset := 0; offset < len(prefixes); offset++ {
		if ctx.Err() != nil || deleted >= cleanupMaxDeletes {
			return
		}
		target := prefixes[(start+offset)%len(prefixes)]
		objects, err := m.opts.Store.List(ctx, target.prefix, "", cleanupListLimit)
		if err != nil {
			if ctx.Err() == nil {
				m.counts.addOpError("cleanup_list")
			}
			continue
		}
		now := m.now()
		for _, obj := range objects {
			if ctx.Err() != nil || deleted >= cleanupMaxDeletes {
				return
			}
			tooOld := now.Sub(obj.Created) > cleanupMaxAge
			tooLarge := obj.Size > target.maxSize
			if !tooOld && !tooLarge {
				continue
			}
			if delErr := m.opts.Store.Delete(ctx, obj.Name, obj.Generation); delErr != nil {
				if ctx.Err() == nil {
					m.counts.addOpError("cleanup_delete")
				}
			}
			deleted++
		}
	}
}
