package manager

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// summaryCounters accumulates rate-limited log counts that are emitted once a
// minute by summaryLoop. All methods hold the mutex only while updating small
// maps and never call Logf under the lock.
type summaryCounters struct {
	mu                  sync.Mutex
	handoffRefusals     map[string]int
	listRefusals        map[string]int
	opErrors            map[string]int
	requestsPublished   int
	mergeCapacityCount  int
	epochConflictCount  int
	epochConflictSample []string
	createRefusalAt     map[string]time.Time
}

func newSummaryCounters() *summaryCounters {
	return &summaryCounters{
		handoffRefusals: map[string]int{},
		listRefusals:    map[string]int{},
		opErrors:        map[string]int{},
		createRefusalAt: map[string]time.Time{},
	}
}

func (c *summaryCounters) addHandoffRefusal(reason string) {
	if reason == "" {
		reason = "unknown"
	}
	c.mu.Lock()
	c.handoffRefusals[reason]++
	c.mu.Unlock()
}

func (c *summaryCounters) addListRefusal(reason string) {
	if reason == "" {
		reason = "unknown"
	}
	c.mu.Lock()
	c.listRefusals[reason]++
	c.mu.Unlock()
}

func (c *summaryCounters) addOpError(op string) {
	if op == "" {
		op = "unknown"
	}
	c.mu.Lock()
	c.opErrors[op]++
	c.mu.Unlock()
}

func (c *summaryCounters) addRequestPublished() {
	c.mu.Lock()
	c.requestsPublished++
	c.mu.Unlock()
}

func (c *summaryCounters) addMergeCapacity(n int) {
	if n <= 0 {
		return
	}
	c.mu.Lock()
	c.mergeCapacityCount += n
	c.mu.Unlock()
}

func (c *summaryCounters) addEpochConflict(epochID string) {
	c.mu.Lock()
	c.epochConflictCount++
	if epochID != "" && len(c.epochConflictSample) < maxConflictLogSamples {
		dup := false
		for _, existing := range c.epochConflictSample {
			if existing == epochID {
				dup = true
				break
			}
		}
		if !dup {
			c.epochConflictSample = append(c.epochConflictSample, epochID)
		}
	}
	c.mu.Unlock()
}

// shouldLogCreateRefusal reports whether a Keyring.Create refusal for reason
// may be logged at now (at most once per reason per 10 minutes).
func (c *summaryCounters) shouldLogCreateRefusal(reason string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if last, ok := c.createRefusalAt[reason]; ok && now.Sub(last) < createRefusalLogInterval {
		return false
	}
	c.createRefusalAt[reason] = now
	return true
}

type summarySnapshot struct {
	handoffRefusals     map[string]int
	listRefusals        map[string]int
	opErrors            map[string]int
	requestsPublished   int
	mergeCapacityCount  int
	epochConflictCount  int
	epochConflictSample []string
}

func (c *summaryCounters) drain() summarySnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	snap := summarySnapshot{
		requestsPublished:   c.requestsPublished,
		mergeCapacityCount:  c.mergeCapacityCount,
		epochConflictCount:  c.epochConflictCount,
		epochConflictSample: c.epochConflictSample,
	}
	c.requestsPublished = 0
	c.mergeCapacityCount = 0
	c.epochConflictCount = 0
	c.epochConflictSample = nil
	if len(c.handoffRefusals) > 0 {
		snap.handoffRefusals = c.handoffRefusals
		c.handoffRefusals = map[string]int{}
	}
	if len(c.listRefusals) > 0 {
		snap.listRefusals = c.listRefusals
		c.listRefusals = map[string]int{}
	}
	if len(c.opErrors) > 0 {
		snap.opErrors = c.opErrors
		c.opErrors = map[string]int{}
	}
	return snap
}

func formatCountsLine(event string, counts map[string]int) string {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(event)
	for _, k := range keys {
		b.WriteByte(' ')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(strconv.Itoa(counts[k]))
	}
	return b.String()
}

func (m *Manager) flushSummary() {
	snap := m.counts.drain()
	if snap.requestsPublished > 0 {
		m.logf("custody.request_published count=%d", snap.requestsPublished)
	}
	if len(snap.handoffRefusals) > 0 {
		m.logf("%s", formatCountsLine("custody.handoff_refused", snap.handoffRefusals))
	}
	if len(snap.listRefusals) > 0 {
		m.logf("%s", formatCountsLine("custody.list_refused", snap.listRefusals))
	}
	if snap.mergeCapacityCount > 0 {
		m.logf("custody.capacity op=merge count=%d", snap.mergeCapacityCount)
	}
	if snap.epochConflictCount > 0 {
		if len(snap.epochConflictSample) > 0 {
			m.logf("custody.epoch_conflict count=%d samples=%s",
				snap.epochConflictCount, strings.Join(snap.epochConflictSample, ","))
		} else {
			m.logf("custody.epoch_conflict count=%d", snap.epochConflictCount)
		}
	}
	if len(snap.opErrors) > 0 {
		ops := make([]string, 0, len(snap.opErrors))
		for op := range snap.opErrors {
			ops = append(ops, op)
		}
		sort.Strings(ops)
		for _, op := range ops {
			m.logf("custody.error op=%s count=%d", op, snap.opErrors[op])
		}
	}
}

// summaryLoop flushes the counters once a minute. It waits a fixed interval
// and reads no clock: a platform clock that stands still or steps back, which
// holds every deadline of the other loops, does not change its pace.
func (m *Manager) summaryLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		m.loopPass("summary")
		if !m.waitLoop(ctx, "summary", summaryLogInterval) {
			return
		}
		m.flushSummary()
	}
}
