package manager

import (
	"context"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// Shadow fact reporting (docs/design/sealed-batches.md, "What shadow reports"
// and Appendix B, "Shadow fact snapshot"). A boot's facts are signed with the
// identity pinned for the process and the current verified peer token, and
// each snapshot is created as a new object in the reporting bucket: one at
// every UTC hour mark, and one closed snapshot at the orderly exit.

// ErrShadowCard means a shadow fact snapshot cannot be signed now: custody
// has not started, or no peer token with valid verified evidence is at hand.
// A missing or expired card means no sample.
var ErrShadowCard = errors.New("manager: a shadow snapshot needs a started identity and a valid peer token")

// ShadowSnapshot signs one sample of this boot's shadow facts and returns the
// name of its object in the reporting bucket and its bytes. It signs with the
// identity pinned for the process and the last peer token verified for it,
// which has to be valid now as a possession answer's token is. It performs no
// I/O, mints no token and waits for no loop.
func (m *Manager) ShadowSnapshot(minute int64, facts uint32) (string, []byte, error) {
	if m.keyring.Load() == nil || m.identity == nil { // publishes identity and clock
		return "", nil, ErrShadowCard
	}
	card := m.card.Load()
	if !m.tokenValid(card) {
		return "", nil, ErrShadowCard
	}
	snapshot, err := custody.BuildShadowSnapshot(m.identity, card.token, minute, facts)
	if err != nil {
		return "", nil, err
	}
	name, err := custody.ShadowSnapshotName(m.identity.BootID(), minute, facts)
	if err != nil {
		return "", nil, err
	}
	return name, snapshot, nil
}

// ShadowReportStore creates objects in the reporting bucket. Create makes a
// new object only when the name is unused (ifGenerationMatch=0), and returns
// ErrExists when it is taken. Prepare readies the next Create without
// writing anything, such as by fetching its credential: Close calls it while
// the boot's batch work joins, so that the closed write does not wait for it
// afterwards.
type ShadowReportStore interface {
	Create(ctx context.Context, name string, data []byte) (generation int64, err error)
	Prepare(ctx context.Context) error
}

// ShadowReports publishes one boot's shadow fact snapshots. Every write creates
// a new object under its own name and ends within shadowReportWriteLimit. A
// name already taken, or an answer that did not come, is a failed attempt: it
// is never retried or replaced, and the next mark has a name of its own. There
// is no startup, bit-change or catch-up write, and nothing waits for a report:
// it runs on its own goroutine with its own store and token gate.
type ShadowReports struct {
	manager *Manager
	facts   func() uint32
	store   ShadowReportStore
}

// ReportShadowFacts returns the publisher of this boot's snapshots. facts is
// one atomic load of the boot's 26 exported facts; store is the reporting
// bucket's create-only client, bound to this boot's names.
func (m *Manager) ReportShadowFacts(facts func() uint32, store ShadowReportStore) *ShadowReports {
	return &ShadowReports{manager: m, facts: facts, store: store}
}

// PublishHourly publishes the periodic snapshots until ctx ends. It waits for
// the next UTC hour mark by the platform clock and samples there as
// custody.ShadowHourSample says: a tick whose two clock readings around its
// one load of the facts are not both the mark's first minute is skipped, so a
// late tick is never labelled with the mark it missed. The first mark is the
// first one after PublishHourly begins.
func (r *ShadowReports) PublishHourly(ctx context.Context) {
	last := int64(-1)
	for {
		mark := r.nextMark(last)
		if !r.waitForMark(ctx, mark) {
			return
		}
		r.publishMark(ctx, mark)
		last = mark
	}
}

// nextMark is the first minute of the next UTC hour after the platform
// clock's present minute and after the last mark taken.
func (r *ShadowReports) nextMark(last int64) int64 {
	next := int64(0)
	if seconds := r.manager.opts.Now().Unix(); seconds >= 0 {
		next = (seconds/60/shadowReportMarkMinutes + 1) * shadowReportMarkMinutes
	}
	return max(next, last+shadowReportMarkMinutes)
}

// waitForMark waits until the platform clock reaches the mark's first second.
func (r *ShadowReports) waitForMark(ctx context.Context, mark int64) bool {
	at := time.Unix(mark*60, 0)
	for {
		wait := at.Sub(r.manager.opts.Now())
		if wait <= 0 {
			return ctx.Err() == nil
		}
		if !r.manager.waitLoop(ctx, "shadow_reports", wait) {
			return false
		}
	}
}

// publishMark takes the sample of one hour mark and writes it.
func (r *ShadowReports) publishMark(ctx context.Context, mark int64) {
	facts, ok := custody.ShadowHourSample(r.manager.opts.Now, mark, r.facts)
	if !ok {
		r.manager.logf("custody.shadow_report kind=hour outcome=skipped")
		return
	}
	name, snapshot, err := r.manager.ShadowSnapshot(mark, facts)
	if err != nil {
		r.manager.logf("custody.shadow_report kind=hour outcome=no_card")
		return
	}
	r.write(ctx, "hour", name, snapshot)
}

// Close ends the boot's reporting at its orderly exit. stop has to end the
// boot's batch work and report whether all of it joined; only after it has
// does Close set closed (setClosed), take the closed sample, sign it and
// write it once, as the boot's one closed object. While stop waits, the
// store prepares that write (Prepare), within one write's limit; a panic in
// the preparation is logged and the write goes on without it. When stop
// does not join before ctx's deadline less one write, closed stays at no and
// nothing is written: the collector then finds the end of the boot
// unreported. Close reports whether the closed object was written.
func (r *ShadowReports) Close(ctx context.Context, stop func(context.Context) bool, setClosed func()) bool {
	joinCtx := ctx
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		joinCtx, cancel = context.WithDeadline(ctx, deadline.Add(-shadowReportWriteLimit))
		defer cancel()
	}
	prepareCtx, cancelPrepare := context.WithTimeout(ctx, shadowReportWriteLimit)
	prepared := make(chan struct{})
	go func() {
		defer close(prepared)
		// A panic in the preparation loses only the preparation: the write
		// fetches its own credential.
		defer func() {
			if recover() != nil {
				r.manager.logf("custody.shadow_report kind=closed outcome=prepare_panic")
			}
		}()
		_ = r.store.Prepare(prepareCtx)
	}()
	defer func() {
		cancelPrepare()
		<-prepared
	}()
	if !stop(joinCtx) {
		r.manager.logf("custody.shadow_report kind=closed outcome=not_joined")
		return false
	}
	setClosed()
	// The facts cannot change any more, so a second pair of clock readings
	// can only find a minute that holds still.
	minute, facts, ok := custody.ShadowClosedSample(r.manager.opts.Now, r.facts)
	if !ok {
		minute, facts, ok = custody.ShadowClosedSample(r.manager.opts.Now, r.facts)
	}
	if !ok {
		r.manager.logf("custody.shadow_report kind=closed outcome=skipped")
		return false
	}
	name, snapshot, err := r.manager.ShadowSnapshot(minute, facts)
	if err != nil {
		r.manager.logf("custody.shadow_report kind=closed outcome=no_card")
		return false
	}
	return r.write(ctx, "closed", name, snapshot)
}

// write creates one snapshot object, once, and logs how it went.
func (r *ShadowReports) write(ctx context.Context, kind, name string, snapshot []byte) bool {
	writeCtx, cancel := context.WithTimeout(ctx, shadowReportWriteLimit)
	defer cancel()
	_, err := r.store.Create(writeCtx, name, snapshot)
	outcome := "written"
	switch {
	case err == nil:
	case errors.Is(err, ErrExists):
		outcome = "conflict"
	default:
		outcome = "failed"
	}
	r.manager.logf("custody.shadow_report kind=%s outcome=%s", kind, outcome)
	return err == nil
}
