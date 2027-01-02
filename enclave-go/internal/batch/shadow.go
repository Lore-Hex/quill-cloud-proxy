package batch

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// Shadow (docs/design/sealed-batches.md, "Shadow"). A job created while the
// storage switch is at shadow is a job of today's format in every respect
// that decides anything: today's code reads it, works on it and finishes it
// through the cloud key service. Beside it the instance writes what format 3
// would have had: the manifest, the same data keys wrapped under the job's
// epoch, and a MAC of each record. An instance that may use the epoch checks
// what it finds beside a job it reads or works on, and counts the result.
// No result changes what the instance does, and nothing fails here that
// would not fail with the switch off.
//
// With the switch off none of this runs: s.shadow is nil, every function of
// these files returns at once, and the service is today's.

// The storage switch's values (cmd/enclave, sealedStorageMode).
const (
	StorageModeOff    = "off"
	StorageModeShadow = "shadow"
	StorageModeHeld   = "held"
)

// ShadowOperation is the operation in which an observation is made. The
// first six are the operations of the design's counts and facts; the last
// is the task that looks for jobs, which only judges epochs.
type ShadowOperation uint8

const (
	ShadowCreate ShadowOperation = iota
	ShadowRead
	ShadowClaim
	ShadowRewrite
	ShadowFinishing
	// ShadowRecovery: a start that found a finished job under its active
	// name finishes it (recovery after a stop between two writes).
	ShadowRecovery
	// ShadowSearch: the task that looks for jobs, which judges the epochs of
	// jobs whose epoch the keyring does not hold. It is not one of the
	// operations of the coverage cells.
	ShadowSearch
	shadowOperations
)

// ShadowKind is the kind of a job.
type ShadowKind uint8

const (
	ShadowManaged ShadowKind = iota
	ShadowPool
	shadowKinds
)

// ShadowOutcome is what one observation found. Each value but ShadowEntered
// and ShadowReady moves one of the service's own counts by one.
type ShadowOutcome uint8

const (
	// ShadowEntered: a check beside a job begins; its result is not known
	// yet. Every check that is begun ends in exactly one of ShadowOK,
	// ShadowNoneNoEpoch, ShadowNoneNoManifest, ShadowNoneNotUsable,
	// ShadowMissing, ShadowFailed, ShadowUnknownSchema or ShadowSelfStopped,
	// or in nothing when its storage read fails or an operation of the held
	// key fails for a reason of its own, which says nothing about the job.
	// A note written in place of a field begins one too: it ends in the
	// note's reason, after ShadowSelfStopped when the instance stopped
	// itself.
	ShadowEntered ShadowOutcome = iota
	// ShadowCreated: a create in shadow begins (the count created). It comes
	// before anything else of the create.
	ShadowCreated
	// ShadowReady: a create's choice of epoch found one usable for that
	// create, before the manifest is written. Not a count.
	ShadowReady
	// ShadowNoEpochAtCreate and ShadowNoManifestAtCreate: a create found no
	// usable epoch, or could not write the manifest.
	ShadowNoEpochAtCreate
	ShadowNoManifestAtCreate
	// ShadowOK: a check beside a job agreed (side_ok).
	ShadowOK
	// ShadowNoneNoEpoch, ShadowNoneNoManifest and ShadowNoneNotUsable: a note
	// was met or written, by its reason (side_none). A check that could not
	// be made because the instance's keyring does not hold the job's epoch
	// counts as ShadowNoneNotUsable: held would have answered with a retry.
	ShadowNoneNoEpoch
	ShadowNoneNoManifest
	ShadowNoneNotUsable
	// ShadowMissing: a record or an artifact of a shadow job has no field at
	// all (side_missing).
	ShadowMissing
	// ShadowFailed: a field is there and does not check (side_failed).
	ShadowFailed
	// ShadowUnknownSchema: a record's field of a schema this image does not
	// know; it is not checked. Counted apart from side_failed.
	ShadowUnknownSchema
	// ShadowSelfStopped: the keyring held the job's epoch and the instance
	// had no permission for it (self_stopped).
	ShadowSelfStopped
	// ShadowWouldGiveUp: the job's epoch was judged lost; once per job and
	// process (would_give_up).
	ShadowWouldGiveUp
	shadowOutcomes
)

// ShadowObservation is one observation: fixed values of the call site and
// of the check's result, nothing from a job.
type ShadowObservation struct {
	Operation ShadowOperation
	Kind      ShadowKind
	Outcome   ShadowOutcome
}

// ShadowObserver is told every observation. It is the hook of the reporting
// piece ("What shadow reports"), which keeps its own facts.
//
// ObserveShadow is called on the goroutine that makes the observation, before
// the service moves its own count and before that goroutine goes on, from
// many goroutines at once. It must not wait for anything, must not call back
// into the service, and must not keep anything beyond the observation's
// values.
type ShadowObserver interface {
	ObserveShadow(ShadowObservation)
}

// shadowRuntime is the shadow state of one service. It exists only when the
// service was configured with the switch at shadow.
type shadowRuntime struct {
	observer ShadowObserver
	counts   [shadowOutcomes][shadowOperations][shadowKinds]atomic.Uint64
	// absent remembers the batch ids whose manifest the store said is not
	// there: a job without a side field and without a manifest was created
	// before shadow, and keeps neither for its whole life.
	absent shadowAbsent
}

func newShadowRuntime(observer ShadowObserver) *shadowRuntime {
	return &shadowRuntime{observer: observer, absent: shadowAbsent{limit: shadowAbsentRemembered, ids: map[string]struct{}{}}}
}

// observe tells the observer and then moves the count. The three values are
// fixed values of the call site.
func (r *shadowRuntime) observe(op ShadowOperation, kind ShadowKind, outcome ShadowOutcome) {
	if op >= shadowOperations || kind >= shadowKinds || outcome >= shadowOutcomes {
		return
	}
	if r.observer != nil {
		r.observer.ObserveShadow(ShadowObservation{Operation: op, Kind: kind, Outcome: outcome})
	}
	r.counts[outcome][op][kind].Add(1)
}

// shadowCountsEvery: the counts are logged, and set back to zero, this often.
const shadowCountsEvery = time.Minute

// logCounts writes one batch.custody line every interval (a minute,
// shadowCountsEvery) until ctx ends.
func (r *shadowRuntime) logCounts(ctx context.Context, every time.Duration, logf func(string, ...any)) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			panicguard.Step("batch_custody", "", func() { logf("%s", r.countsLine()) })
		}
	}
}

// take returns the count of one outcome since the last line, summed over the
// given operations (all of them when none is given) and both kinds, and sets
// what it read back to zero.
func (r *shadowRuntime) take(outcome ShadowOutcome, ops ...ShadowOperation) uint64 {
	if len(ops) == 0 {
		for op := range shadowOperations {
			ops = append(ops, op)
		}
	}
	var sum uint64
	for _, op := range ops {
		for kind := range shadowKinds {
			sum += r.counts[outcome][op][kind].Swap(0)
		}
	}
	return sum
}

// countsLine is the batch.custody line: the counts since the last line, and
// nothing else. No job, epoch, key or customer is named in it.
func (r *shadowRuntime) countsLine() string {
	return fmt.Sprintf("batch.custody created=%d no_epoch_at_create=%d no_manifest_at_create=%d "+
		"side_ok_create=%d side_ok_read=%d side_ok_claim=%d side_ok_rewrite=%d side_ok_finishing=%d side_ok_recovery=%d "+
		"side_none_no_epoch=%d side_none_no_manifest=%d side_none_not_usable=%d "+
		"side_missing=%d side_failed=%d side_unknown_schema=%d self_stopped=%d would_give_up=%d",
		r.take(ShadowCreated), r.take(ShadowNoEpochAtCreate), r.take(ShadowNoManifestAtCreate),
		r.take(ShadowOK, ShadowCreate), r.take(ShadowOK, ShadowRead), r.take(ShadowOK, ShadowClaim),
		r.take(ShadowOK, ShadowRewrite), r.take(ShadowOK, ShadowFinishing), r.take(ShadowOK, ShadowRecovery),
		r.take(ShadowNoneNoEpoch), r.take(ShadowNoneNoManifest), r.take(ShadowNoneNotUsable),
		r.take(ShadowMissing), r.take(ShadowFailed), r.take(ShadowUnknownSchema), r.take(ShadowSelfStopped),
		r.take(ShadowWouldGiveUp))
}

// shadowAbsentRemembered: at most this many batch ids without a manifest are
// remembered. One that was forgotten costs one more read.
const shadowAbsentRemembered = 10000

// shadowAbsent is a bounded set of batch ids, the oldest forgotten first.
type shadowAbsent struct {
	limit int
	mu    sync.Mutex
	ids   map[string]struct{}
	order []string
}

func (a *shadowAbsent) has(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.ids[id]
	return ok
}

func (a *shadowAbsent) add(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.ids[id]; ok {
		return
	}
	a.ids[id] = struct{}{}
	a.order = append(a.order, id)
	for len(a.order) > a.limit {
		delete(a.ids, a.order[0])
		a.order = a.order[1:]
	}
}

// shadowJob is what this instance knows of one shadow job's side, for one
// operation: from its create, or from the record it loaded. It does not
// change once it is made, and the goroutines of the operation share it.
type shadowJob struct {
	batchID string
	kind    ShadowKind
	// note is set exactly when this instance has no verified context of the
	// job: no_epoch for a job created without an epoch, and no_manifest for
	// every other one, whose manifest was not written, did not check, could
	// not be read, or was not opened because the epoch was not usable then.
	// It is the note a writer gives each object of the job, except while the
	// job's epoch is not usable at the moment of the write: then the note is
	// not_usable (shadowNote).
	note string
	// epoch is the job's epoch, when the record or the manifest names one.
	epoch    format3.EpochID
	hasEpoch bool
	// held is the job's verified context: its manifest, made by this
	// instance or opened under the epoch and found to name this job, with
	// the owner whose content keys are wrapped. A writer makes a real field
	// only with it. It is nil exactly when note is set.
	held *heldJob
}

// shadowKindOf returns the kind of a batch id's form.
func shadowKindOf(batchID string) ShadowKind {
	if kind, ok := format3.KindOfBatchID(batchID); ok && kind == format3.KindPool {
		return ShadowPool
	}
	return ShadowManaged
}

// shadowManifestName is where a job's manifest is stored.
func shadowManifestName(batchID string) string {
	if shadowKindOf(batchID) == ShadowPool {
		return auctionManifestObjectName(batchID)
	}
	return manifestObjectName(batchID)
}

// The shadow job of an operation travels in its context, with the operation,
// as a format 3 job's storageOperation does. Only the format 2 branches of
// sealArtifact, openArtifact, putObject and recordWriteMatches read it.
type shadowContextKey struct{}

type shadowValue struct {
	job *shadowJob
	op  ShadowOperation
}

// shadowContext returns ctx carrying the job's side for the operation. A nil
// job (the switch is off, or the job has neither a field nor a manifest)
// carries nothing: it takes away a side that ctx carried, and returns ctx as
// it is when there is none.
func shadowContext(ctx context.Context, job *shadowJob, op ShadowOperation) context.Context {
	if job == nil {
		if value, ok := ctx.Value(shadowContextKey{}).(shadowValue); !ok || value.job == nil {
			return ctx
		}
		return context.WithValue(ctx, shadowContextKey{}, shadowValue{})
	}
	return context.WithValue(ctx, shadowContextKey{}, shadowValue{job: job, op: op})
}

// shadowAs returns ctx with the side it carries now counted under another
// operation.
func shadowAs(ctx context.Context, op ShadowOperation) context.Context {
	value, ok := ctx.Value(shadowContextKey{}).(shadowValue)
	if !ok || value.job == nil || value.op == op {
		return ctx
	}
	return context.WithValue(ctx, shadowContextKey{}, shadowValue{job: value.job, op: op})
}

// shadowFrom returns the side ctx carries, if any, for the job with this
// batch id. A side of another job is never used.
func (s *Service) shadowFrom(ctx context.Context, batchID string) (*shadowJob, ShadowOperation) {
	if s.shadow == nil {
		return nil, 0
	}
	value, ok := ctx.Value(shadowContextKey{}).(shadowValue)
	if !ok || value.job == nil || value.job.batchID != batchID {
		return nil, 0
	}
	return value.job, value.op
}
