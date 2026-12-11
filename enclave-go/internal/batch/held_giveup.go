package batch

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// Giving a job up (design, "Giving a job up"). This applies to a format 3
// job whose schema the instance knows, on an instance that judges the job's
// epoch lost. It opens nothing. Everything it acts on comes from the
// object's name, which has to be a record's name with a well-formed batch
// id; the id inside the record has to be the same. The marker is the
// decision; the steps here can be taken or repeated by any instance.

// heldReleaseFor: releases for one marker are tried this long, counted from
// the time the marker carries. After that the marker is closed, saying what
// was not released.
const heldReleaseFor = 24 * time.Hour

// heldReleaser releases what a job that is given up still holds outside the
// store, without the job's key. The service hands it in. Every target comes
// from the job's name: nothing a record says is used.
type heldReleaser interface {
	// CancelPoolOrder cancels the Pool order with this id for the owner with
	// this key hash. The control plane refuses a hash that does not own the
	// order. The call can be repeated.
	CancelPoolOrder(ctx context.Context, orderID, ownerHash string) error
	// ReleaseNative releases what a managed job has at the providers of
	// provider-native batches, if it has a provider-native state object:
	// at each provider on the compiled list the job is looked up by the
	// submission token that derives from the batch id, and where it is
	// found a cancel is sent and the files the lookup named are removed.
	// released reports that something was cancelled or removed by this
	// call. complete reports that every lookup gave an answer and every
	// cancel and removal that followed was accepted, or that there was
	// nothing to look up: a lookup that fails or reaches its page limit is
	// not "not found". The call can be repeated.
	ReleaseNative(ctx context.Context, batchID string) (released, complete bool, err error)
}

// heldRecordFacts is what an instance without the key reads from a stored
// job record: nothing in it is authenticated.
type heldRecordFacts struct {
	// envelope reports that the object is a format 3 envelope at all.
	envelope bool
	// schema and epoch are the envelope's.
	schema int64
	epoch  format3.EpochID
	// id is the batch id inside the record, and owner the owner's key hash
	// as the record gives it. Both are empty when the record inside does not
	// read.
	id    string
	owner string
}

// readRecordFacts reads those facts from a stored record. It checks no MAC
// and opens nothing.
func readRecordFacts(stored []byte) heldRecordFacts {
	envelope, ok := format3.ParseEnvelope(stored)
	if !ok {
		return heldRecordFacts{}
	}
	facts := heldRecordFacts{envelope: true, schema: envelope.Schema, epoch: envelope.Epoch}
	var inside struct {
		ID    string `json:"id"`
		Owner string `json:"owner_lookup_hash"`
	}
	if err := json.Unmarshal(envelope.Record, &inside); err == nil {
		facts.id, facts.owner = inside.ID, inside.Owner
	}
	return facts
}

// heldGivingUp takes the steps of giving a job up.
type heldGivingUp struct {
	looks    *heldLooks
	store    ObjectStore
	judge    *heldJudge
	releaser heldReleaser
	// custody is step 1's clock: the time a marker carries, and the clock a
	// marker's age is measured on.
	custody func() time.Time
	logf    func(string, ...any)
	// retries decides which release that failed gets a line.
	retries *heldRetryLines
}

// newHeldGivingUp returns the steps. running is the clock that keeps running
// while the instance is suspended: the hour between two retry lines of one
// job is counted on it.
func newHeldGivingUp(store ObjectStore, judge *heldJudge, releaser heldReleaser, custody func() time.Time, running func() time.Duration, logf func(string, ...any)) *heldGivingUp {
	return &heldGivingUp{
		store: store, judge: judge, releaser: releaser, custody: custody, logf: logf,
		retries: &heldRetryLines{running: running, last: map[string]time.Duration{}},
	}
}

// markable reports whether an active job with this id in its name and these
// facts in its stored record can get a marker at all: the record is a
// format 3 envelope of the schema this image knows, the id inside it is the
// name's and is well formed, and the owner hash has a form. What is not an
// envelope has no schema, and so not the one this image knows.
func markable(batchID string, facts heldRecordFacts) bool {
	if facts.schema != format3.RecordSchema || facts.id != batchID || !format3.ValidOwner(facts.owner) {
		return false
	}
	_, wellFormed := format3.KindOfBatchID(batchID)
	return wellFormed
}

// markActive is the step for an active job that has no marker and whose
// epoch a judgement called lost. batchID is the id in the record's name;
// facts are what the stored record says. The epoch is judged once more, now,
// and only if that judgement says lost as well is the marker written,
// create-only, at phase marked. It returns what is then known of the
// marker: nothing is released before a write or a read has shown it.
//
// Nothing happens, and no judgement is made, for a record that is not
// markable: such a record leads to no marker.
func (g *heldGivingUp) markActive(ctx context.Context, batchID string, facts heldRecordFacts) (heldMarkerLook, error) {
	if !markable(batchID, facts) {
		return heldMarkerLook{state: markerAbsent}, nil
	}
	if g.judge.again(ctx, facts.epoch) != heldLost {
		return heldMarkerLook{state: markerAbsent}, nil
	}
	look, _, err := writeMarker(ctx, g.store, format3.Marker{
		BatchID: batchID, Epoch: facts.epoch, Owner: facts.owner,
		Phase: format3.PhaseMarked, At: g.custody().Unix(),
	})
	g.remember(batchID, look)
	return look, err
}

// markFinished is the step for a finished job that its owner reads, that
// has no marker and whose epoch is judged lost: the marker is written
// closed, create-only. There is nothing to release for a finished job. A
// marker that was already there stays as it is. The read is answered from
// what this returns, once the marker is known to exist.
func (g *heldGivingUp) markFinished(ctx context.Context, batchID string, epoch format3.EpochID, owner string) (heldMarkerLook, error) {
	marker := format3.Marker{
		BatchID: batchID, Epoch: epoch, Owner: owner,
		Phase: format3.PhaseClosed, At: g.custody().Unix(), Released: format3.ReleasedAll,
	}
	look, wrote, err := writeMarker(ctx, g.store, marker)
	if err == nil && wrote {
		g.logLost(marker, heldClosedFinished)
	}
	g.remember(batchID, look)
	return look, err
}

// takeUp is the step for a marker at marked: what can be released without
// the key is released, and then the marker is rewritten to closed at the
// generation that was read. If that generation is gone another instance
// wrote, and what is there now is returned. A marker that is more than 24
// hours old is closed without another try, saying that nothing was released
// by the instance that closes it. A release that fails leaves the marker at
// marked, for the next time it is taken up.
//
// The batch id is the one in the marker's name, which the look carries, and
// nothing else is taken from the marker but the owner hash.
func (g *heldGivingUp) takeUp(ctx context.Context, look heldMarkerLook) (heldMarkerLook, error) {
	g.remember(look.marker.BatchID, look)
	if look.state != markerMarked {
		return look, nil
	}
	marker := look.marker
	now := g.custody()
	if now.Sub(time.Unix(marker.At, 0)) > heldReleaseFor {
		closed, wrote, err := closeMarker(ctx, g.store, look, format3.ReleasedNone, now.Unix())
		if err == nil && wrote {
			g.logLost(closed.marker, heldClosedByAge)
		}
		return closed, err
	}
	released, complete, err := g.release(ctx, marker)
	if err != nil || !complete {
		// Tried again while the marker is at marked.
		reason := heldRetryIncomplete
		if err != nil {
			reason = heldRetryFailed
		}
		g.logRetry(marker, reason)
		return look, err
	}
	closed, wrote, err := closeMarker(ctx, g.store, look, format3.ReleasedAll, now.Unix())
	if err == nil && wrote {
		how := heldClosedNothingFound
		if released {
			how = heldClosedReleased
		}
		g.logLost(closed.marker, how)
	}
	return closed, err
}

// release releases what the job's name calls for.
func (g *heldGivingUp) release(ctx context.Context, marker format3.Marker) (released, complete bool, err error) {
	kind, ok := format3.KindOfBatchID(marker.BatchID)
	if !ok {
		return false, false, nil
	}
	if kind == format3.KindPool {
		// The order whose id is in the batch id.
		orderID := "pool_" + strings.TrimPrefix(marker.BatchID, "batch_pool_")
		if err := g.releaser.CancelPoolOrder(ctx, orderID, marker.Owner); err != nil {
			return false, false, err
		}
		return true, true, nil
	}
	return g.releaser.ReleaseNative(ctx, marker.BatchID)
}

// How a marker came to be closed, as the line batch.key_lost says it.
const (
	// heldClosedFinished: the job was finished; its marker was written
	// closed, and there was nothing to release.
	heldClosedFinished = "finished"
	// heldClosedReleased: something was cancelled or removed, and every
	// lookup, cancel and removal was answered.
	heldClosedReleased = "released"
	// heldClosedNothingFound: every lookup was answered and found nothing to
	// cancel or remove.
	heldClosedNothingFound = "nothing_found"
	// heldClosedByAge: the marker was more than 24 hours old and was closed
	// without another try. The instance that closed it released nothing; it
	// cannot know what earlier tries did.
	heldClosedByAge = "not_released_in_24h"
)

// Why a release will be tried again, as the line batch.key_lost_retry says
// it. Never the text of an error: that can hold what a provider sent.
const (
	heldRetryFailed     = "release_failed"
	heldRetryIncomplete = "release_incomplete"
)

// heldUnsettled names what giving a job up can leave for a person to settle
// (design, "Money"), for the line batch.key_lost. The steps open nothing and
// use no amount, grant or authorization from the record, so the instance
// does not know which of it applies to this job: the line names what can
// apply, by the job's kind and by how its marker was closed.
//
//   - charged_answers_not_refunded: items that were charged and whose
//     answers can no longer be opened. Never refunded by itself.
//   - charged_item_not_stored: an item that was charged and not yet stored
//     when the key went, or that a returning holder ran after the marker.
//   - pool_claimed_work_unpaid: a Pool grant that was claimed, with work done
//     under it: the gateway cannot send its settlement.
//   - pool_order_not_cancelled: the order's cancel was not accepted in 24
//     hours, so its hold was not released by this path.
//   - native_authorizations_unsettled: a provider-native job's
//     authorizations are never settled or refunded by this path.
//   - native_job_may_run_on: a provider-native job that no lookup found runs
//     to its end at the provider, and its files stay there.
//   - native_job_not_cancelled: no lookup and cancel was completed in 24
//     hours.
func heldUnsettled(kind, how string) string {
	if how == heldClosedFinished {
		return "charged_answers_not_refunded"
	}
	left := []string{"charged_answers_not_refunded", "charged_item_not_stored"}
	switch {
	case kind == format3.KindPool && how == heldClosedByAge:
		left = append(left, "pool_claimed_work_unpaid", "pool_order_not_cancelled")
	case kind == format3.KindPool:
		left = append(left, "pool_claimed_work_unpaid")
	case how == heldClosedByAge:
		left = append(left, "native_authorizations_unsettled", "native_job_not_cancelled")
	default:
		left = append(left, "native_authorizations_unsettled", "native_job_may_run_on")
	}
	return strings.Join(left, ",")
}

// logLost writes the one line of a job given up, by the instance whose
// write closed the marker or created it closed: the batch id, the epoch,
// the kind, what the marker says was released, how it came to be closed,
// and what that can leave for a person to settle. Never anything from a
// record. The line is a help, not the record: what is stored in the marker
// is what counts.
func (g *heldGivingUp) logLost(marker format3.Marker, how string) {
	if g.logf == nil {
		return
	}
	kind, _ := format3.KindOfBatchID(marker.BatchID)
	g.logf("batch.key_lost level=error id=%q epoch=%s kind=%q released=%q how=%q unsettled=%q",
		marker.BatchID, marker.Epoch.String(), kind, marker.Released, how, heldUnsettled(kind, how))
}

// logRetry writes the line of a release that failed and will be tried again
// while the marker is at marked: the batch id, the epoch, the kind and one of
// two fixed reasons. At most one line per job an hour.
func (g *heldGivingUp) logRetry(marker format3.Marker, reason string) {
	if g.logf == nil || !g.retries.allow(marker.BatchID) {
		return
	}
	kind, _ := format3.KindOfBatchID(marker.BatchID)
	g.logf("batch.key_lost_retry level=warn id=%q epoch=%s kind=%q reason=%q",
		marker.BatchID, marker.Epoch.String(), kind, reason)
}

// heldRetryLineEvery: a job's retry line is written at most once in this
// time.
const heldRetryLineEvery = time.Hour

// heldRetryLines keeps the retry line to one per job an hour. It remembers
// when each job's line was last written, for an hour, and at most
// heldSearchRemembered jobs. When that many are remembered and none of them
// is an hour old, a further job gets no line: the limit is kept, not the
// line.
type heldRetryLines struct {
	running func() time.Duration

	mu   sync.Mutex
	last map[string]time.Duration
}

// allow reports whether the job's line may be written now, and remembers
// that it was.
func (l *heldRetryLines) allow(batchID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.running()
	if at, ok := l.last[batchID]; ok && now-at < heldRetryLineEvery {
		return false
	}
	if len(l.last) >= heldSearchRemembered {
		for id, at := range l.last {
			if now-at >= heldRetryLineEvery {
				delete(l.last, id)
			}
		}
		if len(l.last) >= heldSearchRemembered {
			return false
		}
	}
	l.last[batchID] = now
	return true
}

func (g *heldGivingUp) remember(batchID string, look heldMarkerLook) {
	if g.looks != nil {
		g.looks.remember(batchID, look)
	}
}
