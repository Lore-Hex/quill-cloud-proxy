package batch

import (
	"context"
	"encoding/json"
	"strings"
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
	store    ObjectStore
	judge    *heldJudge
	releaser heldReleaser
	// custody is step 1's clock: the time a marker carries, and the clock a
	// marker's age is measured on.
	custody func() time.Time
	logf    func(string, ...any)
}

// markActive is the step for an active job that has no marker and whose
// epoch a judgement called lost. batchID is the id in the record's name;
// facts are what the stored record says. The epoch is judged once more, now,
// and only if that judgement says lost as well is the marker written,
// create-only, at phase marked. It returns what is then known of the
// marker: nothing is released before a write or a read has shown it.
//
// Nothing happens for a record that is not a format 3 envelope of a schema
// this image knows, whose id is not the name's, or whose owner hash has no
// form: such a record leads to no marker.
func (g *heldGivingUp) markActive(ctx context.Context, batchID string, facts heldRecordFacts) (heldMarkerLook, error) {
	// What is not an envelope has no schema, and so not the one this image
	// knows.
	if facts.schema != format3.RecordSchema || facts.id != batchID || !format3.ValidOwner(facts.owner) {
		return heldMarkerLook{state: markerAbsent}, nil
	}
	if _, wellFormed := format3.KindOfBatchID(batchID); !wellFormed {
		return heldMarkerLook{state: markerAbsent}, nil
	}
	if g.judge.again(ctx, facts.epoch) != heldLost {
		return heldMarkerLook{state: markerAbsent}, nil
	}
	look, _, err := g.write(ctx, format3.Marker{
		BatchID: batchID, Epoch: facts.epoch, Owner: facts.owner,
		Phase: format3.PhaseMarked, At: g.custody().Unix(),
	})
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
	look, ours, err := g.write(ctx, marker)
	if err == nil && ours {
		g.logLost(marker, "nothing to release: the job was finished")
	}
	return look, err
}

// write creates a marker and reports whether the marker now stored is the
// one this call wrote.
func (g *heldGivingUp) write(ctx context.Context, marker format3.Marker) (heldMarkerLook, bool, error) {
	look, err := writeMarker(ctx, g.store, marker)
	if err != nil {
		return heldMarkerLook{}, false, err
	}
	return look, look.givenUp() && look.marker == marker, nil
}

// takeUp is the step for a marker at marked: what can be released without
// the key is released, and then the marker is rewritten to closed at the
// generation that was read. If that generation is gone another instance
// wrote, and what is there now is returned. A marker that is more than 24
// hours old is closed without another try, saying that not all was
// released. A release that fails leaves the marker at marked, for the next
// time it is taken up.
//
// The batch id is the one in the marker's name, which the look carries, and
// nothing else is taken from the marker but the owner hash.
func (g *heldGivingUp) takeUp(ctx context.Context, look heldMarkerLook) (heldMarkerLook, error) {
	if look.state != markerMarked {
		return look, nil
	}
	marker := look.marker
	now := g.custody()
	if now.Sub(time.Unix(marker.At, 0)) > heldReleaseFor {
		closed, err := closeMarker(ctx, g.store, look, format3.ReleasedNone, now.Unix())
		if err == nil && closed.state == markerClosed && closed.marker.At == now.Unix() && closed.marker.Released == format3.ReleasedNone {
			g.logLost(closed.marker, "not released in 24 hours")
		}
		return closed, err
	}
	released, complete, err := g.release(ctx, marker)
	if err != nil || !complete {
		// Tried again while the marker is at marked.
		return look, err
	}
	what := format3.ReleasedAll
	closed, err := closeMarker(ctx, g.store, look, what, now.Unix())
	if err == nil && closed.state == markerClosed && closed.marker.At == now.Unix() && closed.marker.Released == what {
		note := "nothing to release"
		if released {
			note = "released"
		}
		g.logLost(closed.marker, note)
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

// logLost writes the one line of a job given up: the batch id, the epoch,
// the kind, and what was released. Never anything from a record. The line
// is a help, not the record: what is stored in the marker is what counts.
func (g *heldGivingUp) logLost(marker format3.Marker, released string) {
	if g.logf == nil {
		return
	}
	kind, _ := format3.KindOfBatchID(marker.BatchID)
	g.logf("batch.key_lost level=error id=%q epoch=%s kind=%q released=%q note=%q",
		marker.BatchID, marker.Epoch.String(), kind, marker.Released, released)
}
