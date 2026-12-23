package batch

import (
	"context"
	"errors"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// The marker of a job given up (design, "Giving a job up"). The marker is
// the decision: lost/<batch id>.json, beside active/ and jobs/, written
// create-only. Once it exists the job is given up for good, whatever happens
// afterwards. It is not authenticated: whoever takes one up takes the batch
// id from the marker's name, which has to be well formed, and nothing from
// the marker but the owner's key hash and its phase.

// lostPrefix is where the markers are, for managed and Pool jobs alike: the
// two kinds of batch id never coincide.
const lostPrefix = "trustedrouter-batches/v1/lost/"

// lostMarkerName is the name of the marker of the job with this batch id.
func lostMarkerName(batchID string) string {
	return lostPrefix + batchID + ".json"
}

// batchIDOfMarker returns the batch id that a marker's name carries, if the
// name is that of a marker and the id is well formed.
func batchIDOfMarker(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, lostPrefix)
	if !ok {
		return "", false
	}
	id, ok := strings.CutSuffix(rest, ".json")
	if !ok {
		return "", false
	}
	if _, wellFormed := format3.KindOfBatchID(id); !wellFormed {
		return "", false
	}
	return id, true
}

// heldMarkerState is what a look for a job's marker found.
type heldMarkerState int

const (
	// markerAbsent: there is no marker under the job's name.
	markerAbsent heldMarkerState = iota
	// markerUnreadable: something is there that is not this job's marker in
	// its one spelling. It authorizes no release, and a read of the job is
	// answered with batch_state_invalid.
	markerUnreadable
	// markerMarked: the job is given up and what can be released without
	// the key may not have been released yet.
	markerMarked
	// markerClosed: the job is given up and nothing is left to do.
	markerClosed
)

// heldMarkerLook is one look for a job's marker.
type heldMarkerLook struct {
	state heldMarkerState
	// marker is the marker as stored, when the state is marked or closed.
	// Its batch id is the one the name carries.
	marker format3.Marker
	// generation is the stored object's, when anything is there.
	generation int64
}

// givenUp reports whether the look saw that the job is given up: a marker
// that reads, in either phase.
func (l heldMarkerLook) givenUp() bool {
	return l.state == markerMarked || l.state == markerClosed
}

// lookForMarker reads the marker of the job with this batch id.
// Only an exact not-found response with no object proves absence.
// A failed look gives no clearance to read or create the job.
func lookForMarker(ctx context.Context, store ObjectStore, batchID string) (heldMarkerLook, error) {
	name := lostMarkerName(batchID)
	stored, err := store.Get(ctx, name)
	if err == ErrNotFound && stored.Name == "" && stored.Data == nil && stored.Generation == 0 {
		return heldMarkerLook{state: markerAbsent}, nil
	}
	if err != nil {
		return heldMarkerLook{}, err
	}
	if stored.Name != name {
		return heldMarkerLook{}, errors.New("batch: marker returned under a different name")
	}
	return readMarkerObject(batchID, stored), nil
}

// readMarkerObject judges a stored object as the marker of the job with this
// batch id. The id comes from the name it was read under: a marker that
// names another id is not this job's marker.
func readMarkerObject(batchID string, stored StoredObject) heldMarkerLook {
	marker, err := format3.ParseMarker(stored.Data)
	if err != nil || marker.BatchID != batchID {
		return heldMarkerLook{state: markerUnreadable, generation: stored.Generation}
	}
	state := markerMarked
	if marker.Phase == format3.PhaseClosed {
		state = markerClosed
	}
	return heldMarkerLook{state: state, marker: marker, generation: stored.Generation}
}

// writeMarker creates a job's marker, create-only. If a marker is already
// there, it reads it and returns what it says: a marker that was already
// there stays as it is. If the write gives no answer it writes again, up to
// three times in all; nothing is released until a write or a read shows the
// marker, so when none does the error is returned and nothing follows.
//
// wrote reports that the store acknowledged a write of this call: this call
// created the marker. A marker that was read after the store refused the
// create is not known to be this call's, also when it says the same: it can
// be an earlier attempt's write whose answer was lost, and it can be another
// instance's.
func writeMarker(ctx context.Context, store ObjectStore, marker format3.Marker) (look heldMarkerLook, wrote bool, err error) {
	data, err := marker.Encode()
	if err != nil {
		return heldMarkerLook{}, false, err
	}
	name := lostMarkerName(marker.BatchID)
	var lastErr error
	for attempt := 0; attempt < heldMarkerWrites; attempt++ {
		written, err := store.Put(ctx, name, data, PutCondition{Generation: 0})
		if err == nil {
			return readMarkerObject(marker.BatchID, StoredObject{Name: name, Data: data, Generation: written.Generation}), true, nil
		}
		if errors.Is(err, ErrPrecondition) {
			// Something is at the name: this write of an earlier attempt, or
			// another instance's marker. What is stored is what counts.
			look, lookErr := lookForMarker(ctx, store, marker.BatchID)
			if lookErr != nil {
				return heldMarkerLook{}, false, lookErr
			}
			if look.state == markerAbsent {
				// Gone again between the write and the read: nothing shows
				// the marker.
				lastErr = err
				continue
			}
			return look, false, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return heldMarkerLook{}, false, lastErr
}

// heldMarkerWrites: a marker write that gets no answer is made this many
// times in all.
const heldMarkerWrites = 3

// closeMarker rewrites a marker that is at marked to closed, at the
// generation the look read, saying what was released. If that generation is
// gone, another instance wrote: it reads again and returns what is there.
//
// wrote reports that the store acknowledged this call's write: this call
// closed the marker. A closed marker that was read after the store refused
// the write was closed by somebody else, also when it says the same.
func closeMarker(ctx context.Context, store ObjectStore, look heldMarkerLook, released string, at int64) (after heldMarkerLook, wrote bool, err error) {
	if look.state != markerMarked {
		return look, false, nil
	}
	closed := look.marker
	closed.Phase = format3.PhaseClosed
	closed.Released = released
	closed.At = at
	data, err := closed.Encode()
	if err != nil {
		return heldMarkerLook{}, false, err
	}
	name := lostMarkerName(closed.BatchID)
	written, err := store.Put(ctx, name, data, PutCondition{Generation: look.generation})
	if errors.Is(err, ErrPrecondition) {
		after, err = lookForMarker(ctx, store, closed.BatchID)
		return after, false, err
	}
	if err != nil {
		return heldMarkerLook{}, false, err
	}
	return heldMarkerLook{state: markerClosed, marker: closed, generation: written.Generation}, true, nil
}
