package batch

import (
	"context"
	"errors"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

const markerPoolID = "batch_pool_ffeeddccbbaa99887766554433221100"

func markedMarkerFor(id string) format3.Marker {
	return format3.Marker{BatchID: id, Epoch: heldTestEpoch, Owner: heldTestOwner, Phase: format3.PhaseMarked, At: 1800000100}
}

func TestMarkerNames(t *testing.T) {
	if got, want := lostMarkerName(heldTestID), "trustedrouter-batches/v1/lost/"+heldTestID+".json"; got != want {
		t.Errorf("a marker is at %q, want %q", got, want)
	}
	for _, id := range []string{heldTestID, markerPoolID} {
		if got, ok := batchIDOfMarker(lostMarkerName(id)); !ok || got != id {
			t.Errorf("the batch id of %q: %q, %v", lostMarkerName(id), got, ok)
		}
	}
	notMarkers := []string{
		"",
		lostPrefix,
		lostPrefix + ".json",
		lostPrefix + heldTestID,
		lostPrefix + heldTestID + ".json.bak",
		lostPrefix + "batch_XYZ.json",
		lostPrefix + "batch_0011223344556677889AABBCCDDEEFF0.json",
		lostPrefix + "sub/" + heldTestID + ".json",
		lostPrefix + heldTestID + "/x.json",
		activeJobName(heldTestID),
		"trustedrouter-batches/v1/lost" + heldTestID + ".json",
	}
	for _, name := range notMarkers {
		if id, ok := batchIDOfMarker(name); ok {
			t.Errorf("%q counts as the marker of %q", name, id)
		}
	}
}

func TestLookForMarker(t *testing.T) {
	store := newFakeTimedStore()
	ctx := context.Background()

	look, err := lookForMarker(ctx, store, heldTestID)
	if err != nil || look.state != markerAbsent || look.givenUp() {
		t.Fatalf("no marker: %+v, %v", look, err)
	}

	marked := markedMarkerFor(heldTestID)
	data, _ := marked.Encode()
	written, _ := store.Put(ctx, lostMarkerName(heldTestID), data, PutCondition{})
	look, err = lookForMarker(ctx, store, heldTestID)
	if err != nil || look.state != markerMarked || !look.givenUp() || look.marker != marked || look.generation != written.Generation {
		t.Errorf("a marked marker: %+v, %v", look, err)
	}

	closed := marked
	closed.Phase, closed.Released = format3.PhaseClosed, format3.ReleasedNone
	data, _ = closed.Encode()
	if _, err := store.Put(ctx, lostMarkerName(heldTestID), data, PutCondition{Generation: written.Generation}); err != nil {
		t.Fatal(err)
	}
	look, _ = lookForMarker(ctx, store, heldTestID)
	if look.state != markerClosed || !look.givenUp() || look.marker != closed {
		t.Errorf("a closed marker: %+v", look)
	}

	// What does not read as this job's marker authorizes nothing.
	other := markedMarkerFor(heldOtherID)
	otherData, _ := other.Encode()
	unreadable := map[string][]byte{
		"not a marker":                     []byte(`{"v":1}`),
		"empty":                            {},
		"a marker with a space":            append(append([]byte(nil), data...), ' '),
		"another job's marker at the name": otherData,
	}
	for name, stored := range unreadable {
		s := newFakeTimedStore()
		if _, err := s.Put(ctx, lostMarkerName(heldTestID), stored, PutCondition{}); err != nil {
			t.Fatal(err)
		}
		look, err := lookForMarker(ctx, s, heldTestID)
		if err != nil || look.state != markerUnreadable || look.givenUp() || look.generation == 0 {
			t.Errorf("%s: %+v, %v", name, look, err)
		}
	}

	// A storage error is not a look.
	failing := &getFailingStore{fakeTimedStore: store}
	if look, err := lookForMarker(ctx, failing, heldTestID); err == nil || look.givenUp() {
		t.Errorf("a failed read: %+v, %v", look, err)
	}
}

func TestWriteMarkerIsCreateOnlyAndTheStoredOneCounts(t *testing.T) {
	ctx := context.Background()
	marked := markedMarkerFor(heldTestID)

	store := newFakeTimedStore()
	look, wrote, err := writeMarker(ctx, store, marked)
	if err != nil || !wrote || look.state != markerMarked || look.marker != marked || look.generation == 0 {
		t.Fatalf("the first write: %+v, wrote %v, %v", look, wrote, err)
	}
	if len(store.conditions) != 1 || store.conditions[0] != 0 {
		t.Errorf("the marker was written with the conditions %v, want create-only", store.conditions)
	}

	// A marker that was already there stays as it is, and it is what the
	// write returns: here another instance's, already closed.
	closed := marked
	closed.Phase, closed.Released, closed.At = format3.PhaseClosed, format3.ReleasedAll, 1800000999
	store = newFakeTimedStore()
	data, _ := closed.Encode()
	first, _ := store.Put(ctx, lostMarkerName(heldTestID), data, PutCondition{})
	look, wrote, err = writeMarker(ctx, store, marked)
	if err != nil || wrote || look.state != markerClosed || look.marker != closed || look.generation != first.Generation {
		t.Errorf("a marker that was there: %+v, wrote %v, %v", look, wrote, err)
	}
	if object, _ := store.object(lostMarkerName(heldTestID)); object.generation != first.Generation {
		t.Error("a marker that was there was written over")
	}

	// A marker that was already there and says exactly what this call would
	// have written is still not this call's: another instance wrote it.
	store = newFakeTimedStore()
	data, _ = marked.Encode()
	first, _ = store.Put(ctx, lostMarkerName(heldTestID), data, PutCondition{})
	look, wrote, err = writeMarker(ctx, store, marked)
	if err != nil || wrote || look.state != markerMarked || look.marker != marked || look.generation != first.Generation {
		t.Errorf("another instance's marker that says the same: %+v, wrote %v, %v", look, wrote, err)
	}

	// Something unreadable at the name: it is not written over either.
	store = newFakeTimedStore()
	if _, err := store.Put(ctx, lostMarkerName(heldTestID), []byte("x"), PutCondition{}); err != nil {
		t.Fatal(err)
	}
	look, wrote, err = writeMarker(ctx, store, marked)
	if err != nil || wrote || look.state != markerUnreadable {
		t.Errorf("something unreadable at the name: %+v, wrote %v, %v", look, wrote, err)
	}

	// The write happens and its answer is lost: it is written again, the
	// second write finds the first, and the marker is known to exist. No
	// write of this call was acknowledged, so it does not say that it wrote:
	// the marker it read can as well be another instance's.
	store = newFakeTimedStore()
	lost := errors.New("store: no answer")
	answers := 0
	store.afterPut = func(string) error {
		answers++
		if answers == 1 {
			return lost
		}
		return nil
	}
	look, wrote, err = writeMarker(ctx, store, marked)
	if err != nil || wrote || look.state != markerMarked || look.marker != marked {
		t.Errorf("after a lost answer: %+v, wrote %v, %v", look, wrote, err)
	}
	if len(store.puts) != 2 {
		t.Errorf("%d writes after one lost answer, want 2", len(store.puts))
	}

	// No write is ever acknowledged and none lands: after three tries the
	// error comes back, and nothing shows a marker.
	store = newFakeTimedStore()
	store.beforePut = func(string) error { return lost }
	look, wrote, err = writeMarker(ctx, store, marked)
	if !errors.Is(err, lost) || wrote || look.givenUp() || len(store.puts) != heldMarkerWrites {
		t.Errorf("writes that never land: %+v, wrote %v, %v after %d tries", look, wrote, err, len(store.puts))
	}
	if _, ok := store.object(lostMarkerName(heldTestID)); ok {
		t.Error("a write that was refused left a marker")
	}

	// A marker that cannot be stored is not written.
	bad := marked
	bad.Owner = "nobody"
	store = newFakeTimedStore()
	if _, wrote, err := writeMarker(ctx, store, bad); err == nil || wrote || len(store.puts) != 0 {
		t.Errorf("a marker with an owner of no form: wrote %v, %v, %d writes", wrote, err, len(store.puts))
	}
}

func TestCloseMarkerRewritesAtTheGenerationRead(t *testing.T) {
	ctx := context.Background()
	marked := markedMarkerFor(markerPoolID)

	store := newFakeTimedStore()
	look, _, err := writeMarker(ctx, store, marked)
	if err != nil {
		t.Fatal(err)
	}
	closed, wrote, err := closeMarker(ctx, store, look, format3.ReleasedPart, 1800000500)
	if err != nil || !wrote || closed.state != markerClosed || closed.marker.Released != format3.ReleasedPart ||
		closed.marker.At != 1800000500 || closed.marker.Owner != marked.Owner || closed.marker.BatchID != markerPoolID {
		t.Fatalf("closing: %+v, wrote %v, %v", closed, wrote, err)
	}
	if store.conditions[len(store.conditions)-1] != look.generation {
		t.Errorf("the closing write's condition is %d, want the generation read, %d", store.conditions[len(store.conditions)-1], look.generation)
	}
	stored, _ := lookForMarker(ctx, store, markerPoolID)
	if stored.state != markerClosed || stored.marker != closed.marker {
		t.Errorf("what is stored after closing: %+v", stored)
	}

	// Closing what is closed, absent or unreadable does nothing.
	writes := len(store.puts)
	for _, state := range []heldMarkerLook{closed, {state: markerAbsent}, {state: markerUnreadable, generation: 5}} {
		if got, wrote, err := closeMarker(ctx, store, state, format3.ReleasedAll, 1800000600); err != nil || wrote || got.state != state.state {
			t.Errorf("closing a marker in state %d: %+v, wrote %v, %v", state.state, got, wrote, err)
		}
	}
	if len(store.puts) != writes {
		t.Error("a marker that was not at marked was written")
	}

	// Another instance closed it first: the generation read is gone, nothing
	// is written over, and what is there is returned.
	store = newFakeTimedStore()
	look, _, _ = writeMarker(ctx, store, marked)
	theirs, _, err := closeMarker(ctx, store, look, format3.ReleasedAll, 1800000700)
	if err != nil {
		t.Fatal(err)
	}
	mine, wrote, err := closeMarker(ctx, store, look, format3.ReleasedNone, 1800000800)
	if err != nil || wrote || mine.state != markerClosed || mine.marker != theirs.marker {
		t.Errorf("closing after another instance closed: %+v, wrote %v, %v", mine, wrote, err)
	}
	// The same when this call would have written exactly what the other
	// instance wrote, in the same second: what is stored says nothing about
	// who stored it.
	same, wrote, err := closeMarker(ctx, store, look, format3.ReleasedAll, 1800000700)
	if err != nil || wrote || same.marker != theirs.marker {
		t.Errorf("closing with the same values after another instance closed: %+v, wrote %v, %v", same, wrote, err)
	}

	// A write that fails for another reason is an error, and the marker
	// stays at marked.
	store = newFakeTimedStore()
	look, _, _ = writeMarker(ctx, store, marked)
	store.beforePut = func(string) error { return errors.New("store: unavailable") }
	if _, wrote, err := closeMarker(ctx, store, look, format3.ReleasedAll, 1800000900); err == nil || wrote {
		t.Errorf("a failed closing write: wrote %v, %v", wrote, err)
	}
	store.beforePut = nil
	if stored, _ := lookForMarker(ctx, store, markerPoolID); stored.state != markerMarked {
		t.Errorf("after a failed closing write the marker is in state %d", stored.state)
	}
}
