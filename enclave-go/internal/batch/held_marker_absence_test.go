package batch

import (
	"errors"
	"net/http"
	"slices"
	"testing"
)

// A failed marker lookup must neither grant a create nor leave an
// apparent absence for a read that follows it.
func TestSealedCreateAndReadRefuseAmbiguousMarkerAbsence(t *testing.T) {
	f := newSealedFixture(t)
	body, b, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	header, enc := b.ReadHeaders()
	headers := SealedReadHeaders{Sent: true, Header: header, Enc: enc}
	putLostMarker(t, f, b.ID)
	name := lostMarkerName(b.ID)
	marker, ok := f.store.object(name)
	if !ok {
		t.Fatal("missing fixture marker")
	}
	want := []string{summaryNameOf(t, b.ID), name}
	for _, tc := range []struct {
		name   string
		object StoredObject
		err    error
	}{
		{"name", StoredObject{Name: name}, ErrNotFound},
		{"generation", StoredObject{Generation: marker.generation}, ErrNotFound},
		{"data", StoredObject{Data: marker.data}, ErrNotFound},
		{"empty data", StoredObject{Data: []byte{}}, ErrNotFound},
		{"joined", StoredObject{}, errors.Join(ErrNotFound, errStoreDown)},
		{"wrong name", StoredObject{Name: lostMarkerName(heldOtherID), Generation: marker.generation, Data: marker.data}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Only the marker look uses this store. The summary and any
			// further requests go to the fixture's original store.
			f.service.looks.store = &ambiguousSummaryStore{fakeTimedStore: f.store, reply: tc.object, err: tc.err}
			for _, operation := range []string{"create", "read"} {
				clearStoreActivity(f.store)
				var apiErr *APIError
				if operation == "create" {
					var status int
					var answer []byte
					status, answer, apiErr = f.service.CreateSealed(t.Context(), "owner", body)
					if status != 0 || len(answer) != 0 {
						t.Fatal("a failed marker look gave a create answer")
					}
				} else {
					var read *SealedFinishedRead
					read, apiErr = f.service.ReadSealed(t.Context(), "owner", headers, b.ID)
					if read != nil {
						read.Release()
						t.Fatal("a failed marker look started a read")
					}
				}
				wantAPIError(t, operation, apiErr, http.StatusServiceUnavailable, "batch_unavailable")
				if got := storeGets(f.store); !slices.Equal(got, want) {
					t.Fatalf("%s reads = %v, want %v", operation, got, want)
				}
				if len(f.store.puts)+len(f.store.deletes)+len(f.store.lists) != 0 {
					t.Fatalf("%s continued after a failed look", operation)
				}
				if lookups, opened, requests, signed := f.sealed.counts(); lookups+opened+requests+signed != 0 {
					t.Fatalf("%s reached the keyring", operation)
				}
			}
		})
	}
}
