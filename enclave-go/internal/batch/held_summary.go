package batch

import (
	"context"
	"errors"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// lookForSummary reads the final summary of the sealed job with this batch
// id, at sealedfmt.SummaryName: the stored object, its bytes and its
// generation, or found false when there is none. Only an exact not-found
// response with no object proves absence.
//
// Nothing is kept. A job that has no summary at one look may have one at the
// next, so every read with the two headers looks again; and only the name is
// checked here. A read hands the summary on as stored, and the client
// checks it (docs/design/sealed-batches-step-3.md, "The finished-answers
// branch"). A worker checks it before anything it writes or deletes rests on
// it, and replaces at its generation what does not check ("Finishing a
// sealed job").
func lookForSummary(ctx context.Context, store ObjectStore, batchID string) (StoredObject, bool, error) {
	name, err := sealedfmt.SummaryName(batchID)
	if err != nil {
		return StoredObject{}, false, err
	}
	stored, err := store.Get(ctx, name)
	if definitelyAbsent(stored, err) {
		return StoredObject{}, false, nil
	}
	if err != nil {
		return StoredObject{}, false, err
	}
	if stored.Name != name {
		return StoredObject{}, false, errors.New("batch: summary returned under a different name")
	}
	return stored, true, nil
}

// definitelyAbsent reports whether a store's answer to a Get proves that
// there is nothing under the name: the bare not-found error, and no object
// with it.
func definitelyAbsent(stored StoredObject, err error) bool {
	return err == ErrNotFound && stored.Name == "" && stored.Data == nil && stored.Generation == 0
}
