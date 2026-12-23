package batch

import (
	"context"
	"errors"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// lookForSummary reads the final summary of the sealed job with this batch
// id, at sealedfmt.SummaryName: its stored bytes, or found false when there
// is none. Only an exact not-found response with no object proves absence.
//
// Nothing is kept. A job that has no summary at one look may have one at the
// next, so every read with the two headers looks again; and only the name is
// checked here. A read hands the summary on as stored, and the client
// checks it (docs/design/sealed-batches-step-3.md, "The finished-answers
// branch").
func lookForSummary(ctx context.Context, store ObjectStore, batchID string) ([]byte, bool, error) {
	name, err := sealedfmt.SummaryName(batchID)
	if err != nil {
		return nil, false, err
	}
	stored, err := store.Get(ctx, name)
	if err == ErrNotFound && stored.Name == "" && stored.Data == nil && stored.Generation == 0 {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if stored.Name != name {
		return nil, false, errors.New("batch: summary returned under a different name")
	}
	return stored.Data, true, nil
}
