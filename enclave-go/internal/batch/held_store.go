package batch

import (
	"context"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// What the holder marks and the loss rule need from the store beyond
// ObjectStore (design, "When an epoch counts as lost"): the store's own time
// for a write and for each listed object. Every time that decides anything
// there is one of these; an instance's own clock decides nothing. And what
// the two tasks that walk a prefix need: a listing that begins behind a
// name.

// TimedObject is an object's name, its generation, and the time the store
// recorded for exactly that generation.
type TimedObject struct {
	Name       string
	Generation int64
	Stored     time.Time
}

// TimedStore is an ObjectStore that also reports the store's times and
// lists a prefix from a name on.
type TimedStore interface {
	ObjectStore
	// PutTimed writes like Put and returns the generation written and the
	// time the store recorded for exactly that generation. A write whose
	// answer does not carry both is an error: the object may have been
	// written all the same.
	PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error)
	// ListTimed lists like List, with each entry's generation and that time.
	// An entry whose name, generation or time is missing or does not parse
	// fails the whole listing: a listing that left such an entry out would
	// say less than the store holds.
	ListTimed(ctx context.Context, prefix string, limit int, pageToken string) ([]TimedObject, string, error)
	// ListAfter lists objects under prefix whose names come behind the name
	// after in the store's order of names, in that order, at most limit of
	// them. An empty after is the beginning of the prefix. It takes no page
	// token and keeps nothing between calls: a caller goes on by passing the
	// last name it was given, so going on never depends on a listing that
	// was made earlier.
	//
	// more reports that the store has further names under the prefix behind
	// the last one returned. When more is true at least one object is
	// returned. Every name returned is under the prefix, behind after and
	// behind the name before it. An entry whose name or generation is
	// missing or does not parse, or whose name is not under the prefix or
	// not in order, fails the whole listing.
	ListAfter(ctx context.Context, prefix, after string, limit int) (objects []ObjectMeta, more bool, err error)
}

const (
	// holdersPrefix is where the holder marks are, beside active/ and jobs/.
	holdersPrefix = "trustedrouter-batches/v1/holders/"
	// clockMarksPrefix is where each instance's clock mark is. "clock" is
	// not an epoch id, so the prefix is no epoch's.
	clockMarksPrefix = holdersPrefix + "clock/"
)

// epochMarksPrefix is where the holder marks of one epoch are.
func epochMarksPrefix(epoch format3.EpochID) string {
	return holdersPrefix + epoch.String() + "/"
}

// holderMarkName is the mark that the instance with this worker id writes
// for an epoch its keyring holds.
func holderMarkName(epoch format3.EpochID, workerID string) string {
	return epochMarksPrefix(epoch) + workerID + ".json"
}

// clockMarkName is the mark that the instance with this worker id writes in
// any case. Its time is the store's "now" for a judgement.
func clockMarkName(workerID string) string {
	return clockMarksPrefix + workerID + ".json"
}
