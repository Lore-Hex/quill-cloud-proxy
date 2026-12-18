package batch

import (
	"errors"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// This file and the other held_*.go files are the format 3 half of the batch
// service (docs/design/sealed-batches.md, "Step 2: storage"). They use the
// held key through heldKeys. What they refer to is pinned by a test
// (held_source_test.go): of this package's declarations outside these files,
// only the ones on its list, none of which is today's protector or its key
// service or leads to them; and of other packages, only the ones on its
// list. The test is about what these files refer to. What is handed to them
// from outside (the keys behind heldKeys, a function that reads the store)
// is the caller's, and the test says nothing about it.

// heldKeys is the held key (step 1) as the format 3 code uses it. Nothing in
// this package imports a custody package: the gateway's main package supplies
// the keyring, and this package puts the permission in front of it.
//
// What an implementation has to keep to:
//
//   - It is safe for use by many goroutines at once.
//   - MayUse and permit answer from memory. They do not call back into their
//     caller. The function permit returns reads only clocks, so that a
//     caller may ask it with a lock of its own held.
//   - MayUse decides once, for all the epochs it is given together, after
//     whatever it waits for itself, on both clocks.
//   - Each key operation asks for itself, at the moment it is made, whether
//     the instance may use the epoch and every other epoch it is given (its
//     keyring holds them and it has a permission for each), after every wait
//     of its own, right before the key is used. If not, it does nothing and
//     returns an error for which errors.Is(err, errHeldKeyUnavailable)
//     holds. The caller goes by that error and by no later answer of MayUse:
//     a permission that comes back afterwards does not change what the
//     operation said.
//   - Any other error of UnwrapDEK means that the operation was made and the
//     wrapped bytes are not a data key wrapped under that epoch with that
//     additional data. Any other error of WrapDEK or MAC means that the
//     operation itself failed (no randomness, for one) and says nothing
//     about the epoch or about anything stored.
//   - It keeps none of the slices it is given and changes none. What it
//     returns belongs to the caller alone: the caller may zero it at once.
type heldKeys interface {
	// MayUse reports whether this instance may use the epoch, and each of
	// the other epochs given, at this moment: its keyring holds them and the
	// instance has a permission for each (design, "When an epoch counts as
	// lost"). The answer is for now only. It is asked again before every
	// act, never carried over.
	MayUse(epoch format3.EpochID, also ...format3.EpochID) bool
	// permit takes, when an act begins, what MayUse would decide on: it is
	// false when the instance may not use one of the epochs even now. The
	// function it returns makes the decision itself, at the moment it is
	// called, and reads nothing but clocks: an act calls it after its last
	// wait, right before it acts.
	permit(epoch format3.EpochID, also ...format3.EpochID) (func() bool, bool)
	// WrapDEK wraps a 32-byte data key under the epoch with the additional
	// data. The result is 60 bytes.
	WrapDEK(epoch format3.EpochID, dek, aad []byte) ([]byte, error)
	// UnwrapDEK opens what WrapDEK made under the same epoch with the same
	// additional data, for an act that uses the other epochs given as well.
	// The result is the 32-byte data key.
	UnwrapDEK(epoch format3.EpochID, wrapped, aad []byte, also ...format3.EpochID) ([]byte, error)
	// MAC returns the HMAC-SHA-256 of message under the epoch's record key,
	// for an act that uses the other epochs given as well: 32 bytes.
	MAC(epoch format3.EpochID, message []byte, also ...format3.EpochID) ([]byte, error)
}

var (
	// errNotFormat3: the stored record is not a format 3 envelope. It is for
	// today's decoder to accept as a format 2 record or to refuse.
	errNotFormat3 = errors.New("batch: the record is not a format 3 envelope")

	// errFormatNewer: the record is a format 3 envelope of a schema this
	// image does not know, or of a known schema whose kind of job this
	// image does not serve. The job is passed over: not worked on, not
	// rewritten, not finished, and for an unknown schema not given up.
	errFormatNewer = errors.New("batch: the record has a schema this image does not know")

	// errHeldKeyUnavailable: this instance may not use the job's epoch now.
	// Not holding is not losing: nothing of the job is changed, and a read is
	// answered with a retryable error.
	errHeldKeyUnavailable = errors.New("batch: the job's sealing key is not usable on this instance now")

	// errHeldArtifact: an object of a format 3 job is not a format 3
	// artifact of that job's epoch, or does not open under the job's keys,
	// its batch id and its own name.
	errHeldArtifact = errors.New("batch: an object of a format 3 job does not open")

	// errHeldKeyOperation: an operation with the held key failed for a
	// reason that is neither "not usable now" nor anything stored: it could
	// not be made, or its answer does not have the size the interface
	// promises. Nothing is concluded about the job from it.
	errHeldKeyOperation = errors.New("batch: an operation with the job's sealing key failed")
)

// knownSchema reports whether this image knows the given record schema.
func knownSchema(schema int64) bool {
	return schema == format3.RecordSchema || schema == sealedfmt.RecordSchema
}

// manifestObjectName and auctionManifestObjectName are where a format 3
// job's manifest is stored: beside the job's other artifacts.
func manifestObjectName(id string) string { return artifactPrefix + id + "/manifest.enc" }

func auctionManifestObjectName(id string) string {
	return auctionArtifactPrefix + id + "/manifest.enc"
}

// heldCheckError says which of the checks on a format 3 job failed (design,
// "Which path a job takes": 2 is the manifest, 3 the MAC, 4 the record
// against the manifest). A job that fails one is answered with
// batch_state_invalid, passed over by workers and never given up for it. The
// error carries the number and nothing from the stored objects.
type heldCheckError struct {
	check int
}

func (e *heldCheckError) Error() string {
	switch e.check {
	case 2:
		return "batch: check 2 of a format 3 job failed: the manifest"
	case 3:
		return "batch: check 3 of a format 3 job failed: the record's MAC"
	case 4:
		return "batch: check 4 of a format 3 job failed: the record against the manifest"
	default:
		return "batch: a check of a format 3 job failed"
	}
}

// heldJob is what was checked when a format 3 job was created or opened: the
// one verified context of the job. Every later operation on the job's
// objects takes it, and none takes these things from the record again.
type heldJob struct {
	batchID string
	// schema is the schema of the job's record envelope, for its whole life.
	schema int64
	// epoch is the job's epoch, for its whole life.
	epoch format3.EpochID
	// manifest holds the common fields of the job's manifest, opened under
	// the epoch, for both schema 1 and schema 2.
	manifest format3.Manifest
	// manifestHash is the SHA-256 of the manifest's plaintext.
	manifestHash [format3.HashSize]byte
	// sealed, endBound and seal are the manifest's sealed, end_bound and
	// seal for schema 2; false, 0 and nil for schema 1.
	sealed   bool
	endBound int64
	seal     *sealedfmt.ManifestSeal
	// owner is the key hash that the job's content keys are wrapped and
	// unwrapped under: in a worker the manifest's owner, on a read the hash
	// of the caller's own API key. So a content key does not unwrap for a
	// caller who is not the owner, whatever else was or was not checked.
	owner string
}

// forCaller returns the context for a read by the caller whose API key has
// the given hash, and whether that caller is the job's owner (check 5). The
// context it returns is bound to the caller's own hash either way, so even
// a use that ignored the answer could open nothing for another caller. It
// shares nothing with the context it was made from.
func (j *heldJob) forCaller(callerHash string) (*heldJob, bool) {
	read := *j
	read.manifest = copyManifest(j.manifest)
	read.seal = copyManifestSeal(j.seal)
	read.owner = callerHash
	return &read, callerHash == j.manifest.Owner
}
