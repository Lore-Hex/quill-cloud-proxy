//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package batch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
)

// scheduledCleanupEvidence is supplied by the trusted finisher. RecordDigest
// comes from authenticated admission history. Terminal and Summary cover the
// verified canonical finished record and signed summary at the named generations.
// Settlement covers the final reconciliation of the entire job. Use the
// immutable decisions, excluding transient envelopes, nonces and lease owners.
type scheduledCleanupEvidence struct {
	Identity                                              loadrun.JobIdentity
	Run                                                   loadrun.Run
	Committed, TerminalGeneration, SummaryGeneration      int64
	Manifest, RecordDigest, Terminal, Summary, Settlement [32]byte
}

func scheduledCleanupName(id string) string {
	return "scheduled/" + id + "/cleanup"
}

// Only the digest is stored, encrypted under the job and the cleanup name.
// The work deadline identifies the run. Cleanup may outlive it.
func (e scheduledCleanupEvidence) digest(job *heldJob) ([32]byte, error) {
	var zero [32]byte
	if validateScheduledRecordJob(job) != nil || validateScheduledRecordMatch(job, e.Identity, e.Run, e.Run.WorkDeadline) != nil ||
		e.Manifest != job.manifestHash || e.Committed <= 0 || e.TerminalGeneration <= 0 || e.SummaryGeneration <= 0 ||
		e.RecordDigest == zero || e.Terminal == zero || e.Summary == zero || e.Settlement == zero ||
		!e.Identity.ValidManagedSchedule(e.Run) {
		return zero, errScheduledRecordInvalid
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return zero, errScheduledRecordInvalid
	}
	defer clear(raw)
	message := append([]byte("scheduled-cleanup-v1\x00"), raw...)
	defer clear(message)
	return sha256.Sum256(message), nil
}

// cleanupScheduledAdmission handles only the admission object. The caller
// supplies a checked send context, checks the current lease and clearance in
// current, and independently authenticates the exact terminal evidence in
// snapshot on each call. Neither callback may depend on the cleanup object.
// Keep the job and pin immutable. Only a live signed pin permits any writes.
// Without one, a new worker may observe absence under an existing intent.
//
// Success identifies the intent and the observed absence. It grants no
// dispatch, settlement or quota release. The caller still checks cleanup of
// input and item states, removes the active record last and verifies completion
// independently before requesting a receipt.
func cleanupScheduledAdmission(
	ctx context.Context, store ObjectStore, protector *heldProtector, job *heldJob,
	evidence scheduledCleanupEvidence, pin *loadrun.JobPin, current func() error,
	snapshot func() (scheduledCleanupEvidence, error),
) ([32]byte, error) {
	var zero [32]byte
	if ctx == nil || store == nil || protector == nil || protector.keys == nil || current == nil || snapshot == nil {
		return zero, errScheduledRecordInvalid
	}
	digest, err := evidence.digest(job)
	if err != nil {
		return zero, err
	}
	want := loadrun.JobPin{Format: loadrun.RecordedRestricted, Digest: evidence.RecordDigest}
	if pin != nil && *pin != want {
		return zero, errScheduledRecordInvalid
	}
	held := *job
	seal := copyManifestSeal(job.seal)
	defer clear(seal.ResultKey)
	check := func() error {
		if err := checkScheduledBoundary(ctx, current); err != nil {
			return err
		}
		got, err := snapshot()
		if checkScheduledBoundary(ctx, current) != nil || err != nil || got != evidence ||
			*job != held || job.seal.HeaderHash != seal.HeaderHash || job.seal.ResultSuite != seal.ResultSuite ||
			!bytes.Equal(job.seal.ResultKey, seal.ResultKey) || (pin != nil && *pin != want) {
			return errScheduledRecordInactive
		}
		return nil
	}
	if err := check(); err != nil {
		return zero, err
	}

	intent, generation, err := scheduledCleanupIntent(ctx, store, protector, job, evidence, digest, pin, check)
	if err != nil {
		return zero, err
	}
	confirm := func() error {
		got, err := store.Get(ctx, intent.Name)
		if check() != nil || err != nil || got.Name != intent.Name ||
			got.Generation != intent.Generation || !bytes.Equal(got.Data, intent.Data) {
			return errScheduledRecordCommitCheck
		}
		return nil
	}
	name := scheduledRecordName(held.batchID)
	if generation > 0 {
		if err := confirm(); err != nil {
			return zero, err
		}
		err := store.Delete(ctx, name, generation)
		if check() != nil || err != nil {
			return zero, errScheduledRecordStore
		}
	}

	// Bracket both independent missing reads with checks of the same
	// authenticated intent and the caller's current terminal evidence.
	for range 2 {
		if err := confirm(); err != nil {
			return zero, err
		}
		obj, err := store.Get(ctx, name)
		if check() != nil || !scheduledRecordAbsent(obj, err) {
			return zero, errScheduledRecordStore
		}
	}
	if err := confirm(); err != nil {
		return zero, err
	}
	return digest, nil
}

// Keep the create-only intent through an uncertain deletion. A lost write
// reply needs a fresh read, never an overwrite. A positive returned generation
// means this attempt opened that exact admission under the live signed pin.
func scheduledCleanupIntent(
	ctx context.Context, store ObjectStore, protector *heldProtector, job *heldJob,
	evidence scheduledCleanupEvidence, digest [32]byte, pin *loadrun.JobPin, check func() error,
) (StoredObject, int64, error) {
	var none StoredObject
	const maxIntentBytes = 512
	name := scheduledCleanupName(job.batchID)
	obj, err := store.Get(ctx, name)
	if errCheck := check(); errCheck != nil {
		return none, 0, errCheck
	}
	missing := scheduledRecordAbsent(obj, err)
	var data []byte
	if missing && pin != nil {
		data, err = protector.seal(job, name, digest[:])
		if check() != nil || err != nil || len(data) == 0 || len(data) > maxIntentBytes {
			return none, 0, errScheduledRecordAuth
		}
	} else if err != nil || obj.Name != name || obj.Generation <= 0 || len(obj.Data) == 0 || len(obj.Data) > maxIntentBytes {
		return none, 0, errScheduledRecordStore
	}

	// Read after the seal wait. No marker can be created from absence. A
	// replacement under the same name never inherits the original generation.
	var verified int64
	if pin != nil {
		frame, gen, readErr := readScheduledRecord(ctx, store, protector, job, check)
		if readErr == nil {
			matches := gen == evidence.Committed && pin.Digest == evidence.RecordDigest &&
				pin.MatchesManagedRecord(evidence.Identity, evidence.Run, frame)
			clear(frame)
			if !matches {
				return none, 0, errScheduledRecordCommitCheck
			}
			// The entire frame may have been large enough for the lease
			// to end while hashing and clearing it.
			if err := check(); err != nil {
				return none, 0, err
			}
			verified = gen
		} else {
			clear(frame)
			if missing || readErr != errScheduledRecordNotFound {
				return none, 0, readErr
			}
		}
	}

	if missing {
		if verified <= 0 {
			return none, 0, errScheduledRecordCommitCheck
		}
		written, putErr := store.Put(ctx, name, bytes.Clone(data), PutCondition{Generation: 0})
		if check() != nil || putErr != nil || written.Name != name || written.Generation <= 0 ||
			(written.Data != nil && !bytes.Equal(written.Data, data)) {
			return none, 0, errScheduledRecordStore
		}
		obj, err = store.Get(ctx, name)
		if check() != nil || err != nil || obj.Name != name || obj.Generation != written.Generation || !bytes.Equal(obj.Data, data) {
			return none, 0, errScheduledRecordCommitCheck
		}
	}
	obj.Data = bytes.Clone(obj.Data)
	plain, err := protector.open(ctx, job, name, obj.Data)
	defer clear(plain)
	if check() != nil || err != nil || !bytes.Equal(plain, digest[:]) {
		return none, 0, errScheduledRecordAuth
	}
	return obj, verified, nil
}
