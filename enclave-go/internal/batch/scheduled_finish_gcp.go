//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package batch

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
)

// finishScheduledRecord follows verified completion and reconciliation.
// The caller supplies a signed admission pin, the original committed
// generation and checks the current lease
// and terminal evidence at each boundary. Leave later cleanup to the caller.
func finishScheduledRecord(ctx context.Context, store ObjectStore, protector *heldProtector, job *heldJob, pin loadrun.JobPin, committed int64, current func() error) error {
	if committed <= 0 {
		return errScheduledRecordInvalid
	}
	if err := validateScheduledRecordPin(pin); err != nil {
		return err
	}

	plaintext, gen, err := readScheduledRecord(ctx, store, protector, job, current)
	if err != nil {
		clear(plaintext)
		if err == errScheduledRecordNotFound {
			return nil
		}
		return err
	}
	sum := sha256.Sum256(plaintext)
	clear(plaintext)
	if subtle.ConstantTimeCompare(sum[:], pin.Digest[:]) != 1 {
		return errScheduledRecordDigest
	}
	if gen != committed {
		return errScheduledRecordStore
	}

	name := scheduledRecordName(job.batchID)
	if err := checkScheduledBoundary(ctx, current); err != nil {
		return err
	}
	delErr := store.Delete(ctx, name, gen)
	if err := checkScheduledBoundary(ctx, current); err != nil {
		return err
	}
	if delErr != nil {
		return errScheduledRecordStore
	}

	observed, getErr := store.Get(ctx, name)
	if err := checkScheduledBoundary(ctx, current); err != nil {
		return err
	}
	if !scheduledRecordAbsent(observed, getErr) {
		return errScheduledRecordStore
	}
	return nil
}
