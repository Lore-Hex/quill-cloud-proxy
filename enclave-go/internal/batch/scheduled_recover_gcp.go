//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package batch

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"strings"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func validateScheduledRecordMatch(job *heldJob, identity loadrun.JobIdentity, run loadrun.Run, expiresAt int64) error {
	if job == nil || identity.OwnerHash != job.owner || identity.OwnerHash != job.manifest.Owner {
		return errScheduledRecordInvalid
	}
	if identity.BatchID != job.batchID || identity.BatchID != job.manifest.BatchID {
		return errScheduledRecordInvalid
	}
	if identity.Kind != "managed" || job.manifest.Kind != "managed" {
		return errScheduledRecordInvalid
	}
	if identity.OrderID != "" {
		return errScheduledRecordInvalid
	}
	if identity.Endpoint != job.manifest.Endpoint || identity.Endpoint != scheduledRecordEndpoint {
		return errScheduledRecordInvalid
	}
	if strings.TrimSpace(job.manifest.Model) == "" || identity.Model != job.manifest.Model {
		return errScheduledRecordInvalid
	}
	if identity.Quantity < scheduledRecordMinCount || identity.Quantity > scheduledRecordMaxCount || int64(identity.Quantity) != job.manifest.Count {
		return errScheduledRecordInvalid
	}
	if run.OwnerHash != job.owner {
		return errScheduledRecordInvalid
	}
	if expiresAt <= 0 || expiresAt > run.WorkDeadline {
		return errScheduledRecordInvalid
	}
	return nil
}

// recoverScheduledRecord reads and verifies a previously committed scheduled
// admission record for an authenticated held job, returning only the verified
// admission state without granting dispatch, settlement, or cleanup authority.
// The caller supplies the generation from the authenticated active job, the
// independently opened input and trusted schedule. Keep job and original
// immutable until return. The caller owns the original and clears it after use.
func recoverScheduledRecord(
	ctx context.Context,
	store ObjectStore,
	protector *heldProtector,
	job *heldJob,
	committed int64,
	classifier loadrun.Classifier,
	identity loadrun.JobIdentity,
	run loadrun.Run,
	original []byte,
	expiresAt int64,
	current func() error,
) (loadrun.Classification, loadrun.JobPin, error) {
	var (
		zeroClass loadrun.Classification
		zeroPin   loadrun.JobPin
	)
	if ctx == nil || store == nil || protector == nil || protector.keys == nil || job == nil || current == nil {
		return zeroClass, zeroPin, errScheduledRecordInvalid
	}
	if !sendcheck.Present(ctx) {
		return zeroClass, zeroPin, errScheduledRecordInvalid
	}
	if err := validateScheduledRecordJob(job); err != nil {
		return zeroClass, zeroPin, err
	}
	if committed <= 0 {
		return zeroClass, zeroPin, errScheduledRecordInvalid
	}
	if len(original) == 0 || len(original) > maxScheduledPlaintextBytes {
		return zeroClass, zeroPin, errScheduledRecordInvalid
	}
	if err := validateScheduledRecordMatch(job, identity, run, expiresAt); err != nil {
		return zeroClass, zeroPin, err
	}
	if ctx.Err() != nil {
		return zeroClass, zeroPin, errScheduledRecordInactive
	}

	origDigest := sha256.Sum256(original)
	defer clear(origDigest[:])

	// A shallow snapshot alone would alias the seal and its result bytes.
	held := *job
	seal := *job.seal
	resultDigest := sha256.Sum256(seal.ResultKey)
	unchanged := func() bool {
		return *job == held && job.seal.HeaderHash == seal.HeaderHash &&
			job.seal.ResultSuite == seal.ResultSuite &&
			sha256.Sum256(job.seal.ResultKey) == resultDigest
	}

	frame, gen, err := readScheduledRecord(ctx, store, protector, job, current)
	defer clear(frame)
	if err != nil {
		return zeroClass, zeroPin, err
	}
	if gen != committed {
		return zeroClass, zeroPin, errScheduledRecordCommitCheck
	}
	if len(frame) == 0 || len(frame) > maxScheduledPlaintextBytes {
		return zeroClass, zeroPin, errScheduledRecordAuth
	}
	if err := checkScheduledBoundary(ctx, current); err != nil {
		return zeroClass, zeroPin, err
	}

	if !unchanged() {
		return zeroClass, zeroPin, errScheduledRecordAuth
	}
	if sha256.Sum256(original) != origDigest {
		return zeroClass, zeroPin, errScheduledRecordDigest
	}

	cls, recoveredInput, pin, recoverErr := classifier.RecoverPinnedJob(ctx, identity, run, frame, expiresAt)
	defer clear(recoveredInput)

	if err := checkScheduledBoundary(ctx, current); err != nil {
		return zeroClass, zeroPin, err
	}
	if !unchanged() {
		return zeroClass, zeroPin, errScheduledRecordAuth
	}
	if recoverErr != nil {
		return zeroClass, zeroPin, errScheduledRecordAuth
	}
	if cls == zeroClass {
		return zeroClass, zeroPin, errScheduledRecordAuth
	}
	gotRun, ok := cls.Restricted()
	if !ok || gotRun != run {
		return zeroClass, zeroPin, errScheduledRecordAuth
	}
	if err := validateScheduledRecordPin(pin); err != nil {
		return zeroClass, zeroPin, err
	}

	// RecoverPinnedJob verifies the frame before and after its signed reads.
	// Recheck against the returned pin after the final caller boundary too.
	if sha256.Sum256(frame) != pin.Digest || sha256.Sum256(original) != origDigest ||
		subtle.ConstantTimeCompare(recoveredInput, original) != 1 {
		return zeroClass, zeroPin, errScheduledRecordDigest
	}
	if ctx.Err() != nil || time.Now().Unix() >= expiresAt {
		return zeroClass, zeroPin, errScheduledRecordInactive
	}
	return cls, pin, nil
}
