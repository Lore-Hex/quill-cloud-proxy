//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package batch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

const (
	scheduledRecordEndpoint     = "/v1/chat/completions"
	scheduledRecordMinCount     = 1
	scheduledRecordMaxCount     = 60
	maxScheduledPlaintextBytes  = maxBatchPlaintextBytes
	maxScheduledCiphertextBytes = maxGCSObjectSize
)

var (
	errScheduledRecordInvalid     = errors.New("scheduled record invalid")
	errScheduledRecordInactive    = errors.New("scheduled record inactive")
	errScheduledRecordAuth        = errors.New("scheduled record authentication failed")
	errScheduledRecordDigest      = errors.New("scheduled record digest mismatch")
	errScheduledRecordStore       = errors.New("scheduled record store failed")
	errScheduledRecordExists      = errors.New("scheduled record already exists")
	errScheduledRecordNotFound    = errors.New("scheduled record not found")
	errScheduledRecordCommitCheck = errors.New("scheduled record commit verification failed")
)

func scheduledRecordName(id string) string {
	return "scheduled/" + id + "/admission"
}

func validateScheduledRecordJob(job *heldJob) error {
	if job == nil {
		return errScheduledRecordInvalid
	}
	if !job.sealed || job.seal == nil {
		return errScheduledRecordInvalid
	}
	if job.schema != sealedfmt.RecordSchema {
		return errScheduledRecordInvalid
	}
	if job.manifest.Kind != format3.KindManaged || job.manifest.Pool != nil {
		return errScheduledRecordInvalid
	}
	if !format3.ValidBatchID(format3.KindManaged, job.batchID) || job.manifest.BatchID != job.batchID {
		return errScheduledRecordInvalid
	}
	if !format3.ValidOwner(job.owner) || job.owner == strings.Repeat("0", 64) || job.manifest.Owner != job.owner {
		return errScheduledRecordInvalid
	}
	var zeroHash [format3.HashSize]byte
	if job.manifestHash == zeroHash {
		return errScheduledRecordInvalid
	}
	var zeroEpoch format3.EpochID
	if job.epoch == zeroEpoch || job.manifest.Epoch != job.epoch {
		return errScheduledRecordInvalid
	}
	if job.manifest.Endpoint != scheduledRecordEndpoint {
		return errScheduledRecordInvalid
	}
	if job.manifest.Count < scheduledRecordMinCount || job.manifest.Count > scheduledRecordMaxCount {
		return errScheduledRecordInvalid
	}
	return nil
}

func validateScheduledRecordPin(pin loadrun.JobPin) error {
	if pin.Format != loadrun.RecordedRestricted {
		return errScheduledRecordInvalid
	}
	var zeroDigest [sha256.Size]byte
	if pin.Digest == zeroDigest {
		return errScheduledRecordInvalid
	}
	return nil
}

func checkScheduledBoundary(ctx context.Context, current func() error) error {
	if ctx == nil || current == nil {
		return errScheduledRecordInvalid
	}
	if !sendcheck.Present(ctx) {
		return errScheduledRecordInvalid
	}
	if ctx.Err() != nil {
		return errScheduledRecordInactive
	}
	if sendcheck.Check(ctx) != nil {
		return errScheduledRecordInactive
	}
	if current() != nil || ctx.Err() != nil || sendcheck.Check(ctx) != nil || ctx.Err() != nil {
		return errScheduledRecordInactive
	}
	return nil
}

// persistScheduledRecord validates and stores a pre-sealed admission record for
// an in-scope managed job using a single create-only Put followed by a fresh Get
// verification. Storage metadata confers no dispatch or admission authority.
func persistScheduledRecord(ctx context.Context, store ObjectStore, protector *heldProtector, job *heldJob, pin loadrun.JobPin, protected []byte, current func() error) (int64, error) {
	if ctx == nil || store == nil || protector == nil || protector.keys == nil || job == nil || current == nil {
		return 0, errScheduledRecordInvalid
	}
	if err := validateScheduledRecordJob(job); err != nil {
		return 0, err
	}
	if err := validateScheduledRecordPin(pin); err != nil {
		return 0, err
	}
	if len(protected) == 0 || len(protected) > maxScheduledCiphertextBytes {
		return 0, errScheduledRecordInvalid
	}
	if err := checkScheduledBoundary(ctx, current); err != nil {
		return 0, err
	}

	name := scheduledRecordName(job.batchID)
	ciphertext := bytes.Clone(protected)

	plaintext, openErr := protector.open(ctx, job, name, ciphertext)
	var digest [sha256.Size]byte
	plaintextOK := false
	if openErr == nil && len(plaintext) > 0 && len(plaintext) <= maxScheduledPlaintextBytes {
		digest = sha256.Sum256(plaintext)
		plaintextOK = true
	}
	clear(plaintext)

	if err := checkScheduledBoundary(ctx, current); err != nil {
		clear(digest[:])
		return 0, err
	}
	if openErr != nil || !plaintextOK {
		clear(digest[:])
		return 0, errScheduledRecordAuth
	}
	digestOK := subtle.ConstantTimeCompare(digest[:], pin.Digest[:]) == 1
	clear(digest[:])
	if !digestOK {
		return 0, errScheduledRecordDigest
	}

	putObj, putErr := store.Put(ctx, name, bytes.Clone(ciphertext), PutCondition{Generation: 0})
	if err := checkScheduledBoundary(ctx, current); err != nil {
		return 0, err
	}
	if putErr != nil {
		if errors.Is(putErr, ErrPrecondition) {
			return 0, errScheduledRecordExists
		}
		return 0, errScheduledRecordStore
	}
	if putObj.Name != name || putObj.Generation <= 0 {
		return 0, errScheduledRecordCommitCheck
	}
	// An absent echo provides no evidence. Always verify the new generation
	// with a separate Get, and reject contradictory data immediately.
	if putObj.Data != nil && !bytes.Equal(putObj.Data, ciphertext) {
		return 0, errScheduledRecordCommitCheck
	}

	getObj, getErr := store.Get(ctx, name)
	if err := checkScheduledBoundary(ctx, current); err != nil {
		return 0, err
	}
	if getErr != nil {
		return 0, errScheduledRecordCommitCheck
	}
	if getObj.Name != name || getObj.Generation != putObj.Generation || !bytes.Equal(getObj.Data, ciphertext) {
		return 0, errScheduledRecordCommitCheck
	}
	return putObj.Generation, nil
}

// Only an unambiguous empty response is evidence of absence. The object
// client returns this exact sentinel on a missing object.
func scheduledRecordAbsent(obj StoredObject, err error) bool {
	return err == ErrNotFound && obj.Name == "" && obj.Generation == 0 && obj.Data == nil
}

// readScheduledRecord fetches and opens a managed job's scheduled admission
// record without relying on local state or storage metadata for authority.
// The trusted caller MUST clear the returned frame and independently verify it
// via classifier.RecoverJob against a signed original pin before use.
func readScheduledRecord(ctx context.Context, store ObjectStore, protector *heldProtector, job *heldJob, current func() error) ([]byte, int64, error) {
	if ctx == nil || store == nil || protector == nil || protector.keys == nil || job == nil || current == nil {
		return nil, 0, errScheduledRecordInvalid
	}
	if err := validateScheduledRecordJob(job); err != nil {
		return nil, 0, err
	}
	if err := checkScheduledBoundary(ctx, current); err != nil {
		return nil, 0, err
	}

	name := scheduledRecordName(job.batchID)
	stored, getErr := store.Get(ctx, name)
	if err := checkScheduledBoundary(ctx, current); err != nil {
		return nil, 0, err
	}
	if getErr != nil {
		if scheduledRecordAbsent(stored, getErr) {
			return nil, 0, errScheduledRecordNotFound
		}
		return nil, 0, errScheduledRecordStore
	}
	if stored.Name != name || stored.Generation <= 0 || len(stored.Data) == 0 || len(stored.Data) > maxScheduledCiphertextBytes {
		return nil, 0, errScheduledRecordStore
	}

	plaintext, openErr := protector.open(ctx, job, name, stored.Data)
	if err := checkScheduledBoundary(ctx, current); err != nil {
		clear(plaintext)
		return nil, 0, err
	}
	if openErr != nil || len(plaintext) == 0 || len(plaintext) > maxScheduledPlaintextBytes {
		clear(plaintext)
		return nil, 0, errScheduledRecordAuth
	}
	return plaintext, stored.Generation, nil
}
