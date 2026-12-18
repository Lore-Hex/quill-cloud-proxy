package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

const openMarginSeconds int64 = 7 * 24 * 60 * 60

// createEpoch picks the epoch for both held and shadow (design, "Choosing the
// epoch"). An epoch is usable when the instance may use it now, it is inside
// its seal window, its open_not_after is at least seven days after the job's
// deadline bound, and the instance advertises it or its last look at the
// epoch's marks showed another holder's mark under 30 minutes old. The
// preferred epoch is taken if it is usable, otherwise the newest usable one
// (by created_at, then the lowest id). Shadow reports ShadowReady as soon
// as it finds the first epoch usable for it, before it looks at the next
// one, before the epoch is returned and before the manifest is written.
func (s *Service) createEpoch(deadlineBound int64, first func()) (format3.EpochID, bool) {
	r := s.storage
	if r == nil || s.heldKeyring == nil || !r.ready() {
		return format3.EpochID{}, false
	}
	now := r.custody().Unix()
	var best HeldEpoch
	found := false
	for _, epoch := range s.heldKeyring.Held() {
		if !s.storage.protector.keys.MayUse(epoch.ID) || now >= epoch.SealNotAfter ||
			deadlineBound > epoch.OpenNotAfter-openMarginSeconds ||
			(!epoch.Advertised && !r.marks.otherHolderSeen(epoch.ID)) {
			continue
		}
		if !found && first != nil {
			first()
		}
		if epoch.Preferred {
			best, found = epoch, true
			break
		}
		if !found || epoch.CreatedAt > best.CreatedAt ||
			(epoch.CreatedAt == best.CreatedAt && bytes.Compare(epoch.ID[:], best.ID[:]) < 0) {
			best, found = epoch, true
		}
	}
	return best.ID, found
}

// createObjects carries the generations acknowledged by the store. Pool
// needs them through registration. Only its active record can be rewritten.
type createObjects struct {
	manifest, input, active StoredObject
	op                      *storageOperation
}

// writeHeldCreate is the single path to a new format 3 job of schema 1; a
// sealed job is written by the sealed create. The first two writes can be
// undone until the active record is attempted. From that moment, only a
// definite refusal permits cleanup.
func (s *Service) writeHeldCreate(ctx context.Context, m format3.Manifest, payload []byte, record any) (createObjects, *APIError) {
	defer clear(payload)
	epoch, ok := s.createEpoch(m.DeadlineBound, nil)
	if !ok {
		return createObjects{}, &APIError{
			Status: 503, Code: "sealing_key_unavailable", Type: "server_error",
			Message: "no sealing epoch available for this batch", RetryAfter: 5,
		}
	}
	m.Epoch = epoch
	manifestName, inputName, activeName := manifestObjectName(m.BatchID), inputObjectName(m.BatchID), activeJobName(m.BatchID)
	if m.Kind == format3.KindPool {
		manifestName, inputName, activeName = auctionManifestObjectName(m.BatchID), auctionInputObjectName(m.BatchID), auctionActiveJobName(m.BatchID)
	}
	p := s.storage.protector
	manifest, h, err := p.sealManifest(m, manifestName)
	if errors.Is(err, format3.ErrValue) {
		return createObjects{}, badRequest("batch fields cannot be stored in the manifest", "", "bad_request")
	}
	if err != nil {
		return createObjects{}, internalAPIError("batch storage encryption unavailable")
	}
	w := createObjects{op: &storageOperation{job: h, protector: p}}
	ctx = storageContext(ctx, w.op)
	const unavailable = "batch storage unavailable"
	w.manifest, err = s.putObject(ctx, manifestName, manifest, PutCondition{Generation: 0})
	if err != nil {
		return createObjects{}, internalAPIError(unavailable)
	}
	cleanup := true
	defer func() {
		if cleanup {
			s.removeHeldCreate(ctx, w)
		}
	}()
	encrypted, err := p.seal(h, inputName, payload)
	if err != nil {
		return createObjects{}, internalAPIError("batch storage encryption unavailable")
	}
	input, err := s.putObject(ctx, inputName, encrypted, PutCondition{Generation: 0})
	if err != nil {
		return createObjects{}, internalAPIError(unavailable)
	}
	w.input = StoredObject{Name: input.Name, Generation: input.Generation}
	plain, err := json.Marshal(record)
	if err != nil || !validRecordFor(w.op, plain) {
		return createObjects{}, internalAPIError("could not encode batch")
	}
	// Separate sealing from the store call. A failure to make the MAC
	// leaves no record in flight, even if the store could not be read.
	data, err := p.sealRecord(h, activeName, plain)
	if err != nil || w.op.check() != nil {
		return createObjects{}, internalAPIError(unavailable)
	}
	cleanup = false
	active, err := s.store.Put(ctx, activeName, data, PutCondition{Generation: 0})
	if err == nil {
		w.active = active
		return w, nil
	}
	// Only a direct store refusal settles this write. A refusal inside
	// another error can accompany an active record that was stored.
	if _, refused := err.(refusedGCSPut); refused || err == ErrThrottled {
		cleanup = true
		return createObjects{}, internalAPIError(unavailable)
	}
	// Pool cannot take the hold after an unanswered first write. A late
	// registering record belongs to the sweep. A managed job may already
	// be running or even finished.
	if m.Kind == format3.KindManaged && s.confirmHeldCreate(ctx, h, data) {
		return w, nil
	}
	return createObjects{}, internalAPIError("could not confirm creation of batch " + m.BatchID)
}

// removeHeldCreate undoes known writes by generation, even if the caller
// has gone. After a definite Pool registration refusal, remove the active
// record first. A different generation can still need both artifacts.
func (s *Service) removeHeldCreate(ctx context.Context, w createObjects) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auctionCleanupTimeout)
	defer cancel()
	if w.active.Generation > 0 {
		if err := s.deleteObject(ctx, w.active.Name, w.active.Generation); err != nil {
			return
		}
	}
	for _, object := range []StoredObject{w.input, w.manifest} {
		if object.Generation > 0 {
			_ = s.deleteObject(ctx, object.Name, object.Generation)
		}
	}
}

// confirmHeldCreate accepts the exact bytes sent under the active name,
// or a verified record of the same job under either name. A missing active
// record proves nothing about a write that may still land.
func (s *Service) confirmHeldCreate(ctx context.Context, h *heldJob, sent []byte) bool {
	active := activeJobName(h.batchID)
	for _, name := range []string{active, terminalJobName(h.batchID)} {
		readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		stored, err := s.store.Get(readCtx, name)
		if err != nil || stored.Name != name {
			cancel()
			continue
		}
		if name == active && bytes.Equal(stored.Data, sent) {
			cancel()
			return true
		}
		op, plain, err := s.openRecord(readCtx, stored, "")
		cancel()
		if err == nil && sameHeldJob(h, op) && validRecordFor(op, plain) {
			return true
		}
	}
	return false
}

func sameHeldJob(h *heldJob, op *storageOperation) bool {
	return op != nil && h.epoch == op.job.epoch && h.manifestHash == op.job.manifestHash
}
