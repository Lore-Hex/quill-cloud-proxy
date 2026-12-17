package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	sealedCreateGraceSeconds     int64 = 2 * 60
	sealedManagedDeadlineSeconds int64 = 24 * 60 * 60
	sealedManagedEndSeconds      int64 = 25 * 60 * 60
)

type sealedRefusalLines struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (l *sealedRefusalLines) allow(stage string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil {
		l.last = make(map[string]time.Time)
	}
	if prev, ok := l.last[stage]; ok && !now.Before(prev) && now.Sub(prev) < time.Second {
		return false
	}
	l.last[stage] = now
	return true
}

// HasSealBlock reports whether a create's body has a member named seal
// before its requests. It is the route's question under "accept", and it
// is safe to be wrong in either direction: a body it says no to goes to
// today's create, whose parser refuses every member named seal; a body it
// says yes to is read by the sealed create's strict reader.
func HasSealBlock(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return false
		}
		name, ok := t.(string)
		if !ok {
			return false
		}
		switch name {
		case "seal":
			return true
		case "requests":
			return false
		}
		var skipped json.RawMessage
		if err := dec.Decode(&skipped); err != nil {
			return false
		}
	}
	return false
}

func sealedKeyUnavailableError() *APIError {
	e := storageAPIError(errHeldKeyUnavailable)
	e.RetryAfter = 5
	return e
}

func sealedStorageAPIError(err error) *APIError {
	e := storageAPIError(err)
	if e.Code == "sealing_key_unavailable" {
		e.RetryAfter = 5
	}
	return e
}

func sealedKeyUnknownError() *APIError {
	return &APIError{
		Status:  http.StatusConflict,
		Message: "no held epoch has this sealing key",
		Type:    "invalid_request_error",
		Code:    "sealing_key_unknown",
		Param:   "seal.key_id",
	}
}

func sealedIDConflictError() *APIError {
	return &APIError{
		Status:  http.StatusConflict,
		Message: "a job under this id carries another header",
		Type:    "invalid_request_error",
		Code:    "batch_id_conflict",
	}
}

func sealedFormError() *APIError {
	return badRequest("the sealed create is not in its form", "", "bad_request")
}

func sealedRequestInvalidError(index int) *APIError {
	return badRequest("a sealed request does not open", fmt.Sprintf("requests[%d]", index), "sealed_request_invalid")
}

func sealedTooLargeError() *APIError {
	return &APIError{
		Status:  http.StatusRequestEntityTooLarge,
		Message: "batch input is too large",
		Type:    "invalid_request_error",
		Code:    "batch_too_large",
		Param:   "requests",
	}
}

// CreateSealed handles a managed sealed batch create. It returns either a
// non-nil *APIError or an HTTP status with the exact JSON response body.
func (s *Service) CreateSealed(ctx context.Context, bearer string, raw []byte) (int, []byte, *APIError) {
	if !s.work.enter() {
		return 0, nil, stoppedAPIError()
	}
	defer s.work.leave()
	status, body, apiErr, stage := s.createSealed(ctx, bearer, raw)
	if stage != "" && s.sealedLines.allow(stage, s.now()) {
		s.logf("batch.sealed_refused stage=%s", stage)
	}
	return status, body, apiErr
}

func (s *Service) createSealed(ctx context.Context, bearer string, raw []byte) (int, []byte, *APIError, string) {
	if err := s.keys.ValidateKey(ctx, bearer, "batch"); err != nil {
		return 0, nil, controlPlaneAPIError(err), "auth"
	}

	create, err := sealedfmt.ParseCreate(raw)
	if err != nil {
		switch {
		case errors.Is(err, sealedfmt.ErrResultKeyUnusable):
			return 0, nil, badRequest("the result key cannot be sealed to", "seal.result_key", "result_key_unusable"), "form"
		case errors.Is(err, sealedfmt.ErrTooLarge):
			return 0, nil, sealedTooLargeError(), "form"
		default:
			return 0, nil, sealedFormError(), "form"
		}
	}

	if create.Pool != nil {
		return 0, nil, badRequest("a sealed create cannot carry a pool block", "pool", "sealed_pool_unavailable"), "clear"
	}
	if _, ok := supportedEndpoints[create.Endpoint]; !ok {
		return 0, nil, badRequest("unsupported batch endpoint", "endpoint", "unsupported_endpoint"), "clear"
	}
	if create.Model != strings.TrimSpace(create.Model) {
		return 0, nil, badRequest("model must not have space around it", "model", "bad_request"), "clear"
	}
	if s.sealedFanOut != nil && s.sealedFanOut(create.Model) {
		return 0, nil, badRequest("this model does not take sealed batches", "model", "sealed_model_unavailable"), "clear"
	}

	owner := trustedrouter.LookupHash(bearer)
	header, err := create.Header(owner)
	if err != nil {
		return 0, nil, sealedFormError(), "form"
	}
	headerBytes, err := header.Encode()
	if err != nil {
		return 0, nil, sealedFormError(), "form"
	}
	sealedBatch, err := sealedfmt.NewBatch(headerBytes, create.Seal.Enc)
	if err != nil {
		return 0, nil, sealedFormError(), "form"
	}
	id := sealedBatch.ID

	if s.storage == nil || s.storage.sealed == nil || !s.storage.ready() {
		return 0, nil, sealedKeyUnavailableError(), "key"
	}

	// F's order under an id is: the deletion marker, the final summary, the
	// lost marker. The first two are looked for here, in front of this look,
	// by the changes that write those objects (lines 8 and 7 of the order of
	// work).
	kept, err := s.looks.look(ctx, id)
	if err != nil {
		return 0, nil, internalAPIError("batch storage unavailable"), "storage"
	}
	if err := markerError(kept.look, ""); err != nil {
		return 0, nil, sealedStorageAPIError(err), "stored"
	}

	epoch, ok := s.storage.sealed.epochOfKey(create.Seal.Suite, create.Seal.KeyID)
	if !ok {
		s.requestEpochs()
		return 0, nil, sealedKeyUnknownError(), "key"
	}
	if !s.storage.sealed.mayUse(epoch.ID) {
		return 0, nil, sealedKeyUnavailableError(), "key"
	}

	stored, err := s.store.Get(ctx, activeJobName(id))
	if errors.Is(err, ErrNotFound) {
		stored, err = s.store.Get(ctx, terminalJobName(id))
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return 0, nil, internalAPIError("batch storage unavailable"), "storage"
	}
	if err == nil {
		existing, loadErr := s.loadSealedJob(ctx, stored)
		if loadErr != nil {
			if errors.Is(loadErr, errSealedConflict) {
				return 0, nil, sealedIDConflictError(), "stored"
			}
			return 0, nil, sealedStorageAPIError(loadErr), "stored"
		}
		h := existing.storage.job
		if h.seal.HeaderHash != sealedBatch.HeaderHash {
			return 0, nil, sealedIDConflictError(), "stored"
		}
		if !sealedJobMatchesCreate(h, epoch.ID, header) {
			return 0, nil, storageAPIError(errStorageInvalid), "stored"
		}
		return s.sealedAcceptedAnswer(http.StatusOK, existing.Batch, epoch.ID, sealedBatch.HeaderHash)
	}

	// S lets an instance sign a refusal only when it found neither a record
	// nor a final summary under the id; the look for the summary arrives
	// with line 7.
	if s.storage.custody().Unix() >= epoch.SealNotAfter+sealedCreateGraceSeconds {
		return s.sealedRefusalAnswer(id, sealedBatch.HeaderHash, epoch.ID, sealedfmt.ReasonSealWindowClosed)
	}
	createdAt := s.now().Unix()
	if createdAt+sealedManagedEndSeconds > epoch.OpenNotAfter-openMarginSeconds {
		return s.sealedRefusalAnswer(id, sealedBatch.HeaderHash, epoch.ID, sealedfmt.ReasonHardEndBeyondEpoch)
	}

	opener, err := s.storage.sealed.openCreate(epoch.ID, create.Seal.KeyID, create.Seal.Enc, headerBytes)
	if err != nil {
		switch {
		case errors.Is(err, errHeldKeyUnavailable):
			return 0, nil, sealedKeyUnavailableError(), "key"
		case errors.Is(err, ErrSealedKeyUnknown):
			s.requestEpochs()
			return 0, nil, sealedKeyUnknownError(), "key"
		case errors.Is(err, ErrSealedWindowClosed):
			return s.sealedRefusalAnswer(id, sealedBatch.HeaderHash, epoch.ID, sealedfmt.ReasonSealWindowClosed)
		default:
			return 0, nil, sealedRequestInvalidError(0), "open"
		}
	}

	opened, err := sealedfmt.OpenRequests(opener, create.Requests)
	if err != nil {
		if errors.Is(err, errHeldKeyUnavailable) {
			return 0, nil, sealedKeyUnavailableError(), "key"
		}
		var reqErr *sealedfmt.RequestError
		if errors.As(err, &reqErr) {
			return 0, nil, sealedRequestInvalidError(reqErr.Index), "open"
		}
		return 0, nil, sealedRequestInvalidError(0), "open"
	}
	defer func() {
		for _, plain := range opened {
			clear(plain)
		}
	}()

	items := make([]Request, 0, len(opened))
	bad := -1
	for i, plain := range opened {
		item, decodeErr := decodeSealedItem(plain)
		if decodeErr != nil {
			bad = i
			break
		}
		items = append(items, item)
	}
	req := CreateRequest{
		Endpoint: create.Endpoint,
		Model:    create.Model,
		Requests: items,
	}
	defer func() {
		for i := range req.Requests {
			clear(req.Requests[i].Body)
		}
	}()
	var valErr *APIError
	if len(req.Requests) > 0 {
		valErr = validateCreate(&req)
	}
	if valErr != nil {
		if !strings.HasPrefix(valErr.Param, "requests") {
			return 0, nil, valErr, "clear"
		}
		return s.sealedRejectedAnswer(header, id, sealedBatch.HeaderHash, epoch.ID, sealedRejectedIndex(valErr.Param), valErr.Code, valErr.Message)
	}
	if bad >= 0 {
		return s.sealedRejectedAnswer(header, id, sealedBatch.HeaderHash, epoch.ID, int64(bad), "bad_request", "request is not a valid batch item")
	}

	payload, err := json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: req.Requests})
	if err != nil {
		return 0, nil, internalAPIError("could not encode batch"), "clear"
	}
	defer clear(payload)
	if batchPlaintextTooLarge(len(payload)) {
		return 0, nil, sealedTooLargeError(), "clear"
	}

	created, wrote, apiErr, stage := s.writeSealedCreate(ctx, id, epoch.ID, header, sealedBatch.HeaderHash, createdAt, req, payload)
	if apiErr != nil {
		return 0, nil, apiErr, stage
	}
	status := http.StatusOK
	if wrote {
		s.logf("batch.sealed_created id=%q epoch=%s count=%d kind=%s", id, epoch.ID.String(), header.Count, format3.KindManaged)
		s.signalWorker()
		status = http.StatusAccepted
	}
	return s.sealedAcceptedAnswer(status, created.Batch, epoch.ID, sealedBatch.HeaderHash)
}

func sealedJobMatchesCreate(h *heldJob, epoch format3.EpochID, header sealedfmt.Header) bool {
	return h.epoch == epoch &&
		h.manifest.Owner == header.Owner &&
		h.manifest.Endpoint == header.Endpoint &&
		h.manifest.Model == header.Model &&
		h.manifest.Count == header.Count
}

func decodeSealedItem(plain []byte) (Request, error) {
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	var item Request
	if err := dec.Decode(&item); err != nil {
		return Request{}, err
	}
	if err := ensureEOF(dec); err != nil {
		return Request{}, err
	}
	return item, nil
}

func sealedRejectedIndex(param string) int64 {
	rest, ok := strings.CutPrefix(param, "requests[")
	if !ok {
		return 0
	}
	end := strings.IndexByte(rest, ']')
	if end <= 0 {
		return 0
	}
	n, err := strconv.ParseInt(rest[:end], 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (s *Service) sealedRefusalAnswer(id string, headerHash [sealedfmt.HashSize]byte, epoch format3.EpochID, reason string) (int, []byte, *APIError, string) {
	refusal, err := sealedfmt.SignRefusal(s.storage.sealed.signer(epoch), id, headerHash, epoch, reason)
	if err != nil {
		return 0, nil, sealedKeyUnavailableError(), "key"
	}
	body, err := sealedfmt.RefusalAnswer(refusal)
	if err != nil {
		return 0, nil, sealedKeyUnavailableError(), "key"
	}
	return http.StatusConflict, body, nil, "expired"
}

func (s *Service) sealedRejectedAnswer(
	header sealedfmt.Header,
	id string,
	headerHash [sealedfmt.HashSize]byte,
	epoch format3.EpochID,
	index int64,
	rule, message string,
) (int, []byte, *APIError, string) {
	plaintext, err := sealedfmt.EncodeDetailPlaintext(index, rule, message)
	if err != nil {
		plaintext, err = sealedfmt.EncodeDetailPlaintext(index, "bad_request", "request is not valid")
		if err != nil {
			return 0, nil, sealedKeyUnavailableError(), "key"
		}
	}
	defer clear(plaintext)
	detail, err := sealedfmt.SealDetail(header.ResultSuite, header.ResultKey, id, headerHash, plaintext, s.storage.sealed.signer(epoch))
	if err != nil {
		return 0, nil, sealedKeyUnavailableError(), "key"
	}
	body, err := sealedfmt.RejectedAnswer(detail)
	if err != nil {
		return 0, nil, sealedKeyUnavailableError(), "key"
	}
	return http.StatusBadRequest, body, nil, "rejected"
}

func (s *Service) sealedAcceptedAnswer(status int, batch Batch, epoch format3.EpochID, headerHash [sealedfmt.HashSize]byte) (int, []byte, *APIError, string) {
	receipt, err := sealedfmt.SignReceipt(s.storage.sealed.signer(epoch), batch.ID, headerHash)
	if err != nil {
		return 0, nil, sealedKeyUnavailableError(), "receipt"
	}
	sealBytes, err := sealedfmt.SealObject{
		Epoch:      epoch,
		HeaderHash: headerHash,
		Receipt:    receipt,
	}.Encode()
	if err != nil {
		return 0, nil, sealedKeyUnavailableError(), "receipt"
	}
	batch.Results = nil
	body, err := json.Marshal(batch)
	if err != nil || len(body) < 2 || body[len(body)-1] != '}' {
		return 0, nil, sealedKeyUnavailableError(), "receipt"
	}
	out := make([]byte, 0, len(body)+len(`,"sealed":true,"seal":`)+len(sealBytes))
	out = append(out, body[:len(body)-1]...)
	out = append(out, `,"sealed":true,"seal":`...)
	out = append(out, sealBytes...)
	out = append(out, '}')
	return status, out, nil, ""
}

func (s *Service) writeSealedCreate(
	ctx context.Context,
	id string,
	epoch format3.EpochID,
	header sealedfmt.Header,
	headerHash [sealedfmt.HashSize]byte,
	createdAt int64,
	req CreateRequest,
	payload []byte,
) (job, bool, *APIError, string) {
	const unavailable = "batch storage unavailable"
	p := s.storage.protector
	manifestName := manifestObjectName(id)

	var h *heldJob
	storedManifest, err := s.store.Get(ctx, manifestName)
	if errors.Is(err, ErrNotFound) {
		m := sealedfmt.Manifest{
			BatchID:       id,
			Kind:          format3.KindManaged,
			Sealed:        true,
			Owner:         header.Owner,
			Endpoint:      header.Endpoint,
			Model:         header.Model,
			Count:         header.Count,
			CreatedAt:     createdAt,
			DeadlineBound: createdAt + sealedManagedDeadlineSeconds,
			Epoch:         epoch,
			EndBound:      createdAt + sealedManagedEndSeconds,
			Seal: &sealedfmt.ManifestSeal{
				HeaderHash:  headerHash,
				ResultSuite: header.ResultSuite,
				ResultKey:   header.ResultKey,
			},
		}
		manifestBytes, sealedJob, sealErr := p.sealSealedManifest(m, manifestName)
		if sealErr != nil {
			switch {
			case errors.Is(sealErr, errHeldKeyUnavailable):
				return job{}, false, sealedKeyUnavailableError(), "key"
			case errors.Is(sealErr, sealedfmt.ErrValue), errors.Is(sealErr, sealedfmt.ErrTooLarge):
				return job{}, false, badRequest("batch fields cannot be stored in the manifest", "", "bad_request"), "clear"
			default:
				return job{}, false, internalAPIError("batch storage encryption unavailable"), "storage"
			}
		}
		manifestOp := &storageOperation{job: sealedJob, protector: p}
		_, putErr := s.putObject(storageContext(ctx, manifestOp), manifestName, manifestBytes, PutCondition{Generation: 0})
		switch {
		case putErr == nil:
			h = sealedJob
		case errors.Is(putErr, ErrPrecondition):
			storedManifest, err = s.store.Get(ctx, manifestName)
			if err != nil {
				return job{}, false, internalAPIError(unavailable), "storage"
			}
		case errors.Is(putErr, errHeldKeyUnavailable):
			return job{}, false, sealedKeyUnavailableError(), "key"
		default:
			return job{}, false, internalAPIError(unavailable), "storage"
		}
	} else if err != nil {
		return job{}, false, internalAPIError(unavailable), "storage"
	}

	if h == nil {
		var openErr error
		h, openErr = p.openSealedManifest(id, manifestName, epoch, storedManifest.Data)
		if openErr != nil {
			apiErr := sealedStorageAPIError(openErr)
			stage := "stored"
			if apiErr.Code == "sealing_key_unavailable" {
				stage = "key"
			}
			return job{}, false, apiErr, stage
		}
		if h.seal.HeaderHash != headerHash {
			return job{}, false, sealedIDConflictError(), "stored"
		}
		if !sealedJobMatchesCreate(h, epoch, header) {
			return job{}, false, storageAPIError(errStorageInvalid), "stored"
		}
	}

	op := &storageOperation{job: h, protector: p}
	writeCtx := storageContext(ctx, op)

	inputName := inputObjectName(id)
	storedInput, err := s.store.Get(writeCtx, inputName)
	if err != nil && !errors.Is(err, ErrNotFound) {
		if errors.Is(err, errHeldKeyUnavailable) {
			return job{}, false, sealedKeyUnavailableError(), "key"
		}
		return job{}, false, internalAPIError(unavailable), "storage"
	}
	needInputWrite := true
	inputCond := PutCondition{Generation: 0}
	if err == nil {
		stands, openErr := sealedInputStands(p, h, inputName, storedInput.Data, header.Owner, header.Count)
		if openErr != nil {
			return job{}, false, sealedKeyUnavailableError(), "key"
		}
		if stands {
			needInputWrite = false
		} else {
			inputCond = PutCondition{Generation: storedInput.Generation}
		}
	}
	if needInputWrite {
		encrypted, sealErr := p.seal(h, inputName, payload)
		if sealErr != nil {
			if errors.Is(sealErr, errHeldKeyUnavailable) {
				return job{}, false, sealedKeyUnavailableError(), "key"
			}
			return job{}, false, internalAPIError("batch storage encryption unavailable"), "storage"
		}
		if _, putErr := s.putObject(writeCtx, inputName, encrypted, inputCond); putErr != nil {
			switch {
			case errors.Is(putErr, errHeldKeyUnavailable):
				return job{}, false, sealedKeyUnavailableError(), "key"
			case errors.Is(putErr, ErrPrecondition):
				again, getErr := s.store.Get(writeCtx, inputName)
				if getErr != nil {
					if errors.Is(getErr, errHeldKeyUnavailable) {
						return job{}, false, sealedKeyUnavailableError(), "key"
					}
					return job{}, false, internalAPIError(unavailable), "storage"
				}
				stands, openErr := sealedInputStands(p, h, inputName, again.Data, header.Owner, header.Count)
				if openErr != nil {
					return job{}, false, sealedKeyUnavailableError(), "key"
				}
				if !stands {
					return job{}, false, internalAPIError(unavailable), "storage"
				}
			default:
				return job{}, false, internalAPIError(unavailable), "storage"
			}
		}
	}

	activeName := activeJobName(id)
	j := newJob(id, header.Owner, req, time.Unix(h.manifest.CreatedAt, 0))
	j.Sealed = true
	end := h.endBound
	j.EndBound = &end
	plain, err := json.Marshal(j)
	if err != nil || !validRecordFor(op, plain) {
		return job{}, false, internalAPIError("could not encode batch"), "storage"
	}
	data, err := p.sealRecord(h, activeName, plain)
	if err != nil {
		if errors.Is(err, errHeldKeyUnavailable) {
			return job{}, false, sealedKeyUnavailableError(), "key"
		}
		return job{}, false, internalAPIError(unavailable), "storage"
	}
	if err := op.check(); err != nil {
		if errors.Is(err, errHeldKeyUnavailable) {
			return job{}, false, sealedKeyUnavailableError(), "key"
		}
		return job{}, false, internalAPIError(unavailable), "storage"
	}
	_, err = s.store.Put(writeCtx, activeName, data, PutCondition{Generation: 0})
	if err == nil {
		return j, true, nil, ""
	}
	if errors.Is(err, errHeldKeyUnavailable) {
		return job{}, false, sealedKeyUnavailableError(), "key"
	}
	if _, refused := err.(refusedGCSPut); refused || err == ErrThrottled {
		return job{}, false, internalAPIError(unavailable), "storage"
	}
	if confirmed, ok := s.confirmSealedCreate(ctx, id, epoch, header, headerHash); ok {
		return confirmed, false, nil, ""
	}
	return job{}, false, internalAPIError("could not confirm creation of batch " + id), "storage"
}

func sealedInputStands(p *heldProtector, h *heldJob, inputName string, stored []byte, owner string, count int64) (bool, error) {
	plain, err := p.open(h, inputName, stored)
	if err != nil {
		if errors.Is(err, errHeldKeyUnavailable) {
			return false, err
		}
		return false, nil
	}
	defer clear(plain)
	var payload encryptedPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return false, nil
	}
	defer func() {
		for i := range payload.Requests {
			clear(payload.Requests[i].Body)
		}
	}()
	return payload.APIKeyLookupHash == owner && int64(len(payload.Requests)) == count, nil
}

func (s *Service) confirmSealedCreate(ctx context.Context, id string, epoch format3.EpochID, header sealedfmt.Header, headerHash [sealedfmt.HashSize]byte) (job, bool) {
	for _, name := range []string{activeJobName(id), terminalJobName(id)} {
		readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		stored, err := s.store.Get(readCtx, name)
		if err != nil || stored.Name != name {
			cancel()
			continue
		}
		loaded, err := s.loadSealedJob(readCtx, stored)
		cancel()
		if err == nil && loaded.storage.job.seal.HeaderHash == headerHash && sealedJobMatchesCreate(loaded.storage.job, epoch, header) {
			return loaded, true
		}
	}
	return job{}, false
}
