package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	sealedCreateGraceSeconds     int64 = 2 * 60
	sealedManagedDeadlineSeconds int64 = 24 * 60 * 60
	sealedManagedEndSeconds      int64 = 25 * 60 * 60

	// maxSealedCreateReplyBytes bounds the reply to a create, 202 or 200
	// (step 3 design, "Limits, answers and log lines").
	maxSealedCreateReplyBytes = 64 << 10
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
// before its requests. It is the route's question under "test" and
// "accept", and it is safe to be wrong in either direction: a body it says
// no to goes to today's create, whose parser refuses every member named
// seal; a body it says yes to is read by the sealed create's strict reader,
// or, under "test" and from any other workspace than the test workspace, by
// that same parser of today's create.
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

// SealedAnswer is the answer to a managed sealed batch create, for the
// caller to send: either a non-nil Err or an HTTP status with the exact JSON
// response body.
//
// An unsigned answer about the job needs permission for the create's
// epoch and every record epoch it used. This includes a 200, whose signed
// receipt does not cover the stored status, counts, times or totals.
// The caller calls Held right before it hands the answer to its
// connection, after every wait of its own, and sends Unheld if Held
// reports false. A fresh 202, a signed refusal or rejection and an answer
// found before the create acted under permission carry no Unheld.
type SealedAnswer struct {
	Status int
	Body   []byte
	Err    *APIError
	Unheld *APIError

	keys   *permittedKeys
	epochs sealedAnswerEpochs
}

// A confirmation can read both an active and a finished record.
type sealedAnswerEpochs struct {
	create  format3.EpochID
	records []format3.EpochID
}

// Held reports whether the answer may be sent as it is: true for an answer
// without Unheld, and otherwise whether the instance may use all the
// answer's epochs now, decided together on both clocks. An answer with
// Unheld that was not made by the create is not held.
func (a SealedAnswer) Held() bool {
	if a.Unheld == nil {
		return true
	}
	return a.keys != nil && a.keys.MayUse(a.epochs.create, a.epochs.records...)
}

// CreateSealed handles a managed sealed batch create. It returns either a
// non-nil *APIError or an HTTP status with the exact JSON response body: the
// answer of CreateSealedAnswer, with its permission asked as it returns.
func (s *Service) CreateSealed(ctx context.Context, bearer string, raw []byte) (int, []byte, *APIError) {
	answer := s.CreateSealedAnswer(ctx, bearer, raw)
	if !answer.Held() {
		return 0, nil, answer.Unheld
	}
	return answer.Status, answer.Body, answer.Err
}

// CreateSealedAnswer handles a managed sealed batch create and returns its
// answer, whose permission the caller asks for right before it sends it
// (SealedAnswer).
func (s *Service) CreateSealedAnswer(ctx context.Context, bearer string, raw []byte) SealedAnswer {
	if !s.work.enter() {
		return SealedAnswer{Err: stoppedAPIError()}
	}
	defer s.work.leave()
	if err := s.keys.ValidateKey(ctx, bearer, "batch"); err != nil {
		s.sealedRefusedLine("auth")
		return SealedAnswer{Err: controlPlaneAPIError(err)}
	}
	return s.createSealedValidated(ctx, bearer, raw)
}

// createSealedValidated is the sealed create after its key validation, with
// its line. Its callers have just validated bearer.
func (s *Service) createSealedValidated(ctx context.Context, bearer string, raw []byte) SealedAnswer {
	answer, stage := s.createSealed(ctx, bearer, raw)
	// A stage before the epoch's permission has its line here. The part
	// under the permission wrote its own line before its way out, and
	// returns no stage.
	s.sealedRefusedLine(stage)
	return answer
}

// UnderTestAnswer is the answer to a create with a seal block while the
// create switch is at "test". Sealed is the sealed create's answer to the
// test workspace. For everyone else it is nil, and Batch or Err is the
// answer of today's create, as with the switch at "off".
type UnderTestAnswer struct {
	Sealed *SealedAnswer
	Batch  *Batch
	Err    *APIError
}

// CreateUnderTest answers a create with a seal block while the create switch
// is at "test". The create's one key validation decides what it is: the
// sealed create when the key belongs to the test workspace, and otherwise
// today's create, which refuses the seal block as an unknown field. A
// validation that fails is answered as today's create answers it. For any
// caller but the test workspace nothing of the sealed create runs, not even
// its log line.
func (s *Service) CreateUnderTest(ctx context.Context, bearer string, raw []byte) UnderTestAnswer {
	if !s.work.enter() {
		return UnderTestAnswer{Err: stoppedAPIError()}
	}
	defer s.work.leave()
	identity, err := s.keys.ValidateKeyInfo(ctx, bearer, "batch")
	if err != nil {
		return UnderTestAnswer{Err: controlPlaneAPIError(err)}
	}
	if identity == nil || s.sealedTestWorkspace == nil || !s.sealedTestWorkspace(identity.WorkspaceID) {
		created, apiErr := s.createValidated(ctx, bearer, raw)
		return UnderTestAnswer{Batch: created, Err: apiErr}
	}
	answer := s.createSealedValidated(ctx, bearer, raw)
	return UnderTestAnswer{Sealed: &answer}
}

// sealedRefusedLine writes the create's line for an answer found at stage, at
// most once a second for each stage. An empty stage has no line.
func (s *Service) sealedRefusedLine(stage string) {
	if stage != "" && s.sealedLines.allow(stage, s.now()) {
		s.logf("batch.sealed_refused stage=%s", stage)
	}
}

func (s *Service) createSealed(ctx context.Context, bearer string, raw []byte) (SealedAnswer, string) {
	create, err := sealedfmt.ParseCreate(raw)
	if err != nil {
		switch {
		case errors.Is(err, sealedfmt.ErrResultKeyUnusable):
			return SealedAnswer{Err: badRequest("the result key cannot be sealed to", "seal.result_key", "result_key_unusable")}, "form"
		case errors.Is(err, sealedfmt.ErrTooLarge) && len(raw) > sealedfmt.MaxCreateBytes:
			// The body is over the create's own limit. Any other limit the
			// strict reader holds a body to, a seal block's among them, is a
			// body that is not in its form (step 3 design, the create's step
			// 2).
			return SealedAnswer{Err: sealedTooLargeError()}, "form"
		default:
			return SealedAnswer{Err: sealedFormError()}, "form"
		}
	}

	if create.Pool != nil {
		return SealedAnswer{Err: badRequest("a sealed create cannot carry a pool block", "pool", "sealed_pool_unavailable")}, "clear"
	}
	if _, ok := supportedEndpoints[create.Endpoint]; !ok {
		return SealedAnswer{Err: badRequest("unsupported batch endpoint", "endpoint", "unsupported_endpoint")}, "clear"
	}
	if create.Model != strings.TrimSpace(create.Model) {
		return SealedAnswer{Err: badRequest("model must not have space around it", "model", "bad_request")}, "clear"
	}
	if s.sealedFanOut == nil || s.sealedFanOut(create.Model) {
		return SealedAnswer{Err: badRequest("this model does not take sealed batches", "model", "sealed_model_unavailable")}, "clear"
	}
	owner := trustedrouter.LookupHash(bearer)
	// The input's limit is answered here, from the clear part alone, and
	// never after a request is opened: an answer that depended on what the
	// requests hold would say something about them in the clear.
	if sealedInputBound(owner, create.Model, create.Requests) > maxBatchPlaintextBytes {
		return SealedAnswer{Err: sealedTooLargeError()}, "clear"
	}

	header, err := create.Header(owner)
	if err != nil {
		return SealedAnswer{Err: sealedFormError()}, "form"
	}
	headerBytes, err := header.Encode()
	if err != nil {
		return SealedAnswer{Err: sealedFormError()}, "form"
	}
	sealedBatch, err := sealedfmt.NewBatch(headerBytes, create.Seal.Enc)
	if err != nil {
		return SealedAnswer{Err: sealedFormError()}, "form"
	}
	id := sealedBatch.ID

	// A summary takes precedence even over a lost marker. Both looks
	// precede the keys, including on an instance without a ready keyring.
	// A second look after a marker covers a holder finishing meanwhile.
	summary, found, err := lookForSummary(ctx, s.store, id)
	var look heldMarkerLook
	if err == nil && !found {
		look, err = s.looks.startingLook(ctx, id)
		if err == nil && look.givenUp() {
			summary, found, err = lookForSummary(ctx, s.store, id)
			if err == nil && !found {
				return SealedAnswer{Err: sealedStorageAPIError(markerError(look, ""))}, "stored"
			}
		}
	}
	if s.storage == nil || s.storage.sealed == nil || !s.storage.ready() {
		return SealedAnswer{Err: sealedKeyUnavailableError()}, "key"
	}
	if err != nil {
		return SealedAnswer{Err: internalAPIError("batch storage unavailable")}, "storage"
	}
	if !found {
		if err := markerError(look, ""); err != nil {
			return SealedAnswer{Err: sealedStorageAPIError(err)}, "stored"
		}
	}

	epoch, ok := s.storage.sealed.epochOfKey(create.Seal.Suite, create.Seal.KeyID)
	if !ok {
		s.requestEpochs()
		return SealedAnswer{Err: sealedKeyUnknownError()}, "key"
	}
	if !s.storage.sealed.mayUse(epoch.ID) {
		return SealedAnswer{Err: sealedKeyUnavailableError()}, "key"
	}

	// From here on the create acts under the epoch's permission. Every
	// store request it makes carries the permission's check, and the store
	// asks it as the request is sent, after any wait for a token: no
	// request is sent once the permission has ended. The looks above
	// carry no check: they come before the permission on purpose.
	p := s.storage.protector
	permitted := heldFor(sendcheck.With(ctx, func() error { return p.usable(epoch.ID) }), epoch.ID)
	epochs := sealedAnswerEpochs{create: epoch.ID}
	status, body, apiErr, stage := s.createSealedPermitted(permitted, create, sealedBatch, epoch, &epochs, summary, found)
	// The line of the part under the permission is written before the way
	// out asks for the permission: whatever the logger waits for comes
	// before that question, never between it and the answer. The line
	// keeps the stage at which the answer was found; when the way out then
	// answers with the key, no second line is written.
	s.sealedRefusedLine(stage)
	// The one way out under permission. Both a repeat and a confirmed
	// write report stored state in a 200. Like an unsigned error, they
	// need a final decision at the connection (SealedAnswer.Held).
	answer := SealedAnswer{Status: status, Body: body, Err: apiErr}
	if apiErr != nil || status == http.StatusOK {
		answer.Unheld = sealedKeyUnavailableError()
		answer.keys = s.storage.sealed.keys
		answer.epochs = epochs
	}
	return answer, ""
}

// sealedActiveBatch is the batch object that a sealed job's active record
// shows. The status expired in an active record is the finisher's mark,
// written before its error answers so that a takeover keeps the decision
// (finishSealed): the job is not finished until its summary exists, and only
// then does it show expired. Until then it shows finalizing, with no
// finalized_at.
func sealedActiveBatch(b Batch) Batch {
	if b.Status == StatusExpired {
		b.Status, b.FinalizedAt = StatusFinalizing, nil
	}
	return b
}

// loadSealedJobForAnswer keeps the epoch used to open a record even if
// the opening ends in a conflict or a failed check. In those cases there
// is no job to take it from. As in openRecord, only a known schema asks
// for the envelope's epoch. The job of an active record has the batch object
// that such a record shows.
func (s *Service) loadSealedJobForAnswer(ctx context.Context, stored StoredObject, epochs *sealedAnswerEpochs) (job, error) {
	j, err := s.loadSealedJob(ctx, stored)
	if stored.Name == activeJobName(j.ID) {
		j.Batch = sealedActiveBatch(j.Batch)
	}
	var epoch format3.EpochID
	if err == nil {
		epoch = j.storage.job.epoch
	} else if envelope, ok := format3.ParseEnvelope(stored.Data); ok && knownSchema(envelope.Schema) {
		epoch = envelope.Epoch
	} else {
		return j, err
	}
	if epoch != epochs.create {
		epochs.records = append(epochs.records, epoch)
	}
	return j, err
}

// createSealedPermitted is the part of the sealed create that runs once the
// epoch's permission was given, up to the answer: ctx carries the
// permission's check. createSealed is its one caller, and the answer it
// returns passes the one way out there.
func (s *Service) createSealedPermitted(
	ctx context.Context,
	create sealedfmt.Create,
	sealedBatch sealedfmt.Batch,
	epoch HeldEpoch,
	epochs *sealedAnswerEpochs,
	summary StoredObject,
	found bool,
) (int, []byte, *APIError, string) {
	id, header := sealedBatch.ID, sealedBatch.Header
	if found {
		final, apiErr, stage := s.checkedCreateSummary(summary.Data, sealedBatch, epoch.ID)
		if apiErr != nil {
			return 0, nil, apiErr, stage
		}
		return s.sealedAcceptedAnswer(http.StatusOK, *final, epoch.ID, sealedBatch.HeaderHash)
	}

	// A read can outlast permission. Only a definite absence permits
	// looking under another name or starting a new job.
	var existing job
	var loadErr error
	var hasRecord bool
	for _, name := range []string{activeJobName(id), terminalJobName(id)} {
		stored, err := s.store.Get(ctx, name)
		if !s.storage.sealed.mayUse(epoch.ID) {
			return 0, nil, sealedKeyUnavailableError(), "key"
		}
		if definitelyAbsent(stored, err) {
			continue
		}
		if err != nil || stored.Name != name {
			return 0, nil, internalAPIError("batch storage unavailable"), "storage"
		}
		hasRecord = true
		existing, loadErr = s.loadSealedJobForAnswer(ctx, stored, epochs)
		break
	}

	// Another holder may have finished during a record or manifest
	// read, even removing the active record after the first look.
	final, apiErr, stage := s.recheckCreateSummary(ctx, sealedBatch, epochs)
	if apiErr != nil {
		return 0, nil, apiErr, stage
	}
	if final != nil {
		return s.sealedAcceptedAnswer(http.StatusOK, *final, epoch.ID, sealedBatch.HeaderHash)
	}
	if hasRecord {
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

	// Only a create that found neither a record nor a final summary can
	// give a signed refusal or open the requests.
	if s.storage.custody().Unix() >= epoch.SealNotAfter+sealedCreateGraceSeconds {
		return s.sealedRefusalAnswer(id, sealedBatch.HeaderHash, epoch.ID, sealedfmt.ReasonSealWindowClosed)
	}
	createdAt := s.now().Unix()
	if createdAt+sealedManagedEndSeconds > epoch.OpenNotAfter-openMarginSeconds {
		return s.sealedRefusalAnswer(id, sealedBatch.HeaderHash, epoch.ID, sealedfmt.ReasonHardEndBeyondEpoch)
	}

	opener, err := s.storage.sealed.openCreate(epoch.ID, create.Seal.KeyID, create.Seal.Enc, sealedBatch.HeaderRaw)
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
	var framed []byte
	for i, plain := range opened {
		// Stored, a request stands two levels down, in the input's object
		// and in its requests array, and the decoder that reads the input
		// counts those levels with the request's own. A request is read in
		// that frame first, so that none is taken that the stored input
		// could not give back.
		framed = append(append(append(framed[:0], sealedItemFrameOpen...), plain...), sealedItemFrameClose...)
		stands := json.Valid(framed)
		clear(framed)
		if !stands {
			bad = i
			break
		}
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
		index := sealedRejectedIndex(valErr.Param)
		if valErr.indexed {
			index = int64(valErr.index)
		}
		return s.sealedRejectedAnswer(header, id, sealedBatch.HeaderHash, epoch.ID, index, valErr.Code, valErr.Message)
	}
	if bad >= 0 {
		// Today's create answers a request that does not decode with the
		// error of its requests as a whole; its code and text are the
		// detail's.
		notItem := requestsNotAnArray()
		return s.sealedRejectedAnswer(header, id, sealedBatch.HeaderHash, epoch.ID, int64(bad), notItem.Code, notItem.Message)
	}

	payload, err := json.Marshal(encryptedPayload{APIKeyLookupHash: header.Owner, Requests: req.Requests})
	if err != nil {
		return 0, nil, internalAPIError("could not encode batch"), "clear"
	}
	defer clear(payload)
	if batchPlaintextTooLarge(len(payload)) {
		// The bound checked before anything was opened keeps every input
		// under the limit, so this is not reached. Should it be, the
		// answer is about opened requests, and it is sealed as any other.
		over := sealedTooLargeError()
		at := sealedInputPassesAt(header.Owner, req.Requests, maxBatchPlaintextBytes)
		return s.sealedRejectedAnswer(header, id, sealedBatch.HeaderHash, epoch.ID, at, over.Code, over.Message)
	}

	created, wrote, apiErr, stage := s.writeSealedCreate(ctx, sealedBatch, epochs, createdAt, req, payload)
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

// recheckCreateSummary runs only under the create's permission. A nil
// batch with no error is a definite miss. A failed look cannot justify
// opening the create or signing an answer from an earlier record.
func (s *Service) recheckCreateSummary(ctx context.Context, b sealedfmt.Batch, epochs *sealedAnswerEpochs) (*Batch, *APIError, string) {
	keys := s.storage.sealed.keys
	if !keys.MayUse(epochs.create, epochs.records...) {
		return nil, sealedKeyUnavailableError(), "key"
	}
	summary, found, err := lookForSummary(ctx, s.store, b.ID)
	if !keys.MayUse(epochs.create, epochs.records...) {
		return nil, sealedKeyUnavailableError(), "key"
	}
	if err != nil {
		return nil, internalAPIError("batch storage unavailable"), "storage"
	}
	if !found {
		return nil, nil, ""
	}
	return s.checkedCreateSummary(summary.Data, b, epochs.create)
}

// checkedCreateSummary verifies the stored bytes with the epoch selected
// by the create's sealing key. Nothing from storage selects a key. The
// caller can sign a receipt only for a checked match. The 28-day limit
// governs result reads, while a repeat asks for acceptance.
func (s *Service) checkedCreateSummary(data []byte, b sealedfmt.Batch, epoch format3.EpochID) (*Batch, *APIError, string) {
	key, err := s.storage.signer.resultSigningPublicKey(epoch)
	if err != nil {
		return nil, sealedKeyUnavailableError(), "key"
	}
	if sealedfmt.VerifySummary(key, data, b.ID) != nil {
		return nil, storageAPIError(errStorageInvalid), "stored"
	}
	final, err := sealedfmt.ParseSummary(data)
	if err != nil || final.BatchID != b.ID || final.HeaderHash != b.HeaderHash ||
		final.Count != b.Header.Count || final.Epoch != epoch || final.Kept != nil ||
		final.Completed+final.Failed != final.Count {
		return nil, storageAPIError(errStorageInvalid), "stored"
	}
	usage := final.Usage
	total := usage.PromptTokens + usage.CompletionTokens
	if total > math.MaxInt || usage.CostMicrodollars > math.MaxInt {
		return nil, storageAPIError(errStorageInvalid), "stored"
	}
	return &Batch{
		ID: b.ID, Endpoint: b.Header.Endpoint, Model: b.Header.Model,
		Status: final.Status, CreatedAt: final.CreatedAt, FinalizedAt: &final.FinalizedAt,
		RequestCounts: RequestCounts{
			Total: int(final.Count), Completed: int(final.Completed), Failed: int(final.Failed),
		},
		Usage: &Usage{
			PromptTokens: int(usage.PromptTokens), CompletionTokens: int(usage.CompletionTokens),
			TotalTokens: int(total), IsBYOK: usage.IsBYOK,
			CostMicrodollars: int(usage.CostMicrodollars),
			Cost:             float64(usage.CostMicrodollars) / 1_000_000,
		},
	}, nil, ""
}

// sealedJobMatchesCreate reports whether a stored job, whose manifest
// carries the create's header hash, is the create's in all the manifest
// says: its epoch, owner, endpoint, model and count, and the result suite
// and key every answer of the job is sealed to.
func sealedJobMatchesCreate(h *heldJob, epoch format3.EpochID, header sealedfmt.Header) bool {
	return h.epoch == epoch &&
		h.manifest.Owner == header.Owner &&
		h.manifest.Endpoint == header.Endpoint &&
		h.manifest.Model == header.Model &&
		h.manifest.Count == header.Count &&
		h.seal != nil &&
		h.seal.ResultSuite == header.ResultSuite &&
		bytes.Equal(h.seal.ResultKey, header.ResultKey)
}

// sealedItemFrameOpen and sealedItemFrameClose stand around a request as the
// stored input's levels do.
const (
	sealedItemFrameOpen  = `{"requests":[`
	sealedItemFrameClose = `]}`
)

// sealedInputBound is the most bytes the stored input of a sealed create
// (encryptedPayload, as the create writes it) can take, from the create's
// clear part alone: the owner's key hash, the model and the length of each
// sealed request.
//
// Go's JSON encoder writes each byte it encodes again as at most six bytes:
// '<', '>' and '&' as \u003c and its like, and in a string a byte that is
// not UTF-8 as \ufffd, U+2028 and U+2029 as \u2028 and \u2029, and a
// control character as \u00XX. Compaction only takes bytes away, and a key
// given twice is stored once. So a stored request is at most six times its
// opened bytes, plus the model member that normalizedBody adds to a body
// that has none (`,"model":` and the model as json.Marshal writes it), plus
// the members a stored Request writes that the opened one may lack, plus the
// comma between two requests. A request's opened bytes are fewer than its
// sealed bytes. The input adds its wrapper around the requests.
func sealedInputBound(owner, model string, sealed [][]byte) int64 {
	wrapper, wrapperErr := json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: []Request{}})
	modelJSON, modelErr := json.Marshal(model)
	members, membersErr := json.Marshal(Request{})
	if wrapperErr != nil || modelErr != nil || membersErr != nil {
		return math.MaxInt64
	}
	perRequest := int64(len(`,"model":`) + len(modelJSON) + len(members) + len(","))
	bound := int64(len(wrapper))
	for _, ciphertext := range sealed {
		bound += 6*int64(len(ciphertext)) + perRequest
	}
	return bound
}

// sealedInputPassesAt is the index of the request at which the stored input
// of requests, written in their order, passes limit bytes, or 0 if it does
// not.
func sealedInputPassesAt(owner string, requests []Request, limit int) int64 {
	wrapper, err := json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: []Request{}})
	if err != nil {
		return 0
	}
	size := len(wrapper)
	for i, request := range requests {
		item, err := json.Marshal(request)
		if err != nil {
			return int64(i)
		}
		size += len(item)
		if i > 0 {
			size += len(",")
		}
		clear(item)
		if size > limit {
			return int64(i)
		}
	}
	return 0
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
	refusal, err := sealedfmt.SignRefusal(s.storage.signer.forEpoch(epoch), id, headerHash, epoch, reason)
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
	detail, err := sealedfmt.SealDetail(header.ResultSuite, header.ResultKey, id, headerHash, plaintext, s.storage.signer.forEpoch(epoch))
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
	receipt, err := sealedfmt.SignReceipt(s.storage.signer.forEpoch(epoch), batch.ID, headerHash)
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
	// The batch object is built from what stays visible of a sealed job
	// (step 3 design, the create's step 11 and "What stays visible for a
	// sealed job"): the id, the
	// header's endpoint and model, and the record's status, counts, times
	// and totals. Nothing else of a stored record is copied into it: its
	// results and its error are always null.
	visible := Batch{
		ID:               batch.ID,
		Object:           ObjectType,
		Endpoint:         batch.Endpoint,
		Model:            batch.Model,
		CompletionWindow: CompletionWindow,
		Status:           batch.Status,
		CreatedAt:        batch.CreatedAt,
		FinalizedAt:      batch.FinalizedAt,
		RequestCounts:    batch.RequestCounts,
		Usage:            batch.Usage,
	}
	body, err := json.Marshal(visible)
	if err != nil || len(body) < 2 || body[len(body)-1] != '}' {
		return 0, nil, sealedKeyUnavailableError(), "receipt"
	}
	out := make([]byte, 0, len(body)+len(`,"sealed":true,"seal":`)+len(sealBytes))
	out = append(out, body[:len(body)-1]...)
	out = append(out, `,"sealed":true,"seal":`...)
	out = append(out, sealBytes...)
	out = append(out, '}')
	if len(out) > maxSealedCreateReplyBytes {
		return 0, nil, storageAPIError(errStorageInvalid), "stored"
	}
	return status, out, nil, ""
}

func (s *Service) writeSealedCreate(
	ctx context.Context,
	sealedBatch sealedfmt.Batch,
	epochs *sealedAnswerEpochs,
	createdAt int64,
	req CreateRequest,
	payload []byte,
) (job, bool, *APIError, string) {
	const unavailable = "batch storage unavailable"
	epoch := epochs.create
	id, header, headerHash := sealedBatch.ID, sealedBatch.Header, sealedBatch.HeaderHash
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
		// The create's step 9 in the step 3 design: a manifest is adopted
		// only if it opens under the epoch and carries this header's hash,
		// and then it has to say what the header says. One that does not
		// is a failed check of storage, with its line
		// (docs/design/sealed-batches.md, "The five checks"), at most one
		// per job an hour as for a read. (A job, with its record, under
		// another header is the conflict of the create's step 4.) A key that is not usable and a storage error are not
		// failed checks, and have no line. logInvalid takes the job's id
		// from its record's name.
		var openErr error
		h, openErr = p.openSealedManifest(ctx, id, manifestName, epoch, storedManifest.Data)
		if openErr != nil {
			var failed *heldCheckError
			if errors.As(openErr, &failed) {
				s.logInvalid(activeJobName(id), epoch.String(), failed.check)
			}
			apiErr := sealedStorageAPIError(openErr)
			stage := "stored"
			if apiErr.Code == "sealing_key_unavailable" {
				stage = "key"
			}
			return job{}, false, apiErr, stage
		}
		if h.seal.HeaderHash != headerHash {
			s.logInvalid(activeJobName(id), epoch.String(), 2)
			return job{}, false, storageAPIError(&heldCheckError{check: 2}), "stored"
		}
		if !sealedJobMatchesCreate(h, epoch, header) {
			s.logInvalid(activeJobName(id), epoch.String(), 2)
			return job{}, false, storageAPIError(errStorageInvalid), "stored"
		}
	}

	op := &storageOperation{job: h, protector: p}
	writeCtx := storageContext(ctx, op)

	// The record is made and checked against the manifest before anything
	// is written beside the manifest: a record this writer refuses leaves
	// no input for a later attempt to take up as its own.
	activeName := activeJobName(id)
	j := newJob(id, header.Owner, req, time.Unix(h.manifest.CreatedAt, 0))
	j.Sealed = true
	end := h.endBound
	j.EndBound = &end
	plain, err := json.Marshal(j)
	if err != nil || !validRecordFor(op, plain) {
		return job{}, false, internalAPIError("could not encode batch"), "storage"
	}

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
		stands, openErr := sealedInputStands(writeCtx, p, h, inputName, storedInput.Data, header.Owner, header.Count)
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
				stands, openErr := sealedInputStands(writeCtx, p, h, inputName, again.Data, header.Owner, header.Count)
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

	// A competing create can have finished and removed its record
	// while we prepared the input. Never recreate a job found finished.
	final, apiErr, stage := s.recheckCreateSummary(ctx, sealedBatch, epochs)
	if apiErr != nil {
		return job{}, false, apiErr, stage
	}
	if final != nil {
		return job{Batch: *final}, false, nil, ""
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
	wrote := err == nil
	confirmed, ok := j, wrote
	if !wrote {
		if errors.Is(err, errHeldKeyUnavailable) {
			return job{}, false, sealedKeyUnavailableError(), "key"
		}
		if _, refused := err.(refusedGCSPut); refused || err == ErrThrottled {
			return job{}, false, internalAPIError(unavailable), "storage"
		}
		confirmed, ok = s.confirmSealedCreate(ctx, id, epochs, header, headerHash)
	}

	// A competitor can publish the summary and remove its active record
	// between our last look and a successful create-only write. Check
	// before waking a worker or answering 202. A worker must also check
	// before it runs a job, since the two names cannot be read and
	// written atomically. Leave cleanup to the finisher.
	if sendcheck.Check(ctx) != nil {
		if wrote {
			return job{}, false, sealedKeyUnavailableError(), "receipt"
		}
		return job{}, false, internalAPIError("could not confirm creation of batch " + id), "storage"
	}
	// Like the confirmation reads, this last look retains the send
	// check through caller cancellation, even if both records vanished.
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	final, apiErr, stage = s.recheckCreateSummary(readCtx, sealedBatch, epochs)
	cancel()
	if apiErr != nil {
		return job{}, false, apiErr, stage
	}
	if final != nil {
		return job{Batch: *final}, false, nil, ""
	}
	if ok {
		return confirmed, wrote, nil, ""
	}
	return job{}, false, internalAPIError("could not confirm creation of batch " + id), "storage"
}

func sealedInputStands(ctx context.Context, p *heldProtector, h *heldJob, inputName string, stored []byte, owner string, count int64) (bool, error) {
	plain, err := p.open(ctx, h, inputName, stored)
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

// confirmSealedCreate reads back what a record write whose answer was lost
// left, under the active name and then the finished one. Its reads are not
// cut short by the create's cancellation, and they keep the context's
// values: the epoch's permission check goes with each, asked as it is sent.
// A read or an opening that the permission refused, or a permission that
// has ended since, ends the confirmation: nothing more is read.
func (s *Service) confirmSealedCreate(ctx context.Context, id string, epochs *sealedAnswerEpochs, header sealedfmt.Header, headerHash [sealedfmt.HashSize]byte) (job, bool) {
	for _, name := range []string{activeJobName(id), terminalJobName(id)} {
		readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		stored, err := s.store.Get(readCtx, name)
		if err == nil && stored.Name == name {
			var loaded job
			loaded, err = s.loadSealedJobForAnswer(readCtx, stored, epochs)
			if err == nil && loaded.storage.job.seal.HeaderHash == headerHash && sealedJobMatchesCreate(loaded.storage.job, epochs.create, header) {
				cancel()
				return loaded, true
			}
		}
		cancel()
		if errors.Is(err, errHeldKeyUnavailable) || sendcheck.Check(ctx) != nil {
			return job{}, false
		}
	}
	return job{}, false
}
