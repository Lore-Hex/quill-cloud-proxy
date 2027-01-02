package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

var (
	// errSealedAnswerUnreadable marks a stored answer or answer listing entry
	// that does not parse, fails validation, or whose state does not open.
	errSealedAnswerUnreadable = errors.New("batch: stored sealed answer is unreadable")

	// errSealedInput marks a sealed job's stored input that does not open,
	// does not decode, or disagrees with the verified manifest.
	errSealedInput = errors.New("batch: sealed input is invalid")

	// errSealedAnswerListing marks a listing of a sealed job's answers that
	// does not advance: a page token seen before, or too many empty pages in
	// a row. It is a storage error.
	errSealedAnswerListing = errors.New("batch: the sealed answer listing does not advance")

	// errSealedTooLateToStart: at the handoff to the executor less is left
	// before the hard end on the custody clock than an item has to have
	// (sealedStartMargin), so the item is not started.
	errSealedTooLateToStart = errors.New("batch: too little time is left before the hard end to start an item")
)

// sealedLastStartBeforeHardEnd: no item of a sealed managed job starts with
// less than this left before the job's hard end on the custody clock. It is
// the job's managed deadline, which the hard end follows by an hour (step 3,
// "The hard end": no request starts that could not end in time). An item with
// exactly this much left starts.
const sealedLastStartBeforeHardEnd = time.Hour

// sealedStartMargin is what has to be left before the hard end of job for one
// of its items to start. For a Pool job it is the deadline that an item has
// under a grant (docs/design/sealed-pool-orders.md, "Running", 10).
func sealedStartMargin(job *heldJob) time.Duration {
	if job.manifest.Kind == format3.KindPool {
		return defaultAuctionItemTimeout
	}
	return sealedLastStartBeforeHardEnd
}

// sealedItemLimit is the one deadline over a sealed item's whole execution,
// every attempt and every fallback candidate included, from its start,
// whatever a provider client allows one attempt (one allows an hour while a
// stream makes progress). An item that starts at the managed deadline ends
// ten minutes before the hard end, in time to seal and store its answer
// (first launch design, "Sealed managed execution").
const sealedItemLimit = 50 * time.Minute

// sealedAnswerEmptyPages is how many pages in a row without a name a listing
// of a sealed job's answers reads before it gives up. The prefix holds only
// answer names, so a page without one is a store that ended a page early;
// ListAfter gives up after as many such pages (gcsListAfterPages).
const sealedAnswerEmptyPages = 16

// ResponseTooLargeError is an Executor's error for a response larger than it
// returns, made after the request was settled. Usage is what the settlement
// charged, which the sealed run keeps for the item. For a Pool item, which is
// not charged, it is the tokens of the outcome that comes with the error,
// without a cost. Every other caller reads only its text, the executor's text
// for this failure.
type ResponseTooLargeError struct {
	Usage Usage
}

func (e *ResponseTooLargeError) Error() string { return "batch internal response too large" }

// sealedResponseTooLarge is the answer of an item whose response is too large
// to seal or to return: a response_too_large error that keeps the usage the
// item was charged.
func sealedResponseTooLarge(result Result, usage Usage) Result {
	return Result{
		ID:       result.ID,
		CustomID: result.CustomID,
		Error: map[string]any{
			"message": "the response is too large to seal",
			"type":    "server_error",
			"code":    "response_too_large",
		},
		Usage: usage,
	}
}

// sealedAnswerPlaintextAndState returns the answer plaintext and item state
// for result. The plaintext is exactly json.Marshal(result) unless that
// exceeds sealedfmt.MaxAnswerPlaintextBytes, in which case the answer becomes
// a response_too_large error result while the state records a charged failure
// keeping the real result's usage and cost.
func sealedAnswerPlaintextAndState(result Result) ([]byte, itemState, error) {
	state := stateForResult(result)
	plaintext, err := json.Marshal(result)
	if err != nil {
		return nil, itemState{}, err
	}
	if len(plaintext) <= sealedfmt.MaxAnswerPlaintextBytes {
		return plaintext, state, nil
	}
	clear(plaintext)
	oversize := sealedResponseTooLarge(result, result.Usage)
	state = stateForResult(oversize)
	plaintext, err = json.Marshal(oversize)
	if err != nil {
		return nil, itemState{}, err
	}
	if len(plaintext) > sealedfmt.MaxAnswerPlaintextBytes {
		clear(plaintext)
		return nil, itemState{}, sealedfmt.ErrTooLarge
	}
	return plaintext, state, nil
}

// sealedSigner has the epoch of op's job sign for the worker that holds op.
// The operation decides each signature last (decideSignature), so a worker
// that no longer holds the job, or whose job has reached its hard end, signs
// nothing of it.
func (s *Service) sealedSigner(op *storageOperation) sealedfmt.SignFunc {
	return func(message []byte) ([]byte, error) {
		if op == nil || op.job == nil {
			return nil, errStorageInvalid
		}
		if s.storage == nil {
			return nil, op.rememberError(errHeldKeyUnavailable)
		}
		sig, err := s.storage.signer.sign(op.job.epoch, message, op.decideSignature)
		if errors.Is(err, errHeldKeyUnavailable) {
			// The keyring does not say which end has come. The operation is
			// asked again only to name it: a later reading never authorizes a
			// signature or changes a successful one.
			if stopped := op.check(); stopped != nil {
				err = stopped
			}
		}
		return sig, op.rememberError(err)
	}
}

// sealSealedAnswer marshals, seals, and signs one answer of a managed job.
func (s *Service) sealSealedAnswer(op *storageOperation, index int, result Result) (sealedfmt.Answer, itemState, error) {
	return s.sealRunAnswer(op, index, "", result)
}

// sealRunAnswer marshals, seals, and signs one answer of a run, whose name
// is empty for a managed job, clearing the plaintext bytes as soon as
// SealAnswer returns so no reference to result outlives sealing.
func (s *Service) sealRunAnswer(op *storageOperation, index int, run string, result Result) (sealedfmt.Answer, itemState, error) {
	if op == nil || op.job == nil || !op.job.sealed || op.job.seal == nil {
		return sealedfmt.Answer{}, itemState{}, errStorageInvalid
	}
	if err := op.check(); err != nil {
		return sealedfmt.Answer{}, itemState{}, err
	}
	plaintext, state, err := sealedAnswerPlaintextAndState(result)
	if err != nil {
		return sealedfmt.Answer{}, itemState{}, err
	}
	defer clear(plaintext)
	var signErr error
	baseSigner := s.sealedSigner(op)
	signer := func(message []byte) ([]byte, error) {
		sig, err := baseSigner(message)
		if err != nil {
			signErr = err
		}
		return sig, err
	}
	answer, err := sealedfmt.SealAnswer(
		op.job.seal.ResultSuite,
		op.job.seal.ResultKey,
		op.job.batchID,
		op.job.seal.HeaderHash,
		int64(index),
		op.job.manifest.Count,
		run,
		plaintext,
		signer,
	)
	if err != nil {
		if signErr != nil {
			return sealedfmt.Answer{}, itemState{}, signErr
		}
		return sealedfmt.Answer{}, itemState{}, err
	}
	return answer, state, nil
}

func (s *Service) logHardEndAnswerDropped(job *heldJob, index int) {
	s.logf("batch.hard_end id=%q kind=%s index=%d what=answer_dropped level=error", job.batchID, job.manifest.Kind, index)
}

// noteSealedAnswerDropped logs the drop of index's answer when the job's hard
// end has passed. Whether it has is read from the custody clock on its own,
// whatever error ended the write.
func (s *Service) noteSealedAnswerDropped(op *storageOperation, index int) {
	if op.pastHardEnd() {
		s.logHardEndAnswerDropped(op.job, index)
	}
}

// storeSealedAnswer seals one managed sealed item's answer, with the item's
// state beside it, and stores both in one create-only write under the item's
// one name. It returns the state that counts for the item: its own, or, when
// an answer is there already, the one stored in that answer.
func (s *Service) storeSealedAnswer(ctx context.Context, op *storageOperation, index int, result Result) (itemState, error) {
	if s.storage == nil || s.storage.protector == nil ||
		op == nil || op.job == nil || !op.job.sealed || op.job.seal == nil {
		return itemState{}, errStorageInvalid
	}
	answer, state, err := s.sealSealedAnswer(op, index, result)
	if err == nil {
		err = s.putSealedAnswer(ctx, op, index, answer, state)
	}
	if err == nil {
		return state, nil
	}
	// The answer is dropped. Past the hard end that is logged here, once,
	// before the read of a standing answer.
	s.noteSealedAnswerDropped(op, index)
	if errors.Is(err, ErrPrecondition) {
		return s.readSealedAnswerState(ctx, op, index)
	}
	return itemState{}, err
}

// putSealedAnswer writes one sealed answer, with the item's state sealed
// beside it, create-only under the item's one name. Nothing is written before
// the state is sealed.
func (s *Service) putSealedAnswer(ctx context.Context, op *storageOperation, index int, answer sealedfmt.Answer, state itemState) error {
	statePlain, err := marshalItemStateCheckpoint(state)
	if err != nil {
		return err
	}
	return s.putRunAnswer(ctx, op, index, "", answer, statePlain)
}

// putRunAnswer writes one sealed answer of a run, whose name is empty for a
// managed job, with the item's state sealed beside it, create-only under the
// answer's name. It clears statePlain. Nothing is written before the state is
// sealed.
func (s *Service) putRunAnswer(ctx context.Context, op *storageOperation, index int, run string, answer sealedfmt.Answer, statePlain []byte) error {
	stateArtifact, err := s.storage.protector.sealRunState(op.job, index, run, statePlain)
	clear(statePlain)
	if err != nil {
		return op.rememberError(err)
	}
	storedAnswer, err := answer.EncodeStored(stateArtifact)
	if err != nil {
		return err
	}
	name, err := sealedfmt.AnswerName(op.job.batchID, int64(index), run)
	if err != nil {
		return err
	}
	_, err = s.putObject(storageContext(ctx, op), name, storedAnswer, PutCondition{Generation: 0})
	return err
}

// readSealedAnswerState reads the stored answer of index, checks it
// (checkStoredSealedAnswer) and opens the state stored in it. That state is
// the one that counts for the item, and it has no copy: the one create-only
// write of the answer stores both, so whoever reads the answer counts the
// same. Nothing is written.
//
// The state is accepted only while the worker holds the job: the lease is
// decided (checkLease) right before the state is returned. The hard end is
// not asked here: an answer stored first counts whenever it is read.
//
// An answer that does not check, or whose state does not open, stops op
// (stopOnDamage): the run writes nothing further, its other items' answers
// and its lease's renewals included.
func (s *Service) readSealedAnswerState(ctx context.Context, op *storageOperation, index int) (itemState, error) {
	name, err := sealedfmt.AnswerName(op.job.batchID, int64(index), "")
	if err != nil {
		return itemState{}, errSealedAnswerUnreadable
	}
	stored, err := s.store.Get(ctx, name)
	if err != nil {
		return itemState{}, err
	}
	stateArtifact, err := s.checkStoredSealedAnswer(op, index, stored.Data)
	if err != nil {
		return itemState{}, stopOnDamage(op, err)
	}
	state, err := s.openSealedAnswerState(op, index, stateArtifact)
	if err != nil {
		return itemState{}, stopOnDamage(op, err)
	}
	if err := op.checkLease(); err != nil {
		return itemState{}, err
	}
	return state, nil
}

// Stop the run before a slow diagnostic can let another item or the lease
// heartbeat write after a failed answer check.
func (s *Service) invalidSealedAnswer(op *storageOperation, check int) error {
	err := &heldCheckError{check: check}
	op.stop(err)
	name := activeJobName(op.job.batchID)
	if op.job.manifest.Kind == format3.KindPool {
		name = auctionActiveJobName(op.job.batchID)
	}
	s.logInvalid(name, op.job.epoch.String(), check)
	return err
}

// checkStoredSealedAnswer is checkStoredRunAnswer for a managed job, whose
// answers have the empty run.
func (s *Service) checkStoredSealedAnswer(op *storageOperation, index int, data []byte) (format3.Artifact, error) {
	return s.checkStoredRunAnswer(op, index, "", data)
}

// checkStoredRunAnswer reads a stored answer found under the name of index
// and run and checks it as the client checks an answer
// (sealedfmt.CheckFinished): its index and its run are the name's, its enc
// has the result suite's length, and its signature verifies under the job's
// epoch for the job's batch id, header hash and count, the index and the
// run. It returns the state artifact stored beside it. An answer that does
// not parse is unreadable. One that parses and does not check is a failed
// check of the job, numbered as a record's (design, "The five checks"):
// check 3, the record's MAC, for its signature, and check 4, the record's
// contents, for its index, run or enc. One batch.custody_invalid line is
// logged, and nothing is counted or written.
func (s *Service) checkStoredRunAnswer(op *storageOperation, index int, run string, data []byte) (format3.Artifact, error) {
	answer, stateArtifact, err := sealedfmt.ParseStoredAnswer(data)
	if err != nil {
		return format3.Artifact{}, fmt.Errorf("%w: %w", errSealedAnswerUnreadable, err)
	}
	encSize, ok := sealedfmt.EncSize(op.job.seal.ResultSuite)
	if !ok || answer.Index != int64(index) || answer.Run != run || len(answer.Enc) != encSize {
		return format3.Artifact{}, s.invalidSealedAnswer(op, 4)
	}
	key, err := s.storage.signer.resultSigningPublicKey(op.job.epoch)
	if err != nil {
		return format3.Artifact{}, op.rememberError(err)
	}
	if sealedfmt.VerifyAnswer(key, answer, op.job.batchID, op.job.seal.HeaderHash, op.job.manifest.Count, run) != nil {
		return format3.Artifact{}, s.invalidSealedAnswer(op, 3)
	}
	return stateArtifact, nil
}

// openSealedAnswerState opens the state artifact stored beside a checked
// answer.
func (s *Service) openSealedAnswerState(op *storageOperation, index int, stateArtifact format3.Artifact) (itemState, error) {
	plaintext, err := s.storage.protector.openItemState(op.job, index, stateArtifact)
	if err != nil {
		err = op.rememberError(err)
		if errors.Is(err, errHeldArtifact) {
			return itemState{}, fmt.Errorf("%w: %w", errSealedAnswerUnreadable, err)
		}
		return itemState{}, err
	}
	defer clear(plaintext)
	state, err := unmarshalItemStateCheckpoint(plaintext)
	if err != nil {
		return itemState{}, fmt.Errorf("%w: %w", errSealedAnswerUnreadable, err)
	}
	return state, nil
}

func sealedAnswerPrefix(id string) string {
	return sealedfmt.ManagedArtifactPrefix + id + "/answers/"
}

// listSealedAnswerPresence lists the answers/ prefix of op's sealed managed
// job, accepting only sealedfmt.AnswerName(batchID, i, "") for 0 <= i <
// total, the job's count, each at most once. Any other name or duplicate
// ends the run. A page token seen before, or more than
// sealedAnswerEmptyPages pages in a row without a name, ends the listing
// with a storage error. The listing is accepted only while the worker holds
// the job: after its last page the lease is decided (checkLease).
func (s *Service) listSealedAnswerPresence(ctx context.Context, op *storageOperation) ([]bool, error) {
	batchID, total := op.job.batchID, int(op.job.manifest.Count)
	if total < 0 || total > sealedfmt.MaxRequests {
		return nil, errSealedAnswerUnreadable
	}
	prefix := sealedAnswerPrefix(batchID)
	present := make([]bool, total)
	pageToken := ""
	seen := map[string]bool{}
	emptyPages := 0
	for {
		objects, nextPageToken, err := s.store.List(ctx, prefix, maxItemResultScan, pageToken)
		if err != nil {
			return nil, err
		}
		for _, object := range objects {
			base, ok := strings.CutPrefix(object.Name, prefix)
			if !ok {
				return nil, errSealedAnswerUnreadable
			}
			rawIndex, ok := strings.CutSuffix(base, ".json")
			if !ok || len(rawIndex) != 8 {
				return nil, errSealedAnswerUnreadable
			}
			index, parseErr := strconv.Atoi(rawIndex)
			if parseErr != nil || index < 0 || index >= total {
				return nil, errSealedAnswerUnreadable
			}
			wantName, err := sealedfmt.AnswerName(batchID, int64(index), "")
			if err != nil || object.Name != wantName {
				return nil, errSealedAnswerUnreadable
			}
			if present[index] {
				return nil, errSealedAnswerUnreadable
			}
			present[index] = true
		}
		if nextPageToken == "" {
			if err := op.checkLease(); err != nil {
				return nil, err
			}
			return present, nil
		}
		if len(objects) == 0 {
			emptyPages++
		} else {
			emptyPages = 0
		}
		if seen[nextPageToken] || emptyPages > sealedAnswerEmptyPages {
			return nil, errSealedAnswerListing
		}
		seen[nextPageToken] = true
		pageToken = nextPageToken
	}
}

// stopOnDamage stops op when err says that a stored answer, or the state
// stored with it, is damaged: a failed check of the job, or an answer or
// state that cannot be read. Every later check of op then fails, so every
// later write and send through op is refused, the run's and its lease's
// alike. It returns err.
func stopOnDamage(op *storageOperation, err error) error {
	if errors.Is(err, errSealedAnswerUnreadable) || errors.As(err, new(*heldCheckError)) {
		op.stop(err)
	}
	return err
}

// loadSealedItemStates counts the listed answers of a sealed job: each is
// read and checked, the state stored in it is opened, and the state is
// accepted while the worker holds the job (readSealedAnswerState). Nothing is
// written, and one damaged answer anywhere in the listing ends the run.
func (s *Service) loadSealedItemStates(ctx context.Context, op *storageOperation, present []bool) ([]itemState, error) {
	return s.loadPresentItemStates(ctx, present, func(workCtx context.Context, index int) (itemState, error) {
		if err := op.check(); err != nil {
			return itemState{}, err
		}
		return s.readSealedAnswerState(workCtx, op, index)
	})
}

// loadSealedItemStatesAndPending lists a sealed job's answers and counts
// them (loadSealedItemStates). A listing that holds a name no answer of the
// job may have stops op as a damaged answer does (stopOnDamage).
func (s *Service) loadSealedItemStatesAndPending(ctx context.Context, op *storageOperation) ([]itemState, []int, error) {
	present, err := s.listSealedAnswerPresence(ctx, op)
	if err != nil {
		return nil, nil, stopOnDamage(op, err)
	}
	states, err := s.loadSealedItemStates(ctx, op, present)
	if err != nil {
		return nil, nil, err
	}
	pending := make([]int, 0, len(present))
	for index, exists := range present {
		if !exists {
			pending = append(pending, index)
		}
	}
	return states, pending, nil
}

// sealedItemContext is the context in which one item of a sealed job is
// executed: the job's operation, whose check every send asks, and the item's
// own mark, under which the control plane's client authorizes and settles it.
// The mark names the job by its manifest, so that a later attempt of the item
// gets the authorization back that this one was given, and by its create, which
// decides what the item asks for when its request names no privacy level.
func sealedItemContext(ctx context.Context, op *storageOperation, id string, index int64) context.Context {
	ctx = trustedrouter.WithSealedItem(storageContext(ctx, op), id, index)
	if op == nil {
		return ctx
	}
	return trustedrouter.WithSealedItemJob(ctx, op.job.manifestHash, op.job.manifest.CreatedAt)
}

func (s *Service) executeAndCheckpointSealed(
	ctx context.Context,
	j job,
	op *storageOperation,
	apiKeyLookupHash string,
	index int,
	request Request,
) (itemState, error) {
	markCtx := sealedItemContext(ctx, op, op.job.batchID, int64(index))
	// The item's whole execution runs under one deadline (sealedItemLimit);
	// its answer is sealed and stored after it, under the mark alone. The
	// executor's wrapper starts it only before the managed deadline
	// (storageExecutor).
	itemCtx, cancelItem := s.sealedItemDeadline(markCtx, sealedItemLimit)
	result, err := s.executeItemWithError(itemCtx, j, apiKeyLookupHash, index, request)
	cancelItem()
	if errors.Is(err, errSealedTooLateToStart) {
		// Refused at the handoff: nothing was sent, and the item keeps no
		// answer.
		return itemState{}, err
	}
	var tooLarge *ResponseTooLargeError
	if errors.As(err, &tooLarge) {
		// The request was settled and its response could not be returned:
		// the answer is response_too_large and keeps the charge.
		result = sealedResponseTooLarge(result, tooLarge.Usage)
	} else if settled, ok := SealedItemSettledUsage(markCtx, result.Usage); ok {
		// Any answer, a failure as much as a success, keeps what the item's
		// settlement charged, from the source the provider-native path
		// keeps its own from: the item's settlement. The answer itself, and
		// whether it failed, stay as they are.
		result.Usage = settled
	}
	return s.storeSealedAnswer(markCtx, op, index, result)
}

// usageFromSealedSettlement is a sealed item's usage as its settlement
// charged it, taken as the provider-native path takes its own from its
// settlement: the token counts settled, the cost, the billing mode, and the
// generation, provider and region. A cost the settlement does not know is
// the one reported, the usage the item's response reports, and so is a
// billing mode the settlement does not name: an unknown cost is not zero,
// and never replaces a known one.
func usageFromSealedSettlement(settled trustedrouter.SealedSettlement, reported Usage) Usage {
	usage := Usage{
		PromptTokens:     settled.InputTokens,
		CompletionTokens: settled.OutputTokens,
		TotalTokens:      settled.InputTokens + settled.OutputTokens,
		CostMicrodollars: reported.CostMicrodollars,
		IsBYOK:           reported.IsBYOK,
		GenerationID:     settled.GenerationID,
		Provider:         settled.Provider,
		Region:           settled.Region,
	}
	if settled.CostKnown {
		usage.CostMicrodollars = settled.CostMicrodollars
	}
	usage.Cost = float64(usage.CostMicrodollars) / 1_000_000
	if settled.UsageType != "" {
		usage.IsBYOK = strings.EqualFold(settled.UsageType, "byok")
	}
	return usage
}

// SealedItemSettledUsage returns the usage the settlement of ctx's sealed
// item charged, over reported, the usage its response reports
// (usageFromSealedSettlement), when a settlement was made under ctx's mark.
//
// None is made for an item of a sealed Pool job, so this says nothing about
// one: nothing is billed by the item, only by the settlement of its portion.
// Its tokens are those of the outcome that ExecuteGranted returned, as for an
// ordinary Pool item.
func SealedItemSettledUsage(ctx context.Context, reported Usage) (Usage, bool) {
	settled, ok := trustedrouter.SealedItemSettlement(ctx)
	if !ok {
		return Usage{}, false
	}
	return usageFromSealedSettlement(settled, reported), true
}

// sealedTooLateToStart compares full instants at the send decision.
// Exactly the margin before the hard end still permits a start.
func sealedTooLateToStart(now, end time.Time, margin time.Duration) bool {
	return now.After(end.Add(-margin))
}

func sealedRunFailReason(err error) string {
	switch {
	case errors.Is(err, errHeldKeyUnavailable):
		return "permission"
	case errors.Is(err, errHeldNotClear):
		return "not_clear"
	case errors.Is(err, errHardEnd), errors.Is(err, errSealedTooLateToStart):
		return "hard_end"
	case errors.Is(err, errSealedAnswerUnreadable):
		return "answer_unreadable"
	case errors.Is(err, errSealedInput):
		return "input"
	case errors.As(err, new(*heldCheckError)):
		return "damaged"
	default:
		return "storage"
	}
}

// processSealed runs a claimed sealed managed job's pending items until every
// item has a stored answer and the active record moves to finalizing. It never
// calls the provider-native path and never finishes the job.
func (s *Service) processSealed(ctx context.Context, j job, op *storageOperation, generation int64) error {
	if s.storage == nil || s.storage.protector == nil || s.storage.signer == nil ||
		op == nil || op.job == nil || !op.job.sealed || op.job.seal == nil ||
		op.job.manifest.Kind != format3.KindManaged || op.job.schema != sealedfmt.RecordSchema ||
		j.ID != op.job.batchID {
		return errSealedConflict
	}
	err := s.runSealed(ctx, j, op, generation, false)
	if err != nil {
		s.logf("batch.sealed_run_failed id=%q reason=%s", op.job.batchID, sealedRunFailReason(err))
	}
	return err
}

// runSealed is the run of processSealed. With finish, it is the run of
// processAndFinishSealed as well: before the input is read it looks for the
// job's final summary and finishes the job from one that checks, running
// nothing; and when every item has an answer it hands the states it holds to
// finishSealed, under the same lease and heartbeat.
func (s *Service) runSealed(ctx context.Context, j job, op *storageOperation, generation int64, finish bool) error {
	op.setHardEnd(op.job.endBound, s.storage.custody)
	if err := op.check(); err != nil {
		return err
	}
	j.storage = op
	j.side = nil
	j.Results = nil
	j.Error = nil

	ctx = storageContext(ctx, op)
	// The managed deadline closes admission. A run admitted before it
	// keeps its lease and can checkpoint items already started until the
	// hard end, subject to the caller's deadline and cancellation. Each
	// new dispatch still checks the margin on the custody clock.
	if !s.now().Before(time.Unix(j.ExpiresAt, 0)) {
		return context.DeadlineExceeded
	}
	remaining := time.Unix(op.job.endBound, 0).Sub(s.storage.custody())
	if remaining <= 0 {
		return op.rememberError(errHardEnd)
	}
	processCtx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()

	// The operation holds the lease: once the lease is past or lost, or the
	// heartbeat has ended the work, no answer or state is signed or sent,
	// and nothing read is accepted.
	lease := s.newJobLease(j, generation, true)
	lease.holdOperation(processCtx)
	if time.Until(lease.deadline()) <= 0 {
		return errLeaseLost
	}
	stopHeartbeat := lease.maintain(processCtx, cancel)
	defer stopHeartbeat()

	if finish {
		// A worker that takes a sealed job looks for its final summary before
		// it reads the input or runs anything: a job whose summary checks is
		// finished, whatever its record says, and steps 3 to 5 are completed
		// from the summary (docs/design/sealed-batches-step-3.md, "Finishing
		// a sealed job").
		if finished, _, err := s.finishIfSummarized(processCtx, lease, stopHeartbeat); finished || err != nil {
			return err
		}
	}

	payload, err := s.openSealedInput(processCtx, op)
	if err != nil {
		return err
	}
	defer clearRequests(payload.Requests)

	states, pending, err := s.loadSealedItemStatesAndPending(processCtx, op)
	if err != nil {
		// A refused renewal can cancel the scan while the worker that
		// stopped the operation is still logging the failed check.
		if stopped := op.stoppedError(); stopped != nil && errors.Is(err, context.Canceled) {
			return stopped
		}
		return err
	}
	j.RequestCounts = countsForStates(states)
	lease.mu.Lock()
	lease.job.RequestCounts = j.RequestCounts
	lease.mu.Unlock()

	type completedItem struct {
		index int
		state itemState
		err   error
	}
	workerCtx, stopWorkers := context.WithCancel(processCtx)
	defer stopWorkers()
	workerCount := min(s.concurrency, len(pending))
	completed := make(chan completedItem, managedCompletionCapacity(len(pending), workerCount))
	work := make(chan int)
	var wg sync.WaitGroup
	// tooLate: a worker found too little time left to start an item. It sent
	// nothing and took no more work; items already sent are let end. left: a
	// worker left at least one item to another gateway, because a release is
	// about to replace this one (service_draining.go).
	var tooLate, left atomic.Bool
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer panicguard.Catch("sealed_item", "", func(err error) {
				select {
				case completed <- completedItem{err: err}:
				case <-workerCtx.Done():
				}
			})
			for index := range work {
				if s.draining() {
					left.Store(true)
					return
				}
				state, err := s.executeAndCheckpointSealed(workerCtx, j, op, op.job.manifest.Owner, index, payload.Requests[index])
				if errors.Is(err, errSealedTooLateToStart) {
					tooLate.Store(true)
					return
				}
				select {
				case completed <- completedItem{index: index, state: state, err: err}:
				case <-workerCtx.Done():
					return
				}
				if err != nil {
					return
				}
			}
		}()
	}
	go func() {
		defer close(work)
		for _, index := range pending {
			select {
			case work <- index:
			case <-workerCtx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(completed)
	}()
	// However this ends, the workers have ended before the input is cleared.
	defer func() {
		stopWorkers()
		for range completed {
		}
	}()

	var processErr error
	collect := func(item completedItem) {
		if item.err != nil && processErr == nil {
			processErr = item.err
			stopWorkers()
		}
		if processErr == nil {
			states[item.index] = item.state
		}
	}
	progress := func() (RequestCounts, error) {
		for {
			select {
			case ready, ok := <-completed:
				if !ok {
					return countsForStates(states), processErr
				}
				collect(ready)
			default:
				return countsForStates(states), processErr
			}
		}
	}
	for item := range completed {
		collect(item)
		if processErr != nil {
			continue
		}
		if err := lease.progress(processCtx, progress); err != nil {
			processErr = err
			stopWorkers()
		}
	}
	if processErr == nil {
		if stopErr := op.stoppedError(); stopErr != nil {
			processErr = stopErr
		} else if ctxErr := processCtx.Err(); ctxErr != nil {
			processErr = ctxErr
		} else if tooLate.Load() {
			processErr = errSealedTooLateToStart
		}
	}
	if processErr != nil {
		return processErr
	}
	if left.Load() {
		// The items in work have ended and are stored.
		stopHeartbeat()
		return lease.release(processCtx)
	}
	if len(pending) == 0 {
		if err := lease.progress(processCtx, progress); err != nil {
			return err
		}
	}
	if !finish {
		stopHeartbeat()
	}
	finalJob, _ := lease.snapshot()
	if finalJob.Status != StatusFinalizing {
		return fmt.Errorf("batch: missing item answers")
	}
	if !finish {
		return nil
	}
	notBefore, err := s.finishSealed(processCtx, lease, stopHeartbeat, states)
	if err == nil && notBefore != 0 {
		// The hard end came between the last answer and finishing. The run's
		// operation refuses from then on; a worker finishes the job from the
		// moment the finisher names.
		err = errHardEnd
	}
	return err
}

// openSealedInput reads a sealed job's stored input, opens it under the
// verified context, and checks it against the manifest: its owner and its
// count. The input is accepted only while the worker holds the job: once it
// is open and checked, the lease is decided (checkLease) right before it is
// returned. The caller clears the requests.
func (s *Service) openSealedInput(ctx context.Context, op *storageOperation) (encryptedPayload, error) {
	plaintext, err := s.openSealedObject(ctx, op, inputObjectName(op.job.batchID))
	if err != nil {
		return encryptedPayload{}, err
	}
	var payload encryptedPayload
	err = json.Unmarshal(plaintext, &payload)
	clear(plaintext)
	if err != nil {
		clearRequests(payload.Requests)
		return encryptedPayload{}, errSealedInput
	}
	if payload.APIKeyLookupHash != op.job.manifest.Owner || int64(len(payload.Requests)) != op.job.manifest.Count {
		clearRequests(payload.Requests)
		return encryptedPayload{}, errSealedInput
	}
	if err := op.checkLease(); err != nil {
		clearRequests(payload.Requests)
		return encryptedPayload{}, err
	}
	return payload, nil
}

// openSealedObject reads the stored input of a sealed job of either kind and
// opens it under the job's verified context. The caller clears the plaintext.
func (s *Service) openSealedObject(ctx context.Context, op *storageOperation, name string) ([]byte, error) {
	input, err := s.store.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	if err := op.check(); err != nil {
		return nil, err
	}
	plaintext, err := s.storage.protector.open(ctx, op.job, name, input.Data)
	if err != nil {
		err = op.rememberError(err)
		if errors.Is(err, errHeldArtifact) {
			return nil, fmt.Errorf("%w: %w", errSealedInput, err)
		}
		return nil, err
	}
	return plaintext, nil
}
