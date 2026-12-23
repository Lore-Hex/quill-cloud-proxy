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

	// errSealedTooLateToStart: at the handoff to the executor the custody
	// clock is past the job's managed deadline (sealedLastStartBeforeHardEnd),
	// so the item is not started.
	errSealedTooLateToStart = errors.New("batch: too little time is left before the hard end to start an item")
)

// sealedLastStartBeforeHardEnd: no sealed item starts with less than this
// left before the job's hard end on the custody clock. It is the job's
// managed deadline, which the hard end follows by an hour (step 3, "The hard
// end": no request starts that could not end in time). An item with exactly
// this much left starts.
const sealedLastStartBeforeHardEnd = time.Hour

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
// charged, which the sealed run keeps for the item. Every other caller reads
// only its text, the executor's text for this failure.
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

// sealSealedAnswer marshals, seals, and signs one answer, clearing the
// plaintext bytes as soon as SealAnswer returns so no reference to result
// outlives sealing.
func (s *Service) sealSealedAnswer(op *storageOperation, index int, result Result) (sealedfmt.Answer, itemState, error) {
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
		"",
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

func (s *Service) logHardEndAnswerDropped(id string, index int) {
	s.logf("batch.hard_end id=%q kind=managed index=%d what=answer_dropped level=error", id, index)
}

// noteSealedAnswerDropped logs the drop of index's answer when the job's hard
// end has passed. Whether it has is read from the custody clock on its own,
// whatever error ended the write.
func (s *Service) noteSealedAnswerDropped(op *storageOperation, index int) {
	if op.pastHardEnd() {
		s.logHardEndAnswerDropped(op.job.batchID, index)
	}
}

// storeSealedAnswer seals and stores one managed sealed item's answer and its
// companion state object, returning the state that counts for the item.
func (s *Service) storeSealedAnswer(ctx context.Context, op *storageOperation, index int, result Result) (itemState, error) {
	if s.storage == nil || s.storage.protector == nil ||
		op == nil || op.job == nil || !op.job.sealed || op.job.seal == nil {
		return itemState{}, errStorageInvalid
	}
	answer, state, err := s.sealSealedAnswer(op, index, result)
	if err != nil {
		s.noteSealedAnswerDropped(op, index)
		return itemState{}, err
	}
	answerName, stateArtifact, err := s.putSealedAnswer(ctx, op, index, answer, state)
	if errors.Is(err, ErrPrecondition) {
		// The answer that stands counts and this one is dropped. Past the
		// hard end the drop is logged here, once, before the read of the
		// standing answer, which the hard end may refuse.
		s.noteSealedAnswerDropped(op, index)
		return s.loadTakenSealedAnswerState(ctx, op, index, answerName)
	}
	if err != nil {
		s.noteSealedAnswerDropped(op, index)
		return itemState{}, err
	}
	writeCtx := storageContext(ctx, op)
	stateBytes, err := stateArtifact.Encode()
	if err != nil {
		return itemState{}, err
	}
	if _, err := s.putObject(writeCtx, itemStateName(op.job.batchID, index), stateBytes, PutCondition{Generation: 0}); err != nil && !errors.Is(err, ErrPrecondition) {
		return itemState{}, err
	}
	return state, nil
}

// putSealedAnswer writes one sealed answer, with the item's state sealed
// beside it, create-only under the item's one name, and returns the name and
// the state artifact. Nothing is written before the state is sealed.
func (s *Service) putSealedAnswer(ctx context.Context, op *storageOperation, index int, answer sealedfmt.Answer, state itemState) (string, format3.Artifact, error) {
	statePlain, err := marshalItemStateCheckpoint(state)
	if err != nil {
		return "", format3.Artifact{}, err
	}
	stateArtifact, err := s.storage.protector.sealItemState(op.job, index, statePlain)
	clear(statePlain)
	if err != nil {
		return "", format3.Artifact{}, op.rememberError(err)
	}
	storedAnswer, err := answer.EncodeStored(stateArtifact)
	if err != nil {
		return "", format3.Artifact{}, err
	}
	answerName, err := sealedfmt.AnswerName(op.job.batchID, int64(index), "")
	if err != nil {
		return "", format3.Artifact{}, err
	}
	_, err = s.putObject(storageContext(ctx, op), answerName, storedAnswer, PutCondition{Generation: 0})
	return answerName, stateArtifact, err
}

// loadTakenSealedAnswerState reads the answer that another write stored first
// at the item's name, checks it and counts its state, which is the one that
// counts for the item. A separate state object missing beside it is then
// repaired as the listing repairs one, while op permits it: once op refuses,
// the answer still counts, and a later run's listing repairs the state.
//
// The state is accepted only while the worker holds the job: the lease is
// decided (checkLease) right before the state is returned. The hard end is
// not asked: an answer stored first counts whenever it is read, and once the
// hard end has come the worker's own answer, which was not stored, is logged
// as dropped.
//
// An answer that does not check, or whose state does not open, stops op
// (stopOnDamage): the run writes nothing further, its other items' answers
// and its lease's renewals included.
func (s *Service) loadTakenSealedAnswerState(ctx context.Context, op *storageOperation, index int, answerName string) (itemState, error) {
	stored, err := s.store.Get(ctx, answerName)
	if err != nil {
		return itemState{}, err
	}
	state, stateArtifact, err := s.parseAndOpenSealedAnswerState(op, index, stored.Data)
	if err != nil {
		return itemState{}, stopOnDamage(op, err)
	}
	if err := s.repairMissingSealedItemState(ctx, op, index, stateArtifact); err != nil && op.stoppedError() == nil {
		return itemState{}, err
	}
	if err := op.checkLease(); err != nil {
		return itemState{}, err
	}
	return state, nil
}

// repairMissingSealedItemState writes the separate state object of index from
// a checked answer's state artifact when the object is missing.
func (s *Service) repairMissingSealedItemState(ctx context.Context, op *storageOperation, index int, stateArtifact format3.Artifact) error {
	_, err := s.store.Get(ctx, itemStateName(op.job.batchID, index))
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	return s.repairSealedItemState(ctx, op, index, stateArtifact)
}

// repairSealedItemState writes the separate state object of index as a copy
// of the checked answer's state artifact, create-only: a state object written
// meanwhile stands. The write goes through op, so it is made only while op
// permits it.
func (s *Service) repairSealedItemState(ctx context.Context, op *storageOperation, index int, stateArtifact format3.Artifact) error {
	stateBytes, err := stateArtifact.Encode()
	if err != nil {
		return fmt.Errorf("%w: %w", errSealedAnswerUnreadable, err)
	}
	if _, err := s.putObject(storageContext(ctx, op), itemStateName(op.job.batchID, index), stateBytes, PutCondition{Generation: 0}); err != nil && !errors.Is(err, ErrPrecondition) {
		return err
	}
	return nil
}

// Stop the run before a slow diagnostic can let another item or the lease
// heartbeat write after a failed answer check.
func (s *Service) invalidSealedAnswer(op *storageOperation, check int) error {
	err := &heldCheckError{check: check}
	op.stop(err)
	s.logInvalid(activeJobName(op.job.batchID), op.job.epoch.String(), check)
	return err
}

// checkStoredSealedAnswer reads a stored answer found under index's name and
// checks it as the client checks an answer (sealedfmt.CheckFinished): its
// index is the name's, its run is empty, its enc has the result suite's
// length, and its signature verifies under the job's epoch for the job's
// batch id, header hash and count, the index and the empty run. It returns
// the state artifact stored beside it. An answer that does not parse is
// unreadable. One that parses and does not check is a failed check of the
// job, numbered as a record's (design, "The five checks"): check 3, the
// record's MAC, for its signature, and check 4, the record's contents, for
// its index, run or enc. One batch.custody_invalid line is logged, and
// nothing is counted or written.
func (s *Service) checkStoredSealedAnswer(op *storageOperation, index int, data []byte) (format3.Artifact, error) {
	answer, stateArtifact, err := sealedfmt.ParseStoredAnswer(data)
	if err != nil {
		return format3.Artifact{}, fmt.Errorf("%w: %w", errSealedAnswerUnreadable, err)
	}
	encSize, ok := sealedfmt.EncSize(op.job.seal.ResultSuite)
	if !ok || answer.Index != int64(index) || answer.Run != "" || len(answer.Enc) != encSize {
		return format3.Artifact{}, s.invalidSealedAnswer(op, 4)
	}
	key, err := s.storage.signer.resultSigningPublicKey(op.job.epoch)
	if err != nil {
		return format3.Artifact{}, op.rememberError(err)
	}
	if sealedfmt.VerifyAnswer(key, answer, op.job.batchID, op.job.seal.HeaderHash, op.job.manifest.Count, "") != nil {
		return format3.Artifact{}, s.invalidSealedAnswer(op, 3)
	}
	return stateArtifact, nil
}

func (s *Service) parseAndOpenSealedAnswerState(op *storageOperation, index int, data []byte) (itemState, format3.Artifact, error) {
	stateArtifact, err := s.checkStoredSealedAnswer(op, index, data)
	if err != nil {
		return itemState{}, format3.Artifact{}, err
	}
	state, err := s.openSealedAnswerState(op, index, stateArtifact)
	if err != nil {
		return itemState{}, format3.Artifact{}, err
	}
	return state, stateArtifact, nil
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

// openStoredSealedItemState opens an item's stored state object. The state is
// accepted only while the worker holds the job: once it is open, the lease
// is decided (checkLease) right before it is returned.
func (s *Service) openStoredSealedItemState(op *storageOperation, index int, stored []byte) (itemState, error) {
	if err := op.check(); err != nil {
		return itemState{}, err
	}
	artifact, err := format3.ParseArtifact(stored)
	if err != nil {
		return itemState{}, fmt.Errorf("%w: %w", errSealedAnswerUnreadable, err)
	}
	plaintext, err := s.storage.protector.openItemState(op.job, index, artifact)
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
	if err := op.checkLease(); err != nil {
		return itemState{}, err
	}
	return state, nil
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

// loadSealedItemStates counts the listed answers of a sealed job in two
// passes. The first reads and checks every listed answer, and opens the state
// that counts for it, and writes nothing (loadOneSealedItemState). The second
// runs only when every listed answer has passed: it writes, in index order,
// each separate state object found missing, as a copy of its checked
// answer's state (repairSealedItemState). One damaged answer anywhere in the
// listing ends the run before any repair.
func (s *Service) loadSealedItemStates(ctx context.Context, op *storageOperation, present []bool) ([]itemState, error) {
	batchID := op.job.batchID
	var mu sync.Mutex
	missing := map[int]format3.Artifact{}
	states, err := s.loadPresentItemStates(ctx, present, func(workCtx context.Context, index int) (itemState, error) {
		state, repair, err := s.loadOneSealedItemState(workCtx, op, batchID, index)
		if err == nil && repair != nil {
			mu.Lock()
			missing[index] = *repair
			mu.Unlock()
		}
		return state, err
	})
	if err != nil {
		return nil, err
	}
	for index := range present {
		repair, ok := missing[index]
		if !ok {
			continue
		}
		if err := s.repairSealedItemState(ctx, op, index, repair); err != nil {
			return nil, err
		}
	}
	// The states are accepted once the last copy's write is answered, while
	// the worker holds the job.
	if err := op.checkLease(); err != nil {
		return nil, err
	}
	return states, nil
}

// loadOneSealedItemState counts the stored answer of index and writes
// nothing: the answer is read and checked first (checkStoredSealedAnswer),
// and then the state that counts is the separate state object or, when that
// is missing, the answer's own, whose artifact is returned for the repair
// that copies it into the separate object (loadSealedItemStates). An answer
// or state that does not check stops op (stopOnDamage), so that nothing is
// written after it is seen, a renewal of the lease included.
func (s *Service) loadOneSealedItemState(ctx context.Context, op *storageOperation, batchID string, index int) (itemState, *format3.Artifact, error) {
	if err := op.check(); err != nil {
		return itemState{}, nil, err
	}
	answerName, err := sealedfmt.AnswerName(batchID, int64(index), "")
	if err != nil {
		return itemState{}, nil, errSealedAnswerUnreadable
	}
	storedAnswer, err := s.store.Get(ctx, answerName)
	if err != nil {
		return itemState{}, nil, err
	}
	stateArtifact, err := s.checkStoredSealedAnswer(op, index, storedAnswer.Data)
	if err != nil {
		return itemState{}, nil, stopOnDamage(op, err)
	}
	stored, err := s.store.Get(ctx, itemStateName(batchID, index))
	if err == nil {
		state, err := s.openStoredSealedItemState(op, index, stored.Data)
		return state, nil, stopOnDamage(op, err)
	}
	if !errors.Is(err, ErrNotFound) {
		return itemState{}, nil, err
	}
	// A missing separate state object beside a checked answer is rebuilt
	// from the answer's state artifact, once every listed answer has passed.
	state, err := s.openSealedAnswerState(op, index, stateArtifact)
	if err != nil {
		return itemState{}, nil, stopOnDamage(op, err)
	}
	if err := op.checkLease(); err != nil {
		return itemState{}, nil, err
	}
	return state, &stateArtifact, nil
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
func sealedItemContext(ctx context.Context, op *storageOperation, id string, index int64) context.Context {
	return trustedrouter.WithSealedItem(storageContext(ctx, op), id, index)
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
func SealedItemSettledUsage(ctx context.Context, reported Usage) (Usage, bool) {
	settled, ok := trustedrouter.SealedItemSettlement(ctx)
	if !ok {
		return Usage{}, false
	}
	return usageFromSealedSettlement(settled, reported), true
}

// sealedTooLateToStart compares full instants at the send decision.
// Exactly an hour before the hard end still permits a start.
func sealedTooLateToStart(now, end time.Time) bool {
	return now.After(end.Add(-sealedLastStartBeforeHardEnd))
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
	// nothing and took no more work; items already sent are let end.
	var tooLate atomic.Bool
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range work {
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
	inputName := inputObjectName(op.job.batchID)
	input, err := s.store.Get(ctx, inputName)
	if err != nil {
		return encryptedPayload{}, err
	}
	if err := op.check(); err != nil {
		return encryptedPayload{}, err
	}
	plaintext, err := s.storage.protector.open(ctx, op.job, inputName, input.Data)
	if err != nil {
		err = op.rememberError(err)
		if errors.Is(err, errHeldArtifact) {
			return encryptedPayload{}, fmt.Errorf("%w: %w", errSealedInput, err)
		}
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
