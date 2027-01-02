package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// The stored answers of a sealed Pool job (docs/design/sealed-pool-orders.md,
// "Running"). Each run writes under a name of its own, and an answer counts
// for its item once the job's record names its run.

// storeSealedPoolAnswer seals the answer that a run gave for one item, with
// the item's state beside it, and stores both in one create-only write under
// the run's name. The state is bound to the item and the run, and says which
// grant the item ran under and its tokens as they were held to its bounds:
// what a grant is settled for is computed from it. An answer of no grant (an
// item that was not run) has neither.
//
// It returns the state of the answer that stands. No other run uses the name,
// so when an answer stands already, it is that of an earlier try of this
// write whose answer was lost, and its state is read from it.
func (s *Service) storeSealedPoolAnswer(
	ctx context.Context,
	op *storageOperation,
	index int,
	run string,
	result Result,
	grantID string,
	capped auctionCappedTokens,
) (auctionItemState, error) {
	if s.storage == nil || s.storage.protector == nil || op == nil || op.job == nil || !sealedPoolContext(op.job) {
		return auctionItemState{}, errStorageInvalid
	}
	answer, base, err := s.sealRunAnswer(op, index, run, result)
	state := auctionItemState{
		finished: base.finished, failed: base.failed, usage: base.usage,
		grantID: grantID, capped: capped, run: run,
	}
	var statePlain []byte
	if err == nil {
		statePlain, err = marshalAuctionItemState(state)
	}
	if err == nil {
		err = s.putRunAnswer(ctx, op, index, run, answer, statePlain)
	}
	if err == nil {
		return state, nil
	}
	s.noteSealedAnswerDropped(op, index)
	if errors.Is(err, ErrPrecondition) {
		return s.readSealedPoolAnswer(ctx, op, index, run)
	}
	return auctionItemState{}, err
}

// readSealedPoolAnswer reads the stored answer of one item and run, checks
// it as a managed job's is checked (readSealedAnswerState) and returns the
// state stored in it. ErrNotFound says that the store has no such answer.
func (s *Service) readSealedPoolAnswer(ctx context.Context, op *storageOperation, index int, run string) (auctionItemState, error) {
	name, err := sealedfmt.AnswerName(op.job.batchID, int64(index), run)
	if err != nil {
		return auctionItemState{}, errSealedAnswerUnreadable
	}
	stored, err := s.store.Get(ctx, name)
	if definitelyAbsent(stored, err) {
		return auctionItemState{}, ErrNotFound
	}
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// Not the store's plain word that there is nothing: no proof.
			err = errors.New("batch: a stored answer could not be looked for")
		}
		return auctionItemState{}, err
	}
	stateArtifact, err := s.checkStoredRunAnswer(op, index, run, stored.Data)
	if err != nil {
		return auctionItemState{}, stopOnDamage(op, err)
	}
	plaintext, err := s.storage.protector.openRunState(op.job, index, run, stateArtifact)
	if err != nil {
		err = op.rememberError(err)
		if errors.Is(err, errHeldArtifact) {
			err = fmt.Errorf("%w: %w", errSealedAnswerUnreadable, err)
		}
		return auctionItemState{}, stopOnDamage(op, err)
	}
	state, err := unmarshalAuctionItemState(plaintext, run)
	clear(plaintext)
	if err != nil {
		return auctionItemState{}, stopOnDamage(op, fmt.Errorf("%w: %w", errSealedAnswerUnreadable, err))
	}
	if err := op.checkLease(); err != nil {
		return auctionItemState{}, err
	}
	return state, nil
}

// loadSealedPoolStates reads the answers that a job's record names and
// returns the state of each item. An item that no run is named for has the
// zero state. missing lists, in order, the items whose named answer the store
// says it does not have; every other failed read is an error, and nothing is
// concluded from it.
func (s *Service) loadSealedPoolStates(ctx context.Context, aj auctionJob) (states []auctionItemState, missing []int, err error) {
	runs, err := decodeAuctionKeptResults(aj.KeptResults, aj.RequestCounts.Total)
	if err != nil {
		return nil, nil, err
	}
	states = make([]auctionItemState, len(runs))
	absent := make([]bool, len(runs))
	named := make([]int, 0, len(runs))
	for index, run := range runs {
		if run != "" {
			named = append(named, index)
		}
	}
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	indexes := make(chan int)
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	failed := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
		cancel()
	}
	for range min(max(1, s.concurrency), len(named)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer panicguard.Catch("sealed_pool_load", "", failed)
			for index := range indexes {
				state, readErr := s.readSealedPoolAnswer(workCtx, aj.storage, index, runs[index])
				switch {
				case readErr == nil:
					states[index] = state
				case errors.Is(readErr, ErrNotFound):
					absent[index] = true
				default:
					failed(readErr)
				}
			}
		}()
	}
	for _, index := range named {
		select {
		case indexes <- index:
			continue
		case <-workCtx.Done():
		}
		break
	}
	close(indexes)
	wg.Wait()
	if firstErr != nil {
		return nil, nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	for index, gone := range absent {
		if gone {
			missing = append(missing, index)
		}
	}
	return states, missing, nil
}

// marshalAuctionItemState is the stored form of a Pool item's state, the one
// that an ordinary Pool job's state object has.
func marshalAuctionItemState(state auctionItemState) ([]byte, error) {
	return json.Marshal(auctionItemStateCheckpoint{
		Finished:          state.finished,
		Failed:            state.failed,
		Usage:             state.usage,
		CostMicrodollars:  state.usage.CostMicrodollars,
		GenerationID:      state.usage.GenerationID,
		Provider:          state.usage.Provider,
		Region:            state.usage.Region,
		GrantID:           state.grantID,
		GrantInputTokens:  state.capped.Input,
		GrantCachedTokens: state.capped.Cached,
		GrantOutputTokens: state.capped.Output,
	})
}

// unmarshalAuctionItemState reads what marshalAuctionItemState wrote for the
// answer of run.
func unmarshalAuctionItemState(plaintext []byte, run string) (auctionItemState, error) {
	var cp auctionItemStateCheckpoint
	if err := json.Unmarshal(plaintext, &cp); err != nil {
		return auctionItemState{}, err
	}
	cp.Usage.CostMicrodollars = cp.CostMicrodollars
	cp.Usage.GenerationID = cp.GenerationID
	cp.Usage.Provider = cp.Provider
	cp.Usage.Region = cp.Region
	return auctionItemState{
		finished: cp.Finished,
		failed:   cp.Failed,
		usage:    cp.Usage,
		grantID:  cp.GrantID,
		capped: auctionCappedTokens{
			Input:  cp.GrantInputTokens,
			Cached: cp.GrantCachedTokens,
			Output: cp.GrantOutputTokens,
		},
		run: run,
	}, nil
}
