package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

const (
	poolTestRun      = "7-1"
	poolTestLaterRun = "9-2"
	poolTestGrant    = "grant-1"
)

func sealedPoolTestResult(f *sealedPoolFixture, customID string) Result {
	return Result{
		ID: resultID(f.id, customID), CustomID: customID,
		Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-1", Body: map[string]any{"answer": "the answer's text"}},
		Usage:    Usage{PromptTokens: 11, CompletionTokens: 7, TotalTokens: 18, Provider: "a-provider"},
	}
}

var sealedPoolTestTokens = auctionCappedTokens{Input: 11, Cached: 3, Output: 7}

// The run's name is in the stored name, in the signature and in the name that
// the state is sealed under. The client opens the answer with its own key.
func TestStoreSealedPoolAnswer(t *testing.T) {
	f := newSealedPoolFixture(t, sealedPoolRegistered)
	op := f.load(t).storage
	clearStoreActivity(f.store)
	result := sealedPoolTestResult(f, "item-1")
	want, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	state, err := f.service.storeSealedPoolAnswer(t.Context(), op, 1, poolTestRun, result, poolTestGrant, sealedPoolTestTokens)
	if err != nil {
		t.Fatal(err)
	}
	wantState := auctionItemState{finished: true, usage: result.Usage, grantID: poolTestGrant, capped: sealedPoolTestTokens, run: poolTestRun}
	if state != wantState {
		t.Fatalf("state = %+v, want %+v", state, wantState)
	}
	name := "trustedrouter-batches/v1/auction/artifacts/" + f.id + "/answers/00000001/" + poolTestRun + ".json"
	f.store.mu.Lock()
	puts := slices.Clone(f.store.puts)
	f.store.mu.Unlock()
	if !slices.Equal(puts, []string{name}) {
		t.Fatalf("writes = %q, want the answer alone", puts)
	}
	stored, err := f.store.Get(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored.Data), "answer's text") || strings.Contains(string(stored.Data), poolTestGrant) {
		t.Fatal("the stored answer shows its text or its grant")
	}
	answer, _, err := sealedfmt.ParseStoredAnswer(stored.Data)
	if err != nil || answer.Index != 1 || answer.Run != poolTestRun {
		t.Fatalf("answer = %d %q, %v", answer.Index, answer.Run, err)
	}
	key, count := f.sealed.signingPublicKey(), op.job.manifest.Count
	if err := sealedfmt.VerifyAnswer(key, answer, f.id, op.job.seal.HeaderHash, count, poolTestRun); err != nil {
		t.Fatalf("the signature does not verify for its run: %v", err)
	}
	if sealedfmt.VerifyAnswer(key, answer, f.id, op.job.seal.HeaderHash, count, poolTestLaterRun) == nil {
		t.Fatal("the signature verifies for another run")
	}
	plain, err := sealedfmt.OpenAnswer(sealedfmt.SuiteX25519, f.resultKey, answer, f.id, op.job.seal.HeaderHash, count, poolTestRun)
	if err != nil || string(plain) != string(want) {
		t.Fatalf("opened = %q, %v; want %q", plain, err, want)
	}

	// Read back, it says the same. Under any other name it says nothing.
	if got, err := f.service.readSealedPoolAnswer(t.Context(), op, 1, poolTestRun); err != nil || got != wantState {
		t.Fatalf("read = %+v, %v", got, err)
	}
	for _, other := range []struct {
		index int
		run   string
	}{{0, poolTestRun}, {1, poolTestLaterRun}} {
		if _, err := f.service.readSealedPoolAnswer(t.Context(), op, other.index, other.run); err != ErrNotFound {
			t.Errorf("read of item %d, run %s = %v, want the plain ErrNotFound", other.index, other.run, err)
		}
	}
}

// One answer copied to another run's or item's name is damage: the worker
// stops writing. So is an answer whose state was made for another run.
func TestSealedPoolAnswerIsBoundToItsItemAndRun(t *testing.T) {
	copyTo := func(index int, run string) func(*testing.T, *sealedPoolFixture, StoredObject) (int, string) {
		return func(t *testing.T, f *sealedPoolFixture, stored StoredObject) (int, string) {
			name, err := sealedfmt.AnswerName(f.id, int64(index), run)
			if err != nil {
				t.Fatal(err)
			}
			f.put(t, name, stored.Data)
			return index, run
		}
	}
	for name, tc := range map[string]struct {
		change func(*testing.T, *sealedPoolFixture, StoredObject) (int, string)
		check  int
	}{
		"another run":  {copyTo(1, poolTestLaterRun), 4},
		"another item": {copyTo(2, poolTestRun), 4},
		"another run's state": {func(t *testing.T, f *sealedPoolFixture, stored StoredObject) (int, string) {
			op := f.load(t).storage
			if _, err := f.service.storeSealedPoolAnswer(t.Context(), op, 1, poolTestLaterRun, sealedPoolTestResult(f, "item-1"), "grant-2", sealedPoolTestTokens); err != nil {
				t.Fatal(err)
			}
			laterName, _ := sealedfmt.AnswerName(f.id, 1, poolTestLaterRun)
			later, err := f.store.Get(t.Context(), laterName)
			if err != nil {
				t.Fatal(err)
			}
			answer, _, err := sealedfmt.ParseStoredAnswer(later.Data)
			if err != nil {
				t.Fatal(err)
			}
			_, firstState, err := sealedfmt.ParseStoredAnswer(stored.Data)
			if err != nil {
				t.Fatal(err)
			}
			mixed, err := answer.EncodeStored(firstState)
			if err != nil {
				t.Fatal(err)
			}
			f.put(t, laterName, mixed)
			return 1, poolTestLaterRun
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSealedPoolFixture(t, sealedPoolRegistered)
			op := f.load(t).storage
			if _, err := f.service.storeSealedPoolAnswer(t.Context(), op, 1, poolTestRun, sealedPoolTestResult(f, "item-1"), poolTestGrant, sealedPoolTestTokens); err != nil {
				t.Fatal(err)
			}
			firstName, _ := sealedfmt.AnswerName(f.id, 1, poolTestRun)
			stored, err := f.store.Get(t.Context(), firstName)
			if err != nil {
				t.Fatal(err)
			}
			index, run := tc.change(t, f, stored)
			_, err = f.service.readSealedPoolAnswer(t.Context(), op, index, run)
			var failed *heldCheckError
			switch {
			case tc.check != 0 && (!errors.As(err, &failed) || failed.check != tc.check):
				t.Fatalf("read = %v, want check %d to fail", err, tc.check)
			case tc.check == 0 && !errors.Is(err, errSealedAnswerUnreadable):
				t.Fatalf("read = %v, want the state unreadable", err)
			}
			if op.stoppedError() == nil {
				t.Fatal("the damage did not stop the worker")
			}
			if _, err := f.service.storeSealedPoolAnswer(t.Context(), op, 0, poolTestRun, sealedPoolTestResult(f, "item-0"), poolTestGrant, sealedPoolTestTokens); err == nil {
				t.Fatal("an answer was stored after the damage")
			}
		})
	}
}

// A repeat of the same write finds the answer standing and counts it, not
// its own.
func TestSealedPoolAnswerStandsOnce(t *testing.T) {
	f := newSealedPoolFixture(t, sealedPoolRegistered)
	op := f.load(t).storage
	first, err := f.service.storeSealedPoolAnswer(t.Context(), op, 0, poolTestRun, sealedPoolTestResult(f, "item-0"), poolTestGrant, sealedPoolTestTokens)
	if err != nil {
		t.Fatal(err)
	}
	name, _ := sealedfmt.AnswerName(f.id, 0, poolTestRun)
	before, _ := f.store.Get(t.Context(), name)
	other := sealedPoolTestResult(f, "item-0")
	other.Usage.CompletionTokens = 99
	again, err := f.service.storeSealedPoolAnswer(t.Context(), op, 0, poolTestRun, other, "grant-2", auctionCappedTokens{Input: 1, Output: 1})
	if err != nil || again != first {
		t.Fatalf("again = %+v, %v; want the standing %+v", again, err, first)
	}
	if after, _ := f.store.Get(t.Context(), name); !reflect.DeepEqual(after, before) {
		t.Fatal("the standing answer was written over")
	}
}

// loadSealedPoolStates reads what the record names, says which named answers
// the store does not have, and concludes nothing from a read that failed.
func TestLoadSealedPoolStates(t *testing.T) {
	f := newSealedPoolFixture(t, sealedPoolRegistered)
	aj := f.load(t)
	want := make([]auctionItemState, 3)
	for index, run := range map[int]string{0: poolTestRun, 2: poolTestLaterRun} {
		state, err := f.service.storeSealedPoolAnswer(t.Context(), aj.storage, index, run, sealedPoolTestResult(f, "item"), poolTestGrant, sealedPoolTestTokens)
		if err != nil {
			t.Fatal(err)
		}
		want[index] = state
	}
	// An answer that the record does not name counts for nothing.
	if states, missing, err := f.service.loadSealedPoolStates(t.Context(), aj); err != nil || len(missing) != 0 || !reflect.DeepEqual(states, make([]auctionItemState, 3)) {
		t.Fatalf("nothing named: %+v, %v, %v", states, missing, err)
	}
	aj.KeptResults = encodeAuctionKeptResults(want)
	if states, missing, err := f.service.loadSealedPoolStates(t.Context(), aj); err != nil || len(missing) != 0 || !reflect.DeepEqual(states, want) {
		t.Fatalf("two named: %+v, %v, %v; want %+v", states, missing, err, want)
	}
	gone, _ := sealedfmt.AnswerName(f.id, 2, poolTestLaterRun)
	stored, err := f.store.Get(t.Context(), gone)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Delete(t.Context(), gone, stored.Generation); err != nil {
		t.Fatal(err)
	}
	want[2] = auctionItemState{}
	if states, missing, err := f.service.loadSealedPoolStates(t.Context(), aj); err != nil || !slices.Equal(missing, []int{2}) || !reflect.DeepEqual(states, want) {
		t.Fatalf("one gone: %+v, %v, %v", states, missing, err)
	}
	// The same word from the store inside another error proves nothing.
	f.store.beforeGet = func(_ context.Context, name string) error {
		if name == gone {
			return fmt.Errorf("a store's answer: %w", ErrNotFound)
		}
		return nil
	}
	if states, missing, err := f.service.loadSealedPoolStates(t.Context(), aj); err == nil || errors.Is(err, ErrNotFound) || states != nil || missing != nil {
		t.Fatalf("an unclear answer of the store: %+v, %v, %v", states, missing, err)
	}
}

// The states of the two kinds of job do not share a name, and one kind's
// function refuses the other's job.
func TestItemStateNamesKeepTheKindsApart(t *testing.T) {
	managed := &heldJob{batchID: heldTestID, manifest: format3.Manifest{Kind: format3.KindManaged}}
	pool := &heldJob{batchID: "batch_pool_" + strings.Repeat("1", 32), manifest: format3.Manifest{Kind: format3.KindPool}}
	if name, err := heldStateName(managed, 4, ""); err != nil || name != itemStateName(managed.batchID, 4) {
		t.Errorf("managed = %q, %v", name, err)
	}
	if name, err := heldStateName(pool, 4, poolTestRun); err != nil || name != auctionItemStateName(pool.batchID, 4, poolTestRun) {
		t.Errorf("Pool = %q, %v", name, err)
	}
	for _, tc := range []struct {
		job   *heldJob
		index int
		run   string
	}{{managed, 0, poolTestRun}, {pool, 0, ""}, {pool, 0, "x"}, {pool, 0, "07-1"}, {pool, -1, poolTestRun}, {pool, sealedfmt.MaxRequests, poolTestRun}} {
		if name, err := heldStateName(tc.job, tc.index, tc.run); err == nil {
			t.Errorf("%s item %d run %q has the name %q", tc.job.manifest.Kind, tc.index, tc.run, name)
		}
	}
}
