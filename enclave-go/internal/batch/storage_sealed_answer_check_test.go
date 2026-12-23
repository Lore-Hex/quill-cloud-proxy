package batch

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// answerPlace is what an answer is sealed and signed for: an item's index,
// the job's count and header hash, and a run.
type answerPlace struct {
	index  int64
	count  int64
	header [sealedfmt.HashSize]byte
	run    string
}

// storedAnswerSignedFor makes a stored answer for item index of f's job with
// the job's own result key and the epoch's own signing key, sealed and
// signed for place, with the item's own state stored beside it.
func storedAnswerSignedFor(t *testing.T, f *sealedRunFixture, op *storageOperation, index int, place answerPlace) []byte {
	t.Helper()
	plaintext, itemState, err := sealedAnswerPlaintextAndState(Result{
		ID:       resultID(f.id, fmt.Sprintf("item-%d", index)),
		CustomID: fmt.Sprintf("item-%d", index),
		Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "placed", Body: map[string]any{"placed": true}},
		Usage:    Usage{PromptTokens: 3, CompletionTokens: 2, TotalTokens: 5, Cost: 0.0001, CostMicrodollars: 100},
	})
	if err != nil {
		t.Fatal(err)
	}
	statePlain, err := marshalItemStateCheckpoint(itemState)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := f.service.storage.protector.sealItemState(op.job, index, statePlain)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(message []byte) ([]byte, error) { return ed25519.Sign(f.sealed.signingKey, message), nil }
	answer, err := sealedfmt.SealAnswer(f.resultSuite, op.job.seal.ResultKey, f.id, place.header, place.index, place.count, place.run, plaintext, sign)
	if err != nil {
		t.Fatal(err)
	}
	return mustEncodeStoredAnswer(t, answer, artifact)
}

// TestSealedRunCountsNoAnswerNotSignedForItsItem: an answer stored under an
// item's name counts only when it checks as the client checks it: signed by
// the job's epoch for the job's batch id, header hash and count, the item's
// index and no run, with an encapsulation of the job's result suite. An
// answer signed for another count, header or index, one that names a run (no
// signature can name a run for a managed job's id, so it is the item's own
// answer with a run written in), one with one byte of its signature changed,
// or one with the other suite's encapsulation signed for its own place counts
// nothing, whether the run finds it in its listing or under the name its own
// answer was being written to. The run stops with the failed check's
// batch.custody_invalid line (check 4 for the index, run or encapsulation,
// check 3 for the signature), does not write the job's record, and does not
// finish.
func TestSealedRunCountsNoAnswerNotSignedForItsItem(t *testing.T) {
	same := func(own answerPlace) answerPlace { return own }
	// otherSuite gives an encapsulation of the size of the other suite's.
	otherSuite := func(a *sealedfmt.Answer) {
		size := 32
		if len(a.Enc) == size {
			size = 1120
		}
		a.Enc = bytes.Repeat([]byte{7}, size)
	}
	kinds := []struct {
		name   string
		place  func(own answerPlace) answerPlace
		change func(*sealedfmt.Answer)
		// resign: after change, the answer is signed again for its own place.
		resign bool
		check  int
	}{
		{"signed for another count", func(own answerPlace) answerPlace { own.count++; return own }, nil, false, 3},
		{"signed for another header", func(own answerPlace) answerPlace { own.header[1] ^= 0xff; return own }, nil, false, 3},
		{"signed for another index", func(own answerPlace) answerPlace { own.index++; return own }, nil, false, 4},
		{"naming a run", same, func(a *sealedfmt.Answer) { a.Run = "0-1" }, false, 4},
		{"with one signature byte changed", same, func(a *sealedfmt.Answer) { a.Sig[5] ^= 0x01 }, false, 3},
		{"with the other suite's encapsulation", same, otherSuite, true, 4},
	}
	const (
		listed    = "in its listing"
		takenName = "under the name the run writes to"
	)
	for _, kind := range kinds {
		for _, path := range []string{listed, takenName} {
			t.Run(kind.name+", "+path, func(t *testing.T) {
				f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:2], 1)
				_, op, _ := f.openWorkerOp(t, f.service)
				own := answerPlace{index: 0, count: op.job.manifest.Count, header: op.job.seal.HeaderHash}
				stored := storedAnswerSignedFor(t, f, op, 0, kind.place(own))
				if kind.change != nil {
					answer, artifact, err := sealedfmt.ParseStoredAnswer(stored)
					if err != nil {
						t.Fatal(err)
					}
					kind.change(&answer)
					if kind.resign {
						message, err := sealedfmt.AnswerSignatureInput(f.id, own.header, own.index, own.count, own.run, answer.Enc, answer.Ciphertext)
						if err != nil {
							t.Fatal(err)
						}
						copy(answer.Sig[:], ed25519.Sign(f.sealed.signingKey, message))
					}
					stored = mustEncodeStoredAnswer(t, answer, artifact)
				}
				answerName, err := sealedfmt.AnswerName(f.id, 0, "")
				if err != nil {
					t.Fatal(err)
				}
				switch path {
				case listed:
					f.putRaw(t, answerName, stored)
				case takenName:
					// The answer lands under the item's name after the run
					// listed none and before its own answer is written.
					f.store.beforePut = func(name string) error {
						if name != answerName {
							return nil
						}
						f.store.mu.Lock()
						f.store.beforePut = nil
						f.store.mu.Unlock()
						_, err := f.store.Put(context.Background(), answerName, stored, PutCondition{Generation: 0})
						return err
					}
				}

				j, runOp, gen := f.claimForRun(t, f.service)
				f.clearLogs()
				err = f.service.processSealed(t.Context(), j, runOp, gen)
				var failed *heldCheckError
				if !errors.As(err, &failed) || failed.check != kind.check {
					t.Fatalf("processSealed = %v, want check %d of the job failed", err, kind.check)
				}
				lines := f.logLines()
				for _, want := range []string{
					fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=%d", f.id, heldTestEpoch.String(), kind.check),
					fmt.Sprintf("batch.sealed_run_failed id=%q reason=damaged", f.id),
				} {
					if !slices.Contains(lines, want) {
						t.Fatalf("logs = %q, want %q", lines, want)
					}
				}
				if record, err := f.store.Get(t.Context(), f.name); err != nil || record.Generation != gen {
					t.Fatalf("the job's record was written: generation %d (%v), want %d", record.Generation, err, gen)
				}
				wantCalls := 0
				if path == takenName {
					wantCalls = 1
				}
				if calls := f.executor.snapshotCalls(); len(calls) != wantCalls {
					t.Fatalf("executor calls = %d, want %d", len(calls), wantCalls)
				}
			})
		}
	}
}

// TestSealedRunCountsAnAnswerSignedForItsItem is the control of the test
// above: the same answer, signed for its own item, is counted, and the job
// finishes.
func TestSealedRunCountsAnAnswerSignedForItsItem(t *testing.T) {
	f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:2], 1)
	_, op, _ := f.openWorkerOp(t, f.service)
	stored := storedAnswerSignedFor(t, f, op, 0, answerPlace{index: 0, count: op.job.manifest.Count, header: op.job.seal.HeaderHash})
	answerName, err := sealedfmt.AnswerName(f.id, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	f.putRaw(t, answerName, stored)
	j, runOp, gen := f.claimForRun(t, f.service)
	if err := f.service.processSealed(t.Context(), j, runOp, gen); err != nil {
		t.Fatalf("processSealed = %v, want the job finished", err)
	}
	if calls := f.executor.snapshotCalls(); len(calls) != 1 || calls[0].sealedIndex != 1 {
		t.Fatalf("executor calls = %+v, want item 1 only", calls)
	}
}

// TestSealedRunStopsWhenItCannotReadTheResultSigningKey: a stored answer is
// checked under the key its epoch signs with. When the sealed keyring does not
// give that key, because it no longer holds the epoch or because what it
// gives is not a key of that length, the run stops as for a key it may not
// use: errHeldKeyUnavailable, kept by the operation, logged with the reason
// permission. The answer is not taken for a damaged one: no
// batch.custody_invalid line, nothing counted, nothing written, no item
// sent.
func TestSealedRunStopsWhenItCannotReadTheResultSigningKey(t *testing.T) {
	cases := []struct {
		name   string
		refuse func(k *fakeSealedKeyring)
	}{
		{"the keyring does not hold the epoch", func(k *fakeSealedKeyring) { k.notHeld = true }},
		{"the keyring gives a key of another length", func(k *fakeSealedKeyring) {
			k.resultKey = k.signingKey.Public().(ed25519.PublicKey)[:ed25519.PublicKeySize-1]
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:2], 1)
			_, op, _ := f.openWorkerOp(t, f.service)
			stored := storedAnswerSignedFor(t, f, op, 0, answerPlace{index: 0, count: op.job.manifest.Count, header: op.job.seal.HeaderHash})
			answerName, err := sealedfmt.AnswerName(f.id, 0, "")
			if err != nil {
				t.Fatal(err)
			}
			f.putRaw(t, answerName, stored)
			j, runOp, gen := f.claimForRun(t, f.service)
			f.sealed.mu.Lock()
			tc.refuse(f.sealed)
			f.sealed.mu.Unlock()
			f.clearLogs()
			err = f.service.processSealed(t.Context(), j, runOp, gen)
			if !errors.Is(err, errHeldKeyUnavailable) || errors.As(err, new(*heldCheckError)) {
				t.Fatalf("processSealed = %v, want errHeldKeyUnavailable", err)
			}
			if err := runOp.check(); !errors.Is(err, errHeldKeyUnavailable) {
				t.Fatalf("the operation after the run = %v, want errHeldKeyUnavailable kept", err)
			}
			lines := f.logLines()
			if want := fmt.Sprintf("batch.sealed_run_failed id=%q reason=permission", f.id); !slices.Contains(lines, want) {
				t.Fatalf("logs = %q, want %q", lines, want)
			}
			for _, line := range lines {
				if strings.Contains(line, "batch.custody_invalid") {
					t.Fatalf("logs = %q, want no batch.custody_invalid line", lines)
				}
			}
			if record, err := f.store.Get(t.Context(), f.name); err != nil || record.Generation != gen {
				t.Fatalf("the job's record was written: generation %d (%v), want %d", record.Generation, err, gen)
			}
			if calls := f.executor.snapshotCalls(); len(calls) != 0 {
				t.Fatalf("executor calls = %d, want none", len(calls))
			}
		})
	}
}

// TestTakenAnswerCountsAndNothingIsWritten: a write that finds the item's
// name taken counts the standing answer, before the hard end and at it, and
// writes nothing for the item: the state is in the answer, and it has no copy
// to be made.
func TestTakenAnswerCountsAndNothingIsWritten(t *testing.T) {
	for _, tc := range []struct {
		name      string
		atHardEnd bool
	}{
		{"while writes are permitted", false},
		{"at the hard end", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, op, ansName, standing := takenAnswerFixture(t)
			before := nonHolderStoreNames(f.store)
			if tc.atHardEnd {
				f.store.beforePut = func(name string) error {
					if name == ansName {
						f.clocks.advanceCustody(time.Second)
					}
					return nil
				}
			}
			state, err := f.service.storeSealedAnswer(sealedItemContext(t.Context(), op, f.id, 0), op, 0, lateAnswer(f))
			f.store.beforePut = nil
			if err != nil || !state.finished || state.failed || state.usage != standing {
				t.Fatalf("storeSealedAnswer = (%+v, %v), want the standing answer's state", state, err)
			}
			if after := nonHolderStoreNames(f.store); !slices.Equal(after, before) {
				t.Fatalf("the store holds %q, want %q", after, before)
			}
		})
	}
}

// TestSealedRunWritesNothingUntilEveryListedAnswerChecks: a run reads and
// checks every listed answer before it writes anything. It reads item 0's
// answer first, which checks, and then item 1's: when item 1's is signed for
// another header, the run stops on it (check 3) having written nothing, and
// so it does when item 1's cannot be read for now: the job's record is as it
// was, and no item is sent. The control: with item 1's answer signed for its
// own item and read, both count and the job finishes.
func TestSealedRunWritesNothingUntilEveryListedAnswerChecks(t *testing.T) {
	unread := errors.New("the store did not answer the read")
	for _, tc := range []struct {
		name        string
		otherHeader bool
		readErr     error
	}{
		{"item 1's answer signed for another header", true, nil},
		{"item 1's answer that cannot be read for now", false, unread},
		{"item 1's answer signed for its own item", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:2], 1)
			_, op, _ := f.openWorkerOp(t, f.service)
			names := make([]string, 2)
			for index := range names {
				place := answerPlace{index: int64(index), count: op.job.manifest.Count, header: op.job.seal.HeaderHash}
				if index == 1 && tc.otherHeader {
					place.header[1] ^= 0xff
				}
				name, err := sealedfmt.AnswerName(f.id, int64(index), "")
				if err != nil {
					t.Fatal(err)
				}
				names[index] = name
				f.putRaw(t, name, storedAnswerSignedFor(t, f, op, index, place))
			}
			if tc.readErr != nil {
				f.store.beforeGet = func(_ context.Context, name string) error {
					if name == names[1] {
						return tc.readErr
					}
					return nil
				}
			}

			j, runOp, gen := f.claimForRun(t, f.service)
			f.store.mu.Lock()
			before := len(f.store.puts)
			f.store.mu.Unlock()
			err := f.service.processSealed(t.Context(), j, runOp, gen)
			f.store.mu.Lock()
			puts := slices.Clone(f.store.puts[before:])
			f.store.beforeGet = nil
			f.store.mu.Unlock()
			if calls := f.executor.snapshotCalls(); len(calls) != 0 {
				t.Fatalf("executor calls = %d, want none", len(calls))
			}

			if !tc.otherHeader && tc.readErr == nil {
				if err != nil {
					t.Fatalf("processSealed = %v, want the job finished", err)
				}
				if record, _, _ := f.openWorkerOp(t, f.service); record.RequestCounts != (RequestCounts{Total: 2, Completed: 2}) {
					t.Fatalf("counts = %+v, want both answers counted", record.RequestCounts)
				}
				return
			}
			var failed *heldCheckError
			if tc.otherHeader && (!errors.As(err, &failed) || failed.check != 3) {
				t.Fatalf("processSealed = %v, want check 3 of the job failed", err)
			}
			if tc.readErr != nil && !errors.Is(err, tc.readErr) {
				t.Fatalf("processSealed = %v, want the read's failure", err)
			}
			if len(puts) != 0 {
				t.Fatalf("%q were written before item 1's answer was checked", puts)
			}
			if record, err := f.store.Get(t.Context(), f.name); err != nil || record.Generation != gen {
				t.Fatalf("the job's record was written before every listed answer was checked: generation %d (%v), want %d", record.Generation, err, gen)
			}
		})
	}
}

// renewalGate holds a sealed run's lease renewals until the test lets one
// through (Service.managedRenewWait).
type renewalGate struct {
	waits chan context.Context
	renew chan struct{}
}

func holdRenewals(f *sealedRunFixture) *renewalGate {
	gate := &renewalGate{waits: make(chan context.Context, 16), renew: make(chan struct{})}
	f.service.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
		gate.waits <- ctx
		select {
		case <-gate.renew:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return gate
}

// renewOnce lets the lease's next renewal through and waits for its outcome:
// true when it was made (the lease then waits for the one after it), false
// when it was refused (the lease then ends the run's context).
func (g *renewalGate) renewOnce(t *testing.T) bool {
	t.Helper()
	var waiting context.Context
	select {
	case waiting = <-g.waits:
	case <-time.After(5 * time.Second):
		t.Fatal("the lease never waited for a renewal")
	}
	g.renew <- struct{}{}
	select {
	case <-g.waits:
		return true
	case <-waiting.Done():
		return false
	case <-time.After(5 * time.Second):
		t.Fatal("the renewal neither ended nor was refused")
	}
	return false
}

// TestSealedRunWritesNothingAfterItSeesDamage: once a run sees damage, it
// writes nothing further. The damage is a stored answer that does not check
// (signed for another header, check 3) or a state that does not open, in the
// run's listing, or an answer that does not check under the name an item's
// answer was being written to. A renewal of the lease due after the run saw
// it is refused, the job's record stays as it was, and the answer of an item
// still running then is not stored. The run's operation refuses a renewal
// after the run too, as it does after an unexpected name in the listing.
// (What was written before the damage was seen stays: the design, "Sealed
// managed execution".)
func TestSealedRunWritesNothingAfterItSeesDamage(t *testing.T) {
	const (
		badAnswer   = "an answer that does not check in its listing"
		noAnswer    = "an answer that cannot be read in its listing"
		badState    = "an answer's state that does not open in its listing"
		atTakenName = "an answer that does not check under the name an item's answer is written to"
		unexpected  = "an unexpected name in its listing"
	)
	for _, where := range []string{badAnswer, noAnswer, badState, atTakenName, unexpected} {
		t.Run(where, func(t *testing.T) {
			f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:2], 2)
			_, op, _ := f.openWorkerOp(t, f.service)
			answerName := func(index int64) string {
				name, err := sealedfmt.AnswerName(f.id, index, "")
				if err != nil {
					t.Fatal(err)
				}
				return name
			}
			place := func(index int64, otherHeader bool) answerPlace {
				placed := answerPlace{index: index, count: op.job.manifest.Count, header: op.job.seal.HeaderHash}
				if otherHeader {
					placed.header[1] ^= 0xff
				}
				return placed
			}
			// held is closed once the run's other work is under way and held,
			// which the damage then waits for; seen is closed once the run
			// has seen the damage, when the held work is told to stop. The
			// held work goes on at release.
			held, seen, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			waitFor := func(ch chan struct{}) {
				select {
				case <-ch:
				case <-time.After(10 * time.Second):
				}
			}
			holdAfterTheDamage := func(ctx context.Context) {
				close(held)
				select {
				case <-ctx.Done():
				case <-time.After(10 * time.Second):
				}
				close(seen)
				waitFor(release)
			}
			damage := func(err error) bool {
				var failed *heldCheckError
				return errors.Is(err, errSealedAnswerUnreadable) || errors.As(err, &failed)
			}
			switch where {
			case badAnswer, noAnswer, badState:
				// Item 1's answer or state is damaged. The read of item 0's
				// answer is held until the run has seen the damage, and the
				// read of item 1's waits until it is held.
				f.putRaw(t, answerName(0), storedAnswerSignedFor(t, f, op, 0, place(0, false)))
				bad := storedAnswerSignedFor(t, f, op, 1, place(1, where == badAnswer))
				switch where {
				case badAnswer:
					damage = func(err error) bool {
						var failed *heldCheckError
						return errors.As(err, &failed) && failed.check == 3
					}
				case noAnswer:
					bad = bad[:len(bad)-1]
					damage = func(err error) bool { return errors.Is(err, errSealedAnswerUnreadable) }
				case badState:
					answer, artifact, err := sealedfmt.ParseStoredAnswer(bad)
					if err != nil {
						t.Fatal(err)
					}
					artifact.Ciphertext = slices.Clone(artifact.Ciphertext)
					artifact.Ciphertext[0] ^= 0xff
					bad = mustEncodeStoredAnswer(t, answer, artifact)
				}
				f.putRaw(t, answerName(1), bad)
				var zero, one sync.Once
				f.store.beforeGet = func(ctx context.Context, name string) error {
					switch name {
					case answerName(0):
						zero.Do(func() { holdAfterTheDamage(ctx) })
					case answerName(1):
						one.Do(func() { waitFor(held) })
					}
					return nil
				}
			case atTakenName:
				// Item 0's answer finds its name taken by an answer that does
				// not check while item 1 is still running: item 0's call ends
				// once item 1's is held.
				bad := storedAnswerSignedFor(t, f, op, 0, place(0, true))
				damage = func(err error) bool {
					var failed *heldCheckError
					return errors.As(err, &failed) && failed.check == 3
				}
				f.store.beforePut = func(name string) error {
					if name != answerName(0) {
						return nil
					}
					f.store.mu.Lock()
					f.store.beforePut = nil
					f.store.mu.Unlock()
					_, err := f.store.Put(context.Background(), answerName(0), bad, PutCondition{Generation: 0})
					return err
				}
				f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
					if _, index, _ := trustedrouter.SealedItem(ctx); index == 1 {
						holdAfterTheDamage(ctx)
					} else {
						waitFor(held)
					}
					return http.StatusOK, "req-sealed", []byte(`{"id":"chatcmpl-sealed","usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1500}}`), nil
				}
			case unexpected:
				f.putRaw(t, sealedAnswerPrefix(f.id)+"unexpected.txt", []byte(`{}`))
				damage = func(err error) bool { return errors.Is(err, errSealedAnswerUnreadable) }
			}
			gate := holdRenewals(f)
			j, runOp, gen := f.claimForRun(t, f.service)
			done := make(chan error, 1)
			go func() { done <- f.service.processSealed(context.Background(), j, runOp, gen) }()

			renewed := false
			if where != unexpected {
				select {
				case <-seen:
				case <-time.After(15 * time.Second):
					t.Fatal("the run did not see the damage")
				}
				renewed = gate.renewOnce(t)
				close(release)
			}
			err := <-done
			if !damage(err) {
				t.Fatalf("processSealed = %v, want the damage", err)
			}
			if renewed {
				t.Error("a renewal of the lease was made after the damage was seen")
			}
			if record, err := f.store.Get(t.Context(), f.name); err != nil || record.Generation != gen {
				t.Fatalf("the job's record was written after the damage was seen: generation %d (%v), want %d", record.Generation, err, gen)
			}
			if where == atTakenName {
				if _, err := f.store.Get(t.Context(), answerName(1)); !errors.Is(err, ErrNotFound) {
					t.Fatalf("item 1's answer was stored after the damage was seen: %v", err)
				}
			}
			if err := runOp.renew(t.Context()); !damage(err) {
				t.Fatalf("a renewal through the run's operation after the run = %v, want the damage", err)
			}
		})
	}
}

// TestSealedRunOperationKeepsItsFirstStop: an operation stopped twice
// refuses every later check with the first stop's error.
func TestSealedRunOperationKeepsItsFirstStop(t *testing.T) {
	first, second := errors.New("first"), errors.New("second")
	op := &storageOperation{}
	op.stop(first)
	op.stop(second)
	if err := op.check(); !errors.Is(err, first) {
		t.Fatalf("check after two stops = %v, want the first stop's error", err)
	}
}
