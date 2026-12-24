package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func repeated(code string, n int) []string { return slices.Repeat([]string{code}, n) }

// A refused order's job is finished in the pass that learned of the refusal:
// every item has the refusal's code, nothing was charged, and no order is left
// to be cancelled.
func TestSealedPoolFinishesARefusedJob(t *testing.T) {
	w := newSealedPoolWork(t, nil)
	w.orders.registerFn = w.placed("rejected", nil)
	if err := w.pass(t, w.service); err != nil {
		t.Fatal(err)
	}
	summary := w.requireFinished(t, sealedPoolEnd{status: StatusFailed, codes: repeated("pool_insufficient_balance", 3)})
	if summary.FinalizedAt != w.custody() || len(w.orders.cancelReqs) != 0 {
		t.Fatalf("finalized at %d, %d cancellations", summary.FinalizedAt, len(w.orders.cancelReqs))
	}
	if lines := w.logged("batch.final"); len(lines) != 1 || lines[0] != `batch.final id="`+w.id+`" status=failed completed=0 failed=3` {
		t.Fatalf("logged %q", lines)
	}
	if lines := w.logged("batch.hard_end"); len(lines) != 0 {
		t.Fatalf("logged %q", lines)
	}
}

// Whether a registration that was not confirmed got to the book is not known,
// so the order is cancelled once the decision about the job's end is stored, and
// so it is after a refusal that says nothing of an earlier try. The end does not
// wait for it: here the book answers only when the job's record is on its way
// out, and the request can go out as late as that.
func TestSealedPoolCancelsAnOrderThatMayStand(t *testing.T) {
	for name, c := range map[string]struct {
		answer orderAnswer
		end    sealedPoolEnd
	}{
		"not confirmed in time": {end: sealedPoolEnd{status: StatusExpired, codes: notRun(3)}},
		"refused later":         {answer: refusedBy(403, "key_disabled"), end: sealedPoolEnd{status: StatusFailed, codes: repeated("key_disabled", 3)}},
	} {
		for _, answers := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				w := newSealedPoolWork(t, nil)
				w.orders.registerFn = c.answer
				if c.answer == nil {
					w.waitTo(t, w.registerBefore())
				}
				var decided atomic.Bool
				w.hooks.setAfterPut(func(name string) error {
					if name == w.name && !decided.Load() {
						_, aj := w.loaded(t, w.service)
						decided.Store(aj.Ending != nil)
					}
					return nil
				})
				ending := make(chan struct{})
				w.hooks.setBeforeDelete(func(name string) error {
					if name == w.name {
						close(ending)
					}
					return nil
				})
				w.orders.cancelFn = func(ctx context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
					if !decided.Load() {
						t.Error("cancelled before the decision was written")
					}
					select {
					case <-ending:
					case <-time.After(10 * time.Second):
						t.Error("the end waits for the cancellation")
					}
					if err := sendcheck.Check(ctx); err != nil {
						t.Errorf("the request may not go out: %v", err)
					}
					if !answers {
						return nil, errors.New("no answer")
					}
					return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "canceled"}, nil
				}
				if err := w.pass(t, w.service); err != nil {
					t.Fatal(err)
				}
				w.requireFinished(t, c.end)
				want := []trustedrouter.AuctionOrderCancelRequest{{OrderID: w.pool.OrderID, APIKeyLookupHash: trustedrouter.LookupHash("owner")}}
				if !reflect.DeepEqual(w.orders.cancelReqs, want) {
					t.Fatalf("cancelled %+v", w.orders.cancelReqs)
				}
			})
		}
	}
}

// An order is not cancelled as long as the job's record does not say that the job
// ends, wherever that is decided: a worker that comes after a failed write can
// still go on with the order.
func TestSealedPoolCancelsNothingUndecided(t *testing.T) {
	registering := func(t *testing.T) *sealedPoolWork {
		w := newSealedPoolWork(t, nil)
		w.orders.cancelFn = func(_ context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
			return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "canceled"}, nil
		}
		return w
	}
	for name, c := range map[string]struct {
		job func(*testing.T) *sealedPoolWork
		end func(*testing.T, *sealedPoolWork)
	}{
		"its registration was not confirmed in time": {
			job: func(t *testing.T) *sealedPoolWork {
				w := registering(t)
				w.waitTo(t, w.registerBefore())
				return w
			},
			end: func(t *testing.T, w *sealedPoolWork) {
				w.requireFinished(t, sealedPoolEnd{status: StatusExpired, codes: notRun(3)})
			},
		},
		"its registration was refused": {
			job: func(t *testing.T) *sealedPoolWork {
				w := registering(t)
				w.orders.registerFn = refusedBy(403, "key_disabled")
				return w
			},
			end: func(t *testing.T, w *sealedPoolWork) {
				w.requireFinished(t, sealedPoolEnd{status: StatusFailed, codes: repeated("key_disabled", 3)})
			},
		},
		"its items were worked off": {
			job: func(t *testing.T) *sealedPoolWork {
				w, b := runningSealedPool(t)
				b.match()
				return w
			},
			end: func(t *testing.T, w *sealedPoolWork) { w.book.requireFilled(t) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := c.job(t)
			failed := 0
			w.hooks.setBeforePut(func(name string) error {
				if name != w.name {
					return nil
				}
				// The decision is what the worker writes next, once it has the
				// job and nothing is left to be registered, run or settled.
				_, aj := w.loaded(t, w.service)
				if aj.LeaseOwner == "" || len(aj.Grants) > 0 || aj.State != auctionStateRegistering && slices.Contains(w.named(), "") {
					return nil
				}
				failed++
				return errors.New("503")
			})
			if err := w.pass(t, w.service); err == nil || failed == 0 {
				t.Fatalf("the pass ended with %v after %d failed writes", err, failed)
			}
			if _, aj := w.loaded(t, w.service); aj.Ending != nil || len(w.orders.cancelReqs) != 0 {
				t.Fatalf("the record decides %+v, and the order was cancelled %d times", aj.Ending, len(w.orders.cancelReqs))
			}
			w.hooks.clearHooks()
			w.wait(t, 3*time.Minute)
			w.drive(t, w.worker(t, "worker-b"))
			c.end(t, w)
			if n := len(w.orders.cancelReqs); n != 1 {
				t.Fatalf("the order was cancelled %d times", n)
			}
		})
	}
}

// After the hard end and 45 seconds a job is finished from what is stored. The
// grants that were not settled stay in the finished record: the one that was
// closing with the numbers of its close, although one of its answers is gone
// since, and the one that was open with those of the answers that are there.
// They are named in one line with these numbers, and nobody asks the book or the
// owner's key.
func TestSealedPoolFinishesLate(t *testing.T) {
	closing := auctionGrantSettleNumbers{DeliveredQuantity: 2, InputTokens: 12, CachedTokens: 8, OutputTokens: 10}
	for name, clients := range map[string]bool{"with the clients": true, "without them": false} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, func(aj *auctionJob) {
				sealedPoolRegistered(aj)
				aj.GrantCostMicrodollars, aj.GrantsSettled = 700, true
			})
			w.keep(t, map[int]string{0: "grant-a", 1: "grant-a", 2: "grant-b"},
				auctionJobGrant{ID: "grant-a", State: auctionGrantStateClosing, Settle: &closing},
				auctionJobGrant{ID: "grant-b", State: auctionGrantStateOpen})
			w.remove(t, w.answerName(t, 1))
			w.waitTo(t, w.endBound()+45)
			svc := w.workerOn(t, "worker-b", w.hooks, clients)
			if err := w.pass(t, svc); err != nil {
				t.Fatal(err)
			}
			summary := w.requireFinished(t, sealedPoolEnd{
				status: StatusExpired, codes: []string{"", sealedNotRunCode, ""}, prompt: 20, completion: 10, cost: 700,
				unresolved: []auctionJobGrant{
					{ID: "grant-a", State: auctionGrantStateUnresolved, Settle: &closing},
					{ID: "grant-b", State: auctionGrantStateUnresolved, Settle: &auctionGrantSettleNumbers{DeliveredQuantity: 1, InputTokens: 6, CachedTokens: 4, OutputTokens: 5}},
				},
			})
			if summary.EndedAt != w.endBound() || summary.FinalizedAt != w.endBound()+45 {
				t.Fatalf("finalized at %d, ended at %d", summary.FinalizedAt, summary.EndedAt)
			}
			if n := len(w.orders.registerReqs) + len(w.orders.statusReqs) + len(w.orders.cancelReqs) + len(w.grants.claimReqs) + len(w.grants.renewReqs) + len(w.grants.settleReqs); n != 0 {
				t.Fatalf("%d calls to the book", n)
			}
			want := `batch.hard_end id="` + w.id + `" kind=pool what=pool_grant_unsettled grants="grant-a delivered=2 input_tokens=12 cached_tokens=8 output_tokens=10, ` +
				`grant-b delivered=1 input_tokens=6 cached_tokens=4 output_tokens=5" level=error`
			if lines := w.logged("batch.hard_end"); len(lines) != 1 || lines[0] != want {
				t.Fatalf("logged %q, want %q", lines, want)
			}
		})
	}
}

// A job whose every item has a kept answer completes, also when it is finished
// late, and one that was never registered is one that was not run.
func TestSealedPoolLateStatus(t *testing.T) {
	t.Run("every item has an answer", func(t *testing.T) {
		w := newSealedPoolWork(t, sealedPoolRegistered)
		w.keep(t, map[int]string{0: "grant-a", 1: "grant-a", 2: "grant-a"})
		w.waitTo(t, w.endBound()+45)
		if err := w.pass(t, w.service); err != nil {
			t.Fatal(err)
		}
		w.requireFinished(t, sealedPoolEnd{status: StatusCompleted, codes: []string{"", "", ""}, prompt: 30, completion: 15})
	})
	t.Run("never registered", func(t *testing.T) {
		w := newSealedPoolWork(t, nil)
		w.waitTo(t, w.endBound()+4000)
		if err := w.pass(t, w.service); err != nil {
			t.Fatal(err)
		}
		if summary := w.requireFinished(t, sealedPoolEnd{status: StatusExpired, codes: notRun(3)}); summary.EndedAt != w.endBound() {
			t.Fatalf("ended at %d", summary.EndedAt)
		}
	})
}

// A gateway that stops at any step of finishing leaves a job that the next one
// finishes: with the status and the code of the first decision, one answer for
// every item, and its signed summary.
func TestSealedPoolFinishesAfterAStop(t *testing.T) {
	t.Run("a refused job", func(t *testing.T) {
		stopAtEveryStep(t, 1, func(t *testing.T) *sealedPoolWork {
			w := newSealedPoolWork(t, func(aj *auctionJob) {
				aj.Status, aj.Ending = StatusFinalizing, &sealedPoolEnding{Status: StatusFailed, Code: "order_too_large"}
			})
			// Whatever the book would say now, the decision is written.
			w.orders.registerFn = w.placed("new", nil)
			return w
		}, func(t *testing.T, w *sealedPoolWork) {
			w.requireFinished(t, sealedPoolEnd{status: StatusFailed, codes: repeated("order_too_large", 3)})
			if len(w.orders.registerReqs) != 0 {
				t.Fatal("an ending job was registered")
			}
		})
	})
	t.Run("a job with unsettled grants", func(t *testing.T) {
		closing := auctionGrantSettleNumbers{DeliveredQuantity: 1, InputTokens: 6, CachedTokens: 4, OutputTokens: 5}
		stopAtEveryStep(t, 1, func(t *testing.T) *sealedPoolWork {
			w := newSealedPoolWork(t, sealedPoolRegistered)
			w.keep(t, map[int]string{0: "grant-a"}, auctionJobGrant{ID: "grant-a", State: auctionGrantStateClosing, Settle: &closing})
			w.waitTo(t, w.endBound()+45)
			return w
		}, func(t *testing.T, w *sealedPoolWork) {
			w.requireFinished(t, sealedPoolEnd{
				status: StatusExpired, codes: []string{"", sealedNotRunCode, sealedNotRunCode}, prompt: 10, completion: 5,
				unresolved: []auctionJobGrant{{ID: "grant-a", State: auctionGrantStateUnresolved, Settle: &closing}},
			})
		})
	})
}

// Finishing that is under way at the hard end stops, whatever it was at, and
// one that begins after the 45 seconds goes on from the first decision.
func TestSealedPoolFinishingStopsAtTheHardEnd(t *testing.T) {
	for writes := 1; writes <= 7; writes++ {
		w := newSealedPoolWork(t, nil)
		refused := func(aj *auctionJob) {
			aj.Status, aj.Ending = StatusFinalizing, &sealedPoolEnding{Status: StatusFailed, Code: "order_too_large"}
		}
		w.waitTo(t, w.endBound()-30)
		lease, ctx, _ := w.lease(t, w.service)
		if err := lease.update(ctx, refused); err != nil {
			t.Fatal(err)
		}
		if err := lease.releaseAt(ctx, 0); err != nil {
			t.Fatal(err)
		}
		// The claim, three answers, the selection, the summary and the
		// finished record. The hard end comes right after one of them.
		var n atomic.Int32
		w.hooks.setAfterPut(func(string) error {
			if int(n.Add(1)) == writes {
				w.clocks.advance(30 * time.Second)
				w.service.storage.marks.writeAll(context.Background())
			}
			return nil
		})
		w.service.concurrency = 1
		if err := w.pass(t, w.service); !errors.Is(err, errHardEnd) {
			t.Fatalf("the pass after write %d = %v", writes, err)
		}
		w.hooks.clearHooks()
		_, aj := w.loaded(t, w.service)
		if aj.NextAttemptAt != w.endBound()+45 || aj.LeaseOwner != "" || int(n.Load()) < writes {
			t.Fatalf("after %d of %d writes: owner %q, next attempt %d", n.Load(), writes, aj.LeaseOwner, aj.NextAttemptAt)
		}
		var answers int
		for _, name := range w.puts() {
			if strings.HasPrefix(name, sealedfmt.PoolArtifactPrefix+w.id+"/answers/") {
				answers++
			}
		}
		if want := min(max(writes-1, 0), 3); answers != want {
			t.Fatalf("%d answers were sent after %d writes, want %d", answers, writes, want)
		}

		w.serviceClock.advance(30 * time.Second)
		w.waitTo(t, w.endBound()+45)
		if err := w.pass(t, w.worker(t, "worker-b")); err != nil {
			t.Fatal(err)
		}
		ended := w.endBound()
		if writes >= 6 {
			// The summary was stored in time.
			ended -= 30
		}
		if summary := w.requireFinished(t, sealedPoolEnd{status: StatusFailed, codes: repeated("order_too_large", 3)}); summary.EndedAt != ended {
			t.Fatalf("after write %d: ended at %d, want %d", writes, summary.EndedAt, ended)
		}
	}
}

// A worker stops when the decision is stored and no run is chosen yet, and an
// answer that the record names is gone before the next worker goes on. That one
// goes by what is stored then: the item gets an error answer, and the totals
// count what is left. The decision stays, and nothing is run or settled again.
func TestSealedPoolAnswerIsGoneAfterTheDecision(t *testing.T) {
	w, b := runningSealedPool(t)
	w.lookUntil(t, w.service, func(name string) bool {
		if name != w.name {
			return false
		}
		_, aj := w.loaded(t, w.service)
		return aj.Ending != nil
	})
	_, stopped := w.loaded(t, w.service)
	if want := (sealedPoolEnding{Status: StatusCompleted, Code: sealedNotRunCode}); *stopped.Ending != want {
		t.Fatalf("the decision is %+v, want %+v", *stopped.Ending, want)
	}
	w.remove(t, w.answerName(t, 1))
	w.wait(t, 3*time.Minute)
	if n := w.drive(t, w.worker(t, "worker-b")); n != 1 {
		t.Fatalf("%d more passes", n)
	}
	summary := w.requireFinished(t, sealedPoolEnd{
		status: StatusCompleted, codes: []string{"", sealedNotRunCode, ""},
		prompt: 2 * bookInputTokens, completion: 2 * bookOutputTokens, cost: b.charged,
	})
	if summary.Completed != 2 || summary.Failed != 1 {
		t.Fatalf("the summary counts %d and %d", summary.Completed, summary.Failed)
	}
	if want := map[int]int{0: 1, 1: 1, 2: 1}; !maps.Equal(b.runs, want) {
		t.Fatalf("the items ran %v times, want %v", b.runs, want)
	}
	if want := map[string]auctionGrantSettleNumbers{"grant-1": bookNumbers(3)}; !reflect.DeepEqual(b.settled(), want) || len(w.grants.settleReqs) != 1 {
		t.Fatalf("settled for %+v with %d requests, want %+v", b.settled(), len(w.grants.settleReqs), want)
	}
}

// Once the record names the selection nothing changes it: an answer that is
// lost later is still the one that is named, and what a second worker signs is
// what the first one signed. The summary that lands first stands.
func TestSealedPoolSelectionStands(t *testing.T) {
	build := func(t *testing.T) *sealedPoolWork {
		w := newSealedPoolWork(t, sealedPoolRegistered)
		w.keep(t, map[int]string{0: "grant-a", 1: "grant-a"})
		w.waitTo(t, w.endBound()+45)
		return w
	}
	t.Run("an answer is lost after it", func(t *testing.T) {
		w := build(t)
		pass, ctx := w.begin(t, w.service)
		if err := pass.selectAnswers(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pass.lease.releaseAt(ctx, 0); err != nil {
			t.Fatal(err)
		}
		_, selected := w.loaded(t, w.service)
		lost := w.answerName(t, 1)
		w.remove(t, lost)
		if err := w.pass(t, w.worker(t, "worker-b")); err != nil {
			t.Fatal(err)
		}
		object, _ := w.store.object(w.summaryName())
		summary, err := sealedfmt.ParseSummary(object.data)
		if err != nil || summary.Completed != 2 || summary.Failed != 1 || len(summary.Kept) != len(selected.KeptResults) || summary.Usage.PromptTokens != 20 {
			t.Fatalf("summary %+v, %v; the record had selected %+v", summary, err, selected.KeptResults)
		}
		if _, ok := w.store.object(lost); ok {
			t.Fatal("the lost answer was written again")
		}
	})
	t.Run("a summary on its way", func(t *testing.T) {
		w := build(t)
		other := w.worker(t, "worker-b")
		var once atomic.Bool
		w.hooks.setBeforePut(func(name string) error {
			// The first worker's summary is on its way when its lease runs
			// out. The second worker finishes the job.
			if name == w.summaryName() && once.CompareAndSwap(false, true) {
				w.wait(t, 3*time.Minute)
				if err := w.pass(t, other); err != nil {
					t.Error(err)
				}
			}
			return nil
		})
		if err := w.pass(t, w.service); err == nil {
			t.Fatal("the first worker's pass did not fail")
		}
		summary := w.requireFinished(t, sealedPoolEnd{status: StatusExpired, codes: []string{"", "", sealedNotRunCode}, prompt: 20, completion: 10})
		if summary.FinalizedAt != w.endBound()+45+180 || len(w.logged("batch.final")) != 1 {
			t.Fatalf("finalized at %d; logged %q", summary.FinalizedAt, w.logged("batch.final"))
		}
	})
}

// A job from its create to its client's read, by the code of the two and of the
// worker between them. An answer can be gone when the job ends, although its
// grant was closed and settled with it in the same pass. The end goes by what is
// stored right before the decision: the item gets an error answer without
// tokens, what the grant was settled for and what it cost stay, and the client
// reads a whole result.
func TestSealedPoolFromCreateToRead(t *testing.T) {
	for name, lost := range map[string]bool{"every answer is there": false, "one is gone after its settlement": true} {
		t.Run(name, func(t *testing.T) {
			w, front := createdSealedPool(t)
			b := w.openBook(t)
			b.eager = true
			w.service.concurrency = 1
			w.grants.settleFn = func(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				answer, err := b.answerSettle(ctx, req)
				if lost {
					w.remove(t, w.answerName(t, 1))
				}
				return answer, err
			}
			if n := w.drive(t, w.service); n != 1 {
				t.Fatalf("%d passes", n)
			}
			want := sealedPoolEnd{status: StatusCompleted, codes: make([]string, 3), prompt: 3 * bookInputTokens, completion: 3 * bookOutputTokens, cost: bookCharge(trustedrouter.AuctionGrantSettleRequest{
				DeliveredQuantity: 3, InputTokens: 3 * (bookInputTokens - bookCachedTokens), CachedTokens: 3 * bookCachedTokens, OutputTokens: 3 * bookOutputTokens,
			})}
			if lost {
				want.status, want.codes[1] = StatusExpired, sealedNotRunCode
				want.prompt, want.completion = 2*bookInputTokens, 2*bookOutputTokens
			}
			w.requireFinished(t, want)
			if got := b.settled(); len(got) != 1 || got["grant-1"] != bookNumbers(3) || b.charged != want.cost {
				t.Fatalf("settled for %+v, charged %d", got, b.charged)
			}

			whole := readSealedFinished(t, front, "owner", sealedReadHeadersOf(w.batch), w.id)
			summary, answers, err := sealedfmt.ReadResponseParts(whole)
			if err != nil {
				t.Fatal(err)
			}
			opened, err := sealedfmt.CheckFinished(summary, answers, w.batch, heldTestEpoch, w.resultKey, w.sealed.signingPublicKey())
			if err != nil || len(opened) != 3 {
				t.Fatalf("the client's check of %d answers: %v", len(opened), err)
			}
			for index, answer := range opened {
				if said := bytes.Contains(answer.Plaintext, []byte(sealedNotRunCode)); said != (want.codes[index] != "") {
					t.Errorf("the client reads for item %d: %s", index, answer.Plaintext)
				}
			}
		})
	}
}

// What a grant that was not settled is to be settled for is said before the
// summary is written: when the job's key is lost right after that write, no
// worker can check the active record any more, and none comes back to the job.
// Every pass that is about to write the summary says it. One that finds the
// summary has nothing to add.
func TestSealedPoolUnsettledIsSaidBeforeTheSummary(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	w.keep(t, map[int]string{0: "grant-a"}, auctionJobGrant{ID: "grant-a", State: auctionGrantStateOpen})
	w.waitTo(t, w.endBound()+45)
	line := fmt.Sprintf("batch.hard_end id=%q kind=pool what=pool_grant_unsettled grants=%q level=error", w.id,
		"grant-a delivered=1 input_tokens=6 cached_tokens=4 output_tokens=5")
	for i, c := range []struct {
		// before is why the summary's write fails, and after is why the
		// gateway has no answer to it, nor to any later write.
		before, after error
		// said is how many lines there are when the summary is on its way.
		said int
	}{
		{before: errors.New("503"), said: 1},
		{after: errGatewayStopped, said: 2},
		{},
	} {
		said := 0
		// Two error answers can be written at the same time.
		var stopped atomic.Bool
		w.hooks.setBeforePut(func(name string) error {
			if name == w.summaryName() {
				said = len(w.logged("batch.hard_end"))
				return c.before
			}
			return nil
		})
		w.hooks.setAfterPut(func(name string) error {
			if name == w.summaryName() {
				stopped.Store(true)
			}
			if stopped.Load() {
				return c.after
			}
			return nil
		})
		if err := w.pass(t, w.service); (err != nil) != (c.before != nil || c.after != nil) || said != c.said {
			t.Fatalf("pass %d ended with %v; %d lines were there before the summary, want %d", i+1, err, said, c.said)
		}
		w.wait(t, 3*time.Minute)
	}
	w.hooks.clearHooks()
	if lines := w.logged("batch.hard_end"); !slices.Equal(lines, []string{line, line}) {
		t.Fatalf("logged %q, want %q twice", lines, line)
	}
	w.requireFinished(t, sealedPoolEnd{
		status: StatusExpired, codes: []string{"", sealedNotRunCode, sealedNotRunCode}, prompt: 10, completion: 5,
		unresolved: []auctionJobGrant{{ID: "grant-a", State: auctionGrantStateUnresolved, Settle: &auctionGrantSettleNumbers{DeliveredQuantity: 1, InputTokens: 6, CachedTokens: 4, OutputTokens: 5}}},
	})
}

// A read that fails says nothing about the answer: nothing is decided, and the
// next pass finds it. An answer that the store does not have is replaced by an
// error answer.
func TestSealedPoolFailedReadIsNoEvidence(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	w.keep(t, map[int]string{0: "grant-a", 1: "grant-a", 2: "grant-a"})
	w.waitTo(t, w.endBound()+45)
	name := w.answerName(t, 1)
	for _, failure := range []error{errors.New("503"), errors.Join(ErrNotFound, errors.New("not sure"))} {
		w.hooks.setBeforeGet(func(_ context.Context, asked string) error {
			if asked == name {
				return failure
			}
			return nil
		})
		if err := w.pass(t, w.service); err == nil {
			t.Fatal("the pass went on without the answer")
		}
		if _, aj := w.loaded(t, w.service); aj.Ending != nil || aj.NextAttemptAt == 0 {
			t.Fatalf("ending %+v, next attempt %d", aj.Ending, aj.NextAttemptAt)
		}
		w.hooks.clearHooks()
		w.wait(t, defaultAuctionRetryDelay)
	}
	if err := w.pass(t, w.service); err != nil {
		t.Fatal(err)
	}
	w.requireFinished(t, sealedPoolEnd{status: StatusCompleted, codes: []string{"", "", ""}, prompt: 30, completion: 15})
}

// A create that was on its way for a long time can put its first record, and
// its input, back after the job was finished and cleaned up. They are removed
// again, and the finished record keeps the grant that was not settled.
func TestSealedPoolLateCreateChangesNothing(t *testing.T) {
	closing := auctionGrantSettleNumbers{DeliveredQuantity: 1, InputTokens: 6, CachedTokens: 4, OutputTokens: 5}
	end := sealedPoolEnd{
		status: StatusExpired, codes: []string{"", sealedNotRunCode, sealedNotRunCode}, prompt: 10, completion: 5,
		unresolved: []auctionJobGrant{{ID: "grant-a", State: auctionGrantStateUnresolved, Settle: &closing}},
	}
	finished := func(t *testing.T) (*sealedPoolWork, []byte) {
		w := newSealedPoolWork(t, sealedPoolRegistered)
		input, _ := w.store.object(auctionInputObjectName(w.id))
		w.keep(t, map[int]string{0: "grant-a"}, auctionJobGrant{ID: "grant-a", State: auctionGrantStateClosing, Settle: &closing})
		w.waitTo(t, w.endBound()+45)
		if err := w.pass(t, w.service); err != nil {
			t.Fatal(err)
		}
		w.requireFinished(t, end)
		return w, input.data
	}
	firstRecord := func(aj *auctionJob) {
		aj.State, aj.WorkspaceID, aj.Status = auctionStateRegistering, "", StatusValidating
	}
	comeBack := func(t *testing.T, w *sealedPoolWork, input []byte, change func(*auctionJob)) {
		w.put(t, auctionInputObjectName(w.id), input)
		active := w.pool
		change(&active)
		record, err := json.Marshal(active)
		if err != nil {
			t.Fatal(err)
		}
		w.writeRecord(t, record)
	}
	t.Run("the finished record is there", func(t *testing.T) {
		w, input := finished(t)
		before := w.generation(auctionTerminalJobName(w.id))
		comeBack(t, w, input, firstRecord)
		w.wait(t, time.Hour)
		if err := w.pass(t, w.worker(t, "worker-b")); err != nil {
			t.Fatal(err)
		}
		w.requireFinished(t, end)
		if after := w.generation(auctionTerminalJobName(w.id)); after != before {
			t.Fatal("the finished record was written again")
		}
		if n := len(w.registerRequests()); n != 0 {
			t.Fatalf("%d registrations", n)
		}
	})
	t.Run("a record with another selection", func(t *testing.T) {
		// Only the record with the selection that the summary was made from
		// can say what the finished record lacks.
		w, input := finished(t)
		before := w.generation(auctionTerminalJobName(w.id))
		comeBack(t, w, input, func(aj *auctionJob) {
			aj.Status, aj.Ending = StatusFinalizing, &sealedPoolEnding{Status: StatusExpired, Code: sealedNotRunCode, Selected: true}
			aj.KeptResults, aj.RequestCounts.Failed, aj.Usage = []auctionKeptResults{{Run: "9-9", Items: "0-2"}}, 3, &Usage{}
			aj.Grants = []auctionJobGrant{{ID: "grant-b", State: auctionGrantStateUnresolved, Settle: &auctionGrantSettleNumbers{}}}
		})
		w.wait(t, time.Hour)
		if err := w.pass(t, w.service); err != nil {
			t.Fatal(err)
		}
		w.requireFinished(t, end)
		if after := w.generation(auctionTerminalJobName(w.id)); after != before {
			t.Fatal("the finished record was written again")
		}
	})
	t.Run("it cannot be read", func(t *testing.T) {
		w, input := finished(t)
		comeBack(t, w, input, firstRecord)
		w.wait(t, time.Hour)
		w.hooks.setBeforeGet(func(_ context.Context, name string) error {
			if name == auctionTerminalJobName(w.id) {
				return errors.New("503")
			}
			return nil
		})
		if err := w.pass(t, w.service); err == nil {
			t.Fatal("the pass went on")
		}
		if _, ok := w.store.object(w.name); !ok {
			t.Fatal("the record was removed")
		}
		w.hooks.clearHooks()
		w.wait(t, defaultAuctionRetryDelay)
		if err := w.pass(t, w.service); err != nil {
			t.Fatal(err)
		}
		w.requireFinished(t, end)
	})
	// Without a finished record of the job and its summary there is a new one,
	// made from the summary. Nobody knows of the grant any more.
	for name, change := range map[string]func(t *testing.T, w *sealedPoolWork, name string){
		"it is gone": func(t *testing.T, w *sealedPoolWork, name string) { w.remove(t, name) },
		"it is not a record": func(t *testing.T, w *sealedPoolWork, name string) {
			w.put(t, name, []byte("{}"))
		},
		"it is damaged": func(t *testing.T, w *sealedPoolWork, name string) {
			object, _ := w.store.object(name)
			envelope, _ := format3.ParseEnvelope(object.data)
			envelope.Record = bytes.Replace(envelope.Record, []byte("grant-a"), []byte("grant-b"), 1)
			data, err := envelope.Encode()
			if err != nil {
				t.Fatal(err)
			}
			w.put(t, name, data)
		},
		"it says another end": func(t *testing.T, w *sealedPoolWork, name string) {
			stored, err := w.store.Get(t.Context(), name)
			if err != nil {
				t.Fatal(err)
			}
			record, err := w.service.loadAuctionJob(t.Context(), stored, "")
			if err != nil {
				t.Fatal(err)
			}
			record.Status = StatusFailed
			data, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := w.writer.sealRecord(w.held, name, data)
			if err != nil {
				t.Fatal(err)
			}
			w.put(t, name, encoded)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, input := finished(t)
			finishedName := auctionTerminalJobName(w.id)
			before, _ := w.store.object(finishedName)
			change(t, w, finishedName)
			if after, _ := w.store.object(finishedName); bytes.Equal(before.data, after.data) {
				t.Fatal("nothing was changed")
			}
			comeBack(t, w, input, firstRecord)
			w.wait(t, time.Hour)
			if err := w.pass(t, w.service); err != nil {
				t.Fatal(err)
			}
			none := end
			none.unresolved = nil
			w.requireFinished(t, none)
		})
	}
}

// The numbers of a signed summary end at 2^53.
func TestSealedPoolUsageAtTheLimit(t *testing.T) {
	const limit = 1 << 53
	state := func(input, cached, output int64) auctionItemState {
		return auctionItemState{finished: true, grantID: "grant-a", run: "1-1", capped: auctionCappedTokens{Input: input, Cached: cached, Output: output}}
	}
	for name, c := range map[string]struct {
		states             []auctionItemState
		charged            int64
		prompt, completion int64
		cost               int64
	}{
		"below":       {states: []auctionItemState{state(1, 2, 3), state(4, 5, 6)}, charged: 7, prompt: 12, completion: 9, cost: 7},
		"at it":       {states: []auctionItemState{state(limit-2, 1, limit-1), state(1, 0, 1)}, charged: limit, prompt: limit, completion: limit, cost: limit},
		"one above":   {states: []auctionItemState{state(limit-2, 1, limit-1), state(2, 0, 2)}, charged: limit + 1, prompt: limit, completion: limit, cost: limit},
		"no response": {states: []auctionItemState{{finished: true, failed: true, run: "1-1"}}},
	} {
		usage := sealedPoolUsage(c.states, c.charged)
		if int64(usage.PromptTokens) != c.prompt || int64(usage.CompletionTokens) != c.completion || int64(usage.CostMicrodollars) != c.cost || usage.IsBYOK {
			t.Errorf("%s: %+v", name, usage)
		}
	}

	// A job that the book charged more for than that gets its summary, too.
	w := newSealedPoolWork(t, func(aj *auctionJob) {
		sealedPoolRegistered(aj)
		aj.GrantCostMicrodollars = limit + 1
	})
	w.waitTo(t, w.endBound()+45)
	if err := w.pass(t, w.service); err != nil {
		t.Fatal(err)
	}
	w.requireFinished(t, sealedPoolEnd{status: StatusExpired, codes: notRun(3), cost: limit})
}

// Of two workers one finishes the job. What the other one still had on its way
// when its lease ended changes nothing.
func TestSealedPoolOneWorkerFinishes(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	w.keep(t, map[int]string{0: "grant-a"})
	w.waitTo(t, w.endBound()+45)
	other := w.worker(t, "worker-b")
	var writes atomic.Int32
	var taken atomic.Bool
	w.hooks.setBeforePut(func(name string) error {
		// The first worker's selection waits until its lease is over and the
		// other worker has finished the job.
		if name == w.name && writes.Add(1) == 3 && taken.CompareAndSwap(false, true) {
			w.wait(t, 3*time.Minute)
			if err := w.pass(t, other); err != nil {
				t.Error(err)
			}
		}
		return nil
	})
	if err := w.pass(t, w.service); !errors.Is(err, errLeaseLost) {
		t.Fatalf("the first worker's pass = %v", err)
	}
	w.requireFinished(t, sealedPoolEnd{status: StatusExpired, codes: []string{"", sealedNotRunCode, sealedNotRunCode}, prompt: 10, completion: 5})
	if lines := w.logged("batch.final"); len(lines) != 1 {
		t.Fatalf("logged %q", lines)
	}
}
