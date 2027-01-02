package batch

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// runningSealedPool is a job whose order is registered, with a book that has
// grants of the given sizes for it. Its gateway runs one item at a time.
func runningSealedPool(t *testing.T, plan ...int) (*sealedPoolWork, *sealedPoolBook) {
	t.Helper()
	w := newSealedPoolWork(t, sealedPoolRegistered)
	b := w.openBook(t, plan...)
	w.service.concurrency = 1
	return w, b
}

// answers is what the names of the job's stored answers begin with.
func (w *sealedPoolWork) answers() string { return sealedfmt.PoolArtifactPrefix + w.id + "/answers/" }

// lookUntil has svc look at the job until stop says that svc stops right after
// a write of the object with that name, which the store has taken.
func (w *sealedPoolWork) lookUntil(t *testing.T, svc *Service, stop func(name string) bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w.hooks.setAfterPut(func(name string) error {
		if ctx.Err() == nil && stop(name) {
			cancel()
			return errGatewayStopped
		}
		return nil
	})
	w.look(ctx, svc)
	w.hooks.clearHooks()
	if ctx.Err() == nil {
		t.Fatal("the gateway did not get there")
	}
}

// grantsNow are the grants that the stored record lists.
func (w *sealedPoolWork) grantsNow(t *testing.T) []auctionJobGrant {
	t.Helper()
	_, aj := w.loaded(t, w.service)
	return aj.Grants
}

// overloads are the reports to the book that a provider was overloaded.
func (w *sealedPoolWork) overloads() []trustedrouter.AuctionGrantOverloadRequest {
	w.grants.mu.Lock()
	defer w.grants.mu.Unlock()
	return slices.Clone(w.grants.overloadReqs)
}

// steps has what the gateways do with the job written down, in order: the
// calls of the book and of the provider, the job's objects as they are written,
// with what the record says, and the ones that are deleted. The cancellation of
// the order is left out, since no step waits for it.
func (w *sealedPoolWork) steps(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var steps []string
	note := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		steps = append(steps, fmt.Sprintf(format, args...))
	}
	short := func(name string) string {
		switch name {
		case w.name:
			return "record"
		case auctionTerminalJobName(w.id):
			return "finished record"
		case auctionInputObjectName(w.id):
			return "input"
		case w.summaryName():
			return "summary"
		}
		if rest, ok := strings.CutPrefix(name, w.answers()); ok {
			index, err := strconv.Atoi(strings.Split(rest, "/")[0])
			if err != nil {
				t.Errorf("the name of an answer: %q", name)
			}
			return fmt.Sprintf("answer %d", index)
		}
		return "grant"
	}
	w.hooks.setAfterPut(func(name string) error {
		if !strings.Contains(name, w.id) {
			return nil
		}
		if name != w.name {
			note("write %s", short(name))
			return nil
		}
		_, aj := w.loaded(t, w.service)
		said := aj.State
		if aj.Ending != nil {
			said = fmt.Sprintf("ends %s, selected %t", aj.Ending.Status, aj.Ending.Selected)
		}
		runs, err := decodeAuctionKeptResults(aj.KeptResults, aj.RequestCounts.Total)
		if err != nil {
			t.Error(err)
		}
		for index, run := range runs {
			if run != "" {
				said += fmt.Sprintf(", item %d", index)
			}
		}
		for _, grant := range aj.Grants {
			said += fmt.Sprintf(", %s %s", grant.ID, grant.State)
			if grant.Settle != nil {
				said += fmt.Sprintf(" with %d", grant.Settle.DeliveredQuantity)
			}
		}
		if aj.GrantCostMicrodollars > 0 {
			said += fmt.Sprintf(", cost %d", aj.GrantCostMicrodollars)
		}
		if aj.LeaseOwner == "" {
			said += ", let go"
		}
		note("record: %s", said)
		return nil
	})
	w.hooks.setBeforeDelete(func(name string) error {
		note("delete %s", short(name))
		return nil
	})
	register, claim, renew, settle, run := w.orders.registerFn, w.grants.claimFn, w.grants.renewFn, w.grants.settleFn, w.executor.fn
	w.orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		note("register")
		return register(ctx, req)
	}
	w.grants.claimFn = func(ctx context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		note("claim")
		return claim(ctx, req)
	}
	w.grants.renewFn = func(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		note("renew %s", req.GrantID)
		return renew(ctx, req)
	}
	w.grants.settleFn = func(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		note("settle %s", req.GrantID)
		return settle(ctx, req)
	}
	w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		note("run item %d", bookIndex(t, key))
		return run(ctx, owner, endpoint, body, key, grant)
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(steps)
	}
}

// A job from its record to its end, with two grants: each step is stored before
// the next one is taken. No item runs before its grant is listed and the book
// has confirmed a renewal of it. An item is named before its grant is closed,
// what a grant is settled for is in the record before it is sent, and the cost
// comes with the write that takes the grant off the list.
func TestSealedPoolStepsOfAJob(t *testing.T) {
	w := newSealedPoolWork(t, nil)
	b := w.openBook(t, 1, 2)
	b.eager = true
	w.service.concurrency = 1
	steps := w.steps(t)
	run := w.executor.fn
	w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		// An item can start while the one before it is being named. Here it
		// waits, so that there is one order to compare.
		if index := bookIndex(t, key); index > 0 {
			waitUntil(t, func() bool {
				return slices.ContainsFunc(steps(), func(step string) bool {
					return strings.HasPrefix(step, "record: ") && strings.Contains(step, fmt.Sprintf(", item %d", index-1))
				})
			})
		}
		return run(ctx, owner, endpoint, body, key, grant)
	}
	if n := w.drive(t, w.service); n != 1 {
		t.Fatalf("%d passes", n)
	}
	want := []string{
		"record: registering",
		"register",
		"record: registered_2",
		"claim",
		"write grant",
		"record: registered_2, grant-1 open",
		"renew grant-1",
		"run item 0",
		"write answer 0",
		"record: registered_2, item 0, grant-1 open",
		"record: registered_2, item 0, grant-1 closing with 1",
		"settle grant-1",
		"record: registered_2, item 0, cost 1020",
		"claim",
		"write grant",
		"record: registered_2, item 0, grant-2 open, cost 1020",
		"renew grant-2",
		"run item 1",
		"write answer 1",
		"record: registered_2, item 0, item 1, grant-2 open, cost 1020",
		"run item 2",
		"write answer 2",
		"record: registered_2, item 0, item 1, item 2, grant-2 open, cost 1020",
		"record: registered_2, item 0, item 1, item 2, grant-2 closing with 2, cost 1020",
		"settle grant-2",
		"record: registered_2, item 0, item 1, item 2, cost 3060",
		"record: ends completed, selected false, item 0, item 1, item 2, cost 3060",
		"record: ends completed, selected true, item 0, item 1, item 2, cost 3060",
		"write summary",
		"write finished record",
		"delete input",
		"delete record",
	}
	if got := steps(); !slices.Equal(got, want) {
		t.Fatalf("the steps were\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	b.requireFilled(t)
	if want := map[string]auctionGrantSettleNumbers{"grant-1": bookNumbers(1), "grant-2": bookNumbers(2)}; !reflect.DeepEqual(b.settled(), want) {
		t.Fatalf("settled for %+v, want %+v", b.settled(), want)
	}
	if n := len(w.logged("batch.sealed_run_failed")); n != 0 {
		t.Fatalf("logged %q", w.logged(""))
	}
}

// A gateway that stops at any step of a job, from the registration to the end,
// or that another one takes over there, leaves a job that the other one
// finishes. The book has one order for it. No item runs that the record names
// already, no grant is settled for two sets of numbers, and each item is
// charged once (requireFilled, and the book's own checks).
func TestSealedPoolWorkAfterAStop(t *testing.T) {
	oneOrder := func(t *testing.T, w *sealedPoolWork) {
		t.Helper()
		requests := w.registerRequests()
		for _, request := range requests {
			if !reflect.DeepEqual(request, requests[0]) || request.OrderID != w.pool.OrderID {
				t.Fatalf("registered %+v", requests)
			}
		}
	}
	t.Run("two grants", func(t *testing.T) {
		stopAtEveryStep(t, 3, func(t *testing.T) *sealedPoolWork {
			w := newSealedPoolWork(t, nil)
			w.openBook(t, 1, 2)
			return w
		}, func(t *testing.T, w *sealedPoolWork) {
			oneOrder(t, w)
			w.book.requireFilled(t)
		})
	})
	t.Run("the first grant is at a helper provider", func(t *testing.T) {
		stopAtEveryStep(t, 1, func(t *testing.T) *sealedPoolWork {
			w := newSealedPoolWork(t, sealedPoolRegistered)
			w.openBook(t).eager = true
			w.book.offer("privatemode", "openai/gpt-oss-120b", 3)
			return w
		}, func(t *testing.T, w *sealedPoolWork) {
			w.book.requireFilled(t)
			if numbers, ok := w.book.settled()["grant-1"]; ok && numbers != (auctionGrantSettleNumbers{}) || len(w.overloads()) != 0 {
				t.Fatalf("settled for %+v, %d overload reports", numbers, len(w.overloads()))
			}
		})
	})
}

// An answer that is stored when the gateway stops, and that the record does not
// name yet, counts for nothing: nothing is charged for it, and its item runs
// again. What the record names is charged once, under the grant whose claim is
// still held, and not at all when the claim has ended meanwhile: the book gives
// the whole grant back to the order then.
func TestSealedPoolStopBetweenAnswerAndRecord(t *testing.T) {
	for name, c := range map[string]struct {
		wait    time.Duration
		settled map[string]auctionGrantSettleNumbers
	}{
		"the claim is held":   {3 * time.Minute, map[string]auctionGrantSettleNumbers{"grant-1": bookNumbers(3)}},
		"the claim has ended": {11 * time.Minute, map[string]auctionGrantSettleNumbers{"grant-2": bookNumbers(2)}},
	} {
		t.Run(name, func(t *testing.T) {
			w, b := runningSealedPool(t, 3)
			w.lookUntil(t, w.service, func(name string) bool {
				if !strings.HasPrefix(name, w.answers()+"00000001/") {
					return false
				}
				// The first answer is named while the second item runs.
				waitUntil(t, func() bool { return w.named()[0] != "" })
				return true
			})
			if named := w.named(); named[0] == "" || named[1] != "" || named[2] != "" {
				t.Fatalf("the record names %q", named)
			}
			w.wait(t, c.wait)
			w.drive(t, w.worker(t, "worker-b"))
			if want := map[int]int{0: 1, 1: 2, 2: 1}; !maps.Equal(b.runs, want) {
				t.Fatalf("the items ran %v times, want %v", b.runs, want)
			}
			if !reflect.DeepEqual(b.settled(), c.settled) {
				t.Fatalf("settled for %+v, want %+v", b.settled(), c.settled)
			}
			w.requireFinished(t, sealedPoolEnd{
				status: StatusCompleted, codes: make([]string, 3), prompt: 3 * bookInputTokens, completion: 3 * bookOutputTokens, cost: b.charged,
			})
		})
	}
}

// A settlement that the book has made, and that the gateway could not write
// down, is sent again with the same numbers, also when the claim has ended
// meanwhile: a settlement needs none. It is charged once, and no item of it runs
// again.
func TestSealedPoolStopBetweenSettlementAndRecord(t *testing.T) {
	for name, wait := range map[string]time.Duration{"the claim is held": 3 * time.Minute, "the claim has ended": 11 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			w, b := runningSealedPool(t, 2)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var once sync.Once
			var sent []trustedrouter.AuctionGrantSettleRequest
			w.grants.settleFn = func(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				sent = append(sent, req)
				answer, err := b.answerSettle(ctx, req)
				once.Do(func() { cancel(); answer, err = nil, errGatewayStopped })
				return answer, err
			}
			w.look(ctx, w.service)
			if grants := w.grantsNow(t); len(sent) != 1 || len(grants) != 1 || grants[0].State != auctionGrantStateClosing || *grants[0].Settle != bookNumbers(2) {
				t.Fatalf("%d settlements were sent; the record lists %+v", len(sent), grants)
			}
			w.wait(t, wait)
			w.drive(t, w.worker(t, "worker-b"))
			if want := map[int]int{0: 1, 1: 1, 2: 1}; !maps.Equal(b.runs, want) {
				t.Fatalf("the items ran %v times, want %v", b.runs, want)
			}
			if len(sent) != 3 || sent[1] != sent[0] {
				t.Fatalf("sent %+v", sent)
			}
			b.requireFilled(t)
		})
	}
}

// Maple's client asks the job's check for its process, so a grant there is run
// like any other.
func TestSealedPoolGrantAtMaple(t *testing.T) {
	w, b := runningSealedPool(t)
	b.eager = true
	b.offer("maple", "deepseek/deepseek-v4.1-flash-1214", 3)
	if n := w.drive(t, w.service); n != 1 {
		t.Fatalf("%d passes", n)
	}
	if want := map[string]auctionGrantSettleNumbers{"grant-1": bookNumbers(3)}; !reflect.DeepEqual(b.settled(), want) {
		t.Fatalf("settled for %+v, want %+v", b.settled(), want)
	}
	if len(w.executor.calls) != 3 {
		t.Fatalf("%d items ran, want 3", len(w.executor.calls))
	}
	for _, call := range w.executor.calls {
		if call.grant.Provider != "maple" || call.grant.UpstreamModel != "deepseek-v4-1-flash-1214" {
			t.Fatalf("an item went to %q as %q", call.grant.Provider, call.grant.UpstreamModel)
		}
	}
	if lines := w.logged("batch.auction_grant_unroutable"); len(lines) != 0 {
		t.Fatalf("logged %q", lines)
	}
	b.requireFilled(t)
}

// No item goes to a provider that the gateway reaches through a separate
// process where the job's check cannot be asked. Such a grant is claimed and
// settled with nothing delivered, by the steps of every grant, and the same
// pass goes on with the next grant. The provider is not said to be overloaded.
func TestSealedPoolGrantAtAHelperProvider(t *testing.T) {
	for provider, model := range map[string]string{"privatemode": "openai/gpt-oss-120b"} {
		t.Run(provider, func(t *testing.T) {
			if _, ok := trustedrouter.ConfidentialAuctionRoute(provider, model); !ok {
				t.Fatal("the gateway has no route there any more")
			}
			w, b := runningSealedPool(t)
			b.eager = true
			b.offer(provider, model, 3)
			steps := w.steps(t)
			if n := w.drive(t, w.service); n != 1 {
				t.Fatalf("%d passes", n)
			}
			want := []string{
				"record: registered_2",
				"claim",
				"write grant",
				"record: registered_2, grant-1 open",
				"renew grant-1",
				"record: registered_2, grant-1 closing with 0",
				"settle grant-1",
				"record: registered_2",
				"claim",
			}
			if got := steps(); len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
				t.Fatalf("the steps were\n%s", strings.Join(got, "\n"))
			}
			if n := len(w.overloads()); n != 0 {
				t.Fatalf("%d overload reports", n)
			}
			line := fmt.Sprintf("batch.auction_grant_unroutable id=%q order_id=%q grant_id=%q model=%q", w.id, w.pool.OrderID, "grant-1", model)
			if lines := w.logged("batch.auction_grant_unroutable"); !slices.Equal(lines, []string{line}) {
				t.Fatalf("logged %q", lines)
			}
			if want := map[string]auctionGrantSettleNumbers{"grant-1": {}, "grant-2": bookNumbers(3)}; !reflect.DeepEqual(b.settled(), want) {
				t.Fatalf("settled for %+v, want %+v", b.settled(), want)
			}
			for _, call := range w.executor.calls {
				if call.grant.Provider != bookProvider {
					t.Fatalf("an item went to %q", call.grant.Provider)
				}
			}
			b.requireFilled(t)
		})
	}
}

// An ordinary Pool job at the providers that are reached through a separate
// process runs as before.
func TestOrdinaryPoolGrantAtAHelperProvider(t *testing.T) {
	for provider, model := range map[string]string{"maple": "deepseek/deepseek-v4.1-flash-1214", "privatemode": "openai/gpt-oss-120b"} {
		t.Run(provider, func(t *testing.T) {
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				return &trustedrouter.AuctionOrdersReadyResult{Orders: []trustedrouter.AuctionReadyOrder{{OrderID: created.Pool.OrderID, BatchID: created.ID}}}, nil
			}
			var claims atomic.Int32
			h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				if claims.Add(1) > 1 {
					return &trustedrouter.AuctionGrantsClaimResult{}, nil
				}
				return &trustedrouter.AuctionGrantsClaimResult{Grants: []trustedrouter.AuctionClaimedGrant{
					{GrantID: "grant-1", OrderID: created.Pool.OrderID, Quantity: 2, Model: model, Provider: provider},
				}}, nil
			}
			runAuctionTickAndWait(t.Context(), h.service)
			if len(h.grantExec.calls) != 2 || h.grantExec.calls[0].grant.Provider != provider || countLogLines(h, "batch.auction_grant_unroutable") != 0 {
				t.Fatalf("%d calls; logged %q", len(h.grantExec.calls), h.logLines())
			}
			if n := len(h.grants.settleReqs); n != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
				t.Fatalf("settled for %+v", h.grants.settleReqs)
			}
		})
	}
}

// The gateway tells the faults of a provider by words in an error's text, and
// asks a provider with too many of them no more, for every caller. A send that
// the job's own check refused is none, so no such refusal has one of the words.
func TestSealedPoolRefusalHasNoWordOfAFault(t *testing.T) {
	path := filepath.Join("..", "..", "cmd", "enclave", "provider_stream.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	words := []string{"context deadline exceeded"}
	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || spec.Names[0].Name != "transportErrorClasses" || len(spec.Values) != 1 {
			return true
		}
		for _, row := range spec.Values[0].(*ast.CompositeLit).Elts {
			word, err := strconv.Unquote(row.(*ast.CompositeLit).Elts[0].(*ast.BasicLit).Value)
			if err != nil {
				t.Fatal(err)
			}
			words = append(words, word)
		}
		return false
	})
	for _, known := range []string{"eof", "handshake", "certificate", "i/o timeout", "connection reset"} {
		if !slices.Contains(words, known) {
			t.Fatalf("%q is not among the words found: %q", known, words)
		}
	}
	for _, refusal := range []error{
		errAuctionGrantLost, errSealedTooLateToStart, errHardEnd, errLeaseLost, errHeldKeyUnavailable, errHeldNotClear,
		errStorageLost, errStorageInvalid, errSealedPoolRegisterEnded, context.Canceled,
	} {
		for _, word := range words {
			if strings.Contains(strings.ToLower(refusal.Error()), word) {
				t.Errorf("%q has the word %q", refusal, word)
			}
		}
	}
}

// loseClaim makes svc's next renewal of a grant's claim the moment at which the
// book has ended every claim. The function that it returns has svc renew, and
// returns when svc knows.
func (b *sealedPoolBook) loseClaim(svc *Service) func() {
	renew, lost := make(chan struct{}), make(chan struct{}, 8)
	svc.auctionRenewWait = func(ctx context.Context, _ time.Duration) error {
		select {
		case <-renew:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	svc.auctionOnGrantLost = func(string) { lost <- struct{}{} }
	return func() {
		b.endClaims()
		renew <- struct{}{}
		<-lost
	}
}

// An item asks right before each request to its provider whether the job is
// still this worker's, the epoch's permission lasts and the claim is held. When
// one of them ends between two requests, the later one is not sent, and what
// the provider's client makes of that is no fault of the provider: nothing is
// reported to the book, the item stays open, and nothing more starts under the
// grant.
func TestSealedPoolRequestThatWaits(t *testing.T) {
	outcomes := map[string]trustedrouter.AuctionGrantOutcome{
		"not counted": {Authorized: true, Failed: true, ErrorType: "upstream_error"},
		"counted":     {Authorized: true, Failed: true, ProviderAttempts: 1, ProviderFailed: true},
		"interrupted": {Authorized: true, Failed: true, ProviderAttempts: 1, ProviderInterrupted: true},
	}
	for name, end := range map[string]func(w *sealedPoolWork, loseClaim func()){
		"the lease is over":     func(w *sealedPoolWork, _ func()) { w.serviceClock.advance(leasePast) },
		"the permission is out": func(w *sealedPoolWork, _ func()) { w.clocks.advance(31 * time.Minute) },
		"the claim is over":     func(_ *sealedPoolWork, loseClaim func()) { loseClaim() },
	} {
		for counted, outcome := range outcomes {
			t.Run(name+", "+counted, func(t *testing.T) {
				w, b := runningSealedPool(t, 3)
				loseClaim := b.loseClaim(w.service)
				w.executor.fn = func(ctx context.Context, _, _ string, _ []byte, _ string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
					if err := sendcheck.Check(ctx); err != nil {
						t.Errorf("the first request was refused: %v", err)
					}
					end(w, loseClaim)
					if sendcheck.Check(ctx) == nil {
						t.Error("the second request was let through")
					}
					return http.StatusBadGateway, "", nil, outcome, errors.New("the provider's client says it in its own words")
				}
				w.look(t.Context(), w.service)
				if n := len(w.executor.calls); n != 1 {
					t.Fatalf("%d items started", n)
				}
				for _, name := range w.puts() {
					if strings.HasPrefix(name, w.answers()) {
						t.Fatalf("%s was stored", name)
					}
				}
				if n := len(w.overloads()); n != 0 {
					t.Fatalf("%d overload reports", n)
				}
				w.executor.fn = b.run
				w.wait(t, 11*time.Minute)
				w.drive(t, w.worker(t, "worker-b"))
				b.requireFilled(t)
			})
		}
	}
}

// The answer to a request counts when it was there while the claim was held,
// whatever ends the claim right after. One that came later is dropped: its item
// runs again under another grant, and is charged there alone. It is the claim at
// that moment that counts, and not whether a later request was refused before
// it.
func TestSealedPoolAnswerAtTheEndOfTheClaim(t *testing.T) {
	t.Run("after it", func(t *testing.T) {
		w, b := runningSealedPool(t, 3)
		loseClaim := b.loseClaim(w.service)
		var once sync.Once
		w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			status, id, answer, outcome, err := b.run(ctx, owner, endpoint, body, key, grant)
			once.Do(loseClaim)
			return status, id, answer, outcome, err
		}
		w.look(t.Context(), w.service)
		if named := w.named(); !slices.Equal(named, make([]string, 3)) || len(b.runs) != 1 {
			t.Fatalf("the record names %q after %v runs", named, b.runs)
		}
		line := fmt.Sprintf("batch.auction_result_discarded id=%q order_id=%q grant_id=%q index=0", w.id, w.pool.OrderID, "grant-1")
		if lines := w.logged("batch.auction_result_discarded"); !slices.Equal(lines, []string{line}) {
			t.Fatalf("logged %q", lines)
		}
		w.drive(t, w.service)
		if want := map[int]int{0: 2, 1: 1, 2: 1}; !maps.Equal(b.runs, want) {
			t.Fatalf("the items ran %v times, want %v", b.runs, want)
		}
		b.requireFilled(t)
	})
	t.Run("before it", func(t *testing.T) {
		w, b := runningSealedPool(t, 3)
		loseClaim := b.loseClaim(w.service)
		var once sync.Once
		w.signs.setAfterSign(func([]byte) { once.Do(loseClaim) })
		w.look(t.Context(), w.service)
		if named := w.named(); named[0] == "" || named[1] != "" || named[2] != "" {
			t.Fatalf("the record names %q", named)
		}
		w.drive(t, w.service)
		if want := map[int]int{0: 1, 1: 1, 2: 1}; !maps.Equal(b.runs, want) {
			t.Fatalf("the items ran %v times, want %v", b.runs, want)
		}
		// The book had given the first grant back to the order.
		if want := map[string]auctionGrantSettleNumbers{"grant-2": bookNumbers(2)}; !reflect.DeepEqual(b.settled(), want) {
			t.Fatalf("settled for %+v, want %+v", b.settled(), want)
		}
		w.requireFinished(t, sealedPoolEnd{
			status: StatusCompleted, codes: make([]string, 3), prompt: 3 * bookInputTokens, completion: 3 * bookOutputTokens, cost: b.charged,
		})
	})
	t.Run("after a renewal that was on its way for long", func(t *testing.T) {
		w, b := runningSealedPool(t, 3)
		w.service.lease = time.Hour
		renew, sent, answered := make(chan struct{}), make(chan struct{}), make(chan struct{})
		known := make(chan struct{}, 1)
		var waits, renewals atomic.Int32
		w.service.auctionRenewWait = func(ctx context.Context, _ time.Duration) error {
			if waits.Add(1) > 1 {
				known <- struct{}{}
				<-ctx.Done()
				return ctx.Err()
			}
			select {
			case <-renew:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		w.grants.renewFn = func(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			if renewals.Add(1) > 1 {
				close(sent)
				<-answered
			}
			return b.answerRenew(ctx, req)
		}
		var once sync.Once
		w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			status, id, answer, outcome, err := b.run(ctx, owner, endpoint, body, key, grant)
			once.Do(func() {
				// The renewal is sent in time, and answered when the claim is
				// over as this gateway knows it. In between the item would
				// send another request.
				w.waitWorking(ctx, t, 200*time.Second)
				close(renew)
				<-sent
				w.waitWorking(ctx, t, 371*time.Second)
				if err := sendcheck.Check(ctx); !errors.Is(err, errAuctionGrantLost) {
					t.Errorf("the check before the second request says %v", err)
				}
				close(answered)
				<-known
			})
			return status, id, answer, outcome, err
		}
		w.look(t.Context(), w.service)
		if want := map[int]int{0: 1, 1: 1, 2: 1}; !maps.Equal(b.runs, want) {
			t.Fatalf("the items ran %v times, want %v", b.runs, want)
		}
		b.requireFilled(t)
	})
}

// renewalTimes has the renewals of w's grants answered by answer, and returns the
// seconds after now at which they were sent. After each one that is not confirmed
// w.service waits for as long as it means to, with every clock, and after one
// that is confirmed until the end of its work. A test that goes on after that has
// another gateway finish the job (finishElsewhere).
func (w *sealedPoolWork) renewalTimes(t *testing.T, answer func(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error)) func() []int {
	t.Helper()
	began := w.serviceClock.now()
	var mu sync.Mutex
	var times []int
	confirmed := false
	w.grants.renewFn = func(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		mu.Lock()
		times = append(times, int(w.serviceClock.now().Sub(began)/time.Second))
		mu.Unlock()
		result, err := answer(ctx, req)
		mu.Lock()
		confirmed = err == nil
		mu.Unlock()
		return result, err
	}
	w.service.auctionRenewWait = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		over := confirmed
		mu.Unlock()
		if over {
			<-ctx.Done()
			return ctx.Err()
		}
		w.waitWorking(ctx, t, d)
		return ctx.Err()
	}
	return func() []int {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(times)
	}
}

// finishElsewhere has another gateway finish the job with w's book and provider as
// they are without a test's own answers.
func (w *sealedPoolWork) finishElsewhere(t *testing.T) {
	t.Helper()
	b := w.book
	w.hooks.clearHooks()
	w.grants.claimFn, w.grants.renewFn, w.grants.settleFn, w.orders.cancelFn = b.answerClaim, b.answerRenew, b.answerSettle, b.answerCancel
	w.executor.fn = b.run
	w.drive(t, w.worker(t, "worker-after"))
}

// No item runs under a grant before the book has confirmed a renewal of its
// claim. The first renewal is sent at once, and the next one half a minute after
// each that had no answer, for 570 seconds from when the claim was sent. When
// the book refuses one, or that time is over, the grant is settled with nothing
// delivered, and its items are left to a later one.
func TestSealedPoolClaimIsConfirmedFirst(t *testing.T) {
	everyHalfMinute := func(first, last int) (times []int) {
		for at := first; at <= last; at += 30 {
			times = append(times, at)
		}
		return times
	}
	for name, c := range map[string]struct {
		// decided is the renewal that the book answers, and refused says how.
		// The ones before it have no answer.
		decided int
		refused bool
		// listed is when the job's record lists the grant.
		listed  int
		renewed []int
		// runs is how many items run, and at which second each of them starts.
		runs, at int
		// over is when the pass is over, and settled whether the book still
		// takes a settlement then.
		over    int
		settled bool
	}{
		"the first renewal is confirmed":  {decided: 1, renewed: []int{0}, runs: 3, at: 0, over: 0, settled: true},
		"the third one is":                {decided: 3, renewed: []int{0, 30, 60}, runs: 3, at: 60, over: 60, settled: true},
		"the last one in time is":         {decided: 19, renewed: everyHalfMinute(0, 540), runs: 3, at: 540, over: 540, settled: true},
		"none is":                         {decided: 20, renewed: everyHalfMinute(0, 540), over: 570, settled: true},
		"none is, and it was listed late": {decided: 20, listed: 20, renewed: everyHalfMinute(20, 560), over: 570, settled: true},
		"the first one is refused":        {decided: 1, refused: true, renewed: []int{0}, over: 0},
		"the second one is refused":       {decided: 2, refused: true, renewed: []int{0, 30}, over: 30},
	} {
		t.Run(name, func(t *testing.T) {
			w, b := runningSealedPool(t)
			w.service.lease = time.Hour
			b.match()
			asked, began := 0, w.serviceClock.now()
			second := func() int { return int(w.serviceClock.now().Sub(began) / time.Second) }
			renewed := w.renewalTimes(t, func(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
				if asked++; asked < c.decided {
					return nil, errors.New("no answer")
				}
				if c.refused {
					b.endClaims()
				}
				return b.answerRenew(ctx, req)
			})
			w.hooks.setAfterPut(func(name string) error {
				if strings.Contains(name, "/grants/") {
					w.wait(t, time.Duration(c.listed)*time.Second)
				}
				return nil
			})
			var started []int
			w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				started = append(started, second())
				return b.run(ctx, owner, endpoint, body, key, grant)
			}
			if err := w.pass(t, w.service); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(renewed(), c.renewed) || second() != c.over {
				t.Fatalf("renewed after %v seconds, over after %d, want %v and %d", renewed(), second(), c.renewed, c.over)
			}
			if !slices.Equal(started, slices.Repeat([]int{c.at}, c.runs)) {
				t.Fatalf("the items started after %v seconds, want %d after %d", started, c.runs, c.at)
			}
			want := map[string]auctionGrantSettleNumbers{}
			if c.settled {
				want["grant-1"] = bookNumbers(c.runs)
			}
			if got := b.settled(); !reflect.DeepEqual(got, want) {
				t.Fatalf("settled for %+v, want %+v", got, want)
			}
			w.finishElsewhere(t)
			b.requireFilled(t)
		})
	}
}

// A pass that has lost the job while it waits for the first renewal does not wait
// for the next one: no request goes out for the job any more.
func TestSealedPoolClaimOfALostJobIsNotWaitedFor(t *testing.T) {
	w, b := runningSealedPool(t)
	b.match()
	w.grants.renewFn = func(ctx context.Context, _ trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		storageFrom(ctx).publishLoss()
		return nil, errors.New("no answer")
	}
	w.service.auctionRenewWait = func(context.Context, time.Duration) error {
		t.Error("the pass waits for another renewal")
		return context.Canceled
	}
	if err := w.pass(t, w.service); !errors.Is(err, errLeaseLost) || len(b.runs) != 0 || len(w.grants.renewReqs) != 1 {
		t.Fatalf("the pass ended with %v; the items ran %v times; %d renewals", err, b.runs, len(w.grants.renewReqs))
	}
	w.wait(t, 11*time.Minute)
	w.finishElsewhere(t)
	b.requireFilled(t)
}

// When the claim on a grant ran out before its settlement, the book gives all its
// items to other grants, also the ones that have their answers. So a claim can
// bring more than is left to run. A grant that nothing runs under is settled with
// nothing delivered, and nothing waits until its claim is confirmed.
func TestSealedPoolClaimWithNothingToRun(t *testing.T) {
	w, b := runningSealedPool(t, 3, 1, 2)
	w.lookUntil(t, w.service, func(name string) bool {
		if !strings.HasPrefix(name, w.answers()+"00000002/") {
			return false
		}
		waitUntil(t, func() bool { return w.named()[1] != "" })
		return true
	})
	b.endClaims()
	b.match()
	b.match()
	w.wait(t, 3*time.Minute)
	w.grants.renewFn = func(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		if req.GrantID == "grant-3" {
			select {
			case <-ctx.Done():
				if !errors.Is(ctx.Err(), context.Canceled) {
					t.Errorf("the renewal ended with %v, want it cancelled", ctx.Err())
				}
				return nil, ctx.Err()
			case <-time.After(2 * time.Minute):
				t.Error("the settlement waits until the claim is confirmed")
			}
		}
		return b.answerRenew(ctx, req)
	}
	if n := w.drive(t, w.worker(t, "worker-b")); n != 1 {
		t.Fatalf("%d more passes", n)
	}
	if want := map[string]auctionGrantSettleNumbers{"grant-2": bookNumbers(1), "grant-3": bookNumbers(0)}; !reflect.DeepEqual(b.settled(), want) {
		t.Fatalf("settled for %+v, want %+v", b.settled(), want)
	}
	if want := map[int]int{0: 1, 1: 1, 2: 2}; !maps.Equal(b.runs, want) {
		t.Fatalf("the items ran %v times, want %v", b.runs, want)
	}
	w.requireFinished(t, sealedPoolEnd{
		status: StatusCompleted, codes: make([]string, 3), prompt: 3 * bookInputTokens, completion: 3 * bookOutputTokens, cost: b.charged,
	})
}

// Until a renewal is confirmed the check before a send refuses, and from then on
// the claim counts from when that renewal was sent: not from the claim, and not
// from the answer. Here the claim's records take five seconds and the answer to
// the renewal twenty.
func TestSealedPoolClaimCountsFromItsRenewal(t *testing.T) {
	w, b := runningSealedPool(t, 3)
	w.service.lease = time.Hour
	began := w.serviceClock.now()
	waitTo := func(ctx context.Context, second int) {
		w.waitWorking(ctx, t, began.Add(time.Duration(second)*time.Second).Sub(w.serviceClock.now()))
	}
	w.hooks.setAfterPut(func(name string) error {
		if strings.Contains(name, "/grants/") {
			w.wait(t, 5*time.Second)
		}
		return nil
	})
	renewed := w.renewalTimes(t, func(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		waitTo(ctx, 25)
		return b.answerRenew(ctx, req)
	})
	checked := false
	w.executor.fn = func(ctx context.Context, _, _ string, _ []byte, _ string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		checked = true
		for _, check := range []struct {
			second int
			want   error
		}{{25, nil}, {574, nil}, {575, errAuctionGrantLost}} {
			waitTo(ctx, check.second)
			if err := sendcheck.Check(ctx); !errors.Is(err, check.want) {
				t.Errorf("after %d seconds the check says %v, want %v", check.second, err, check.want)
			}
		}
		return 0, "", nil, trustedrouter.AuctionGrantOutcome{Authorized: true}, errAuctionGrantLost
	}
	w.look(t.Context(), w.service)
	if !checked || !slices.Equal(renewed(), []int{5}) {
		t.Fatalf("an item ran %t, renewed after %v seconds", checked, renewed())
	}
	w.finishElsewhere(t)
	b.requireFilled(t)
}

// The check of an item that somehow got as far as a send before the claim was
// confirmed refuses it.
func TestSealedPoolCheckBeforeTheClaimIsConfirmed(t *testing.T) {
	w, _ := runningSealedPool(t)
	pass, ctx := w.begin(t, w.service)
	sent, answered := make(chan struct{}), make(chan struct{})
	w.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		close(sent)
		<-answered
		return &trustedrouter.AuctionGrantRenewResult{}, nil
	}
	renewer := w.service.startSealedPoolGrantRenewer(ctx, w.id, "grant-1", w.serviceClock.now())
	defer renewer.stop()
	item, _ := w.service.sealedPoolItemContext(ctx, pass.op, 0, renewer)
	<-sent
	if err := sendcheck.Check(item); !errors.Is(err, errAuctionGrantLost) {
		t.Errorf("before the renewal is confirmed the check says %v", err)
	}
	close(answered)
	renewer.awaitConfirmed(ctx)
	if err := sendcheck.Check(item); err != nil {
		t.Errorf("after the renewal is confirmed the check says %v", err)
	}
}

// The book answers a claim with the grants that it gave out before as well, and
// they last no longer for it. When the answer to the first claim was lost, the
// grant is as old as that claim, and the book can give its items to another
// grant 600 seconds after it. Whether it still stands is what the book says to
// the first renewal. Neither the gateway's clock nor the end that comes with the
// grant makes a difference.
func TestSealedPoolClaimThatWasGivenOutBefore(t *testing.T) {
	for name, c := range map[string]struct {
		ahead time.Duration
		end   func(string) string
	}{
		"the clocks agree":                       {},
		"the gateway's clock is a minute behind": {ahead: -time.Minute},
		"the gateway's clock is a minute ahead":  {ahead: time.Minute},
		"the grant has no end":                   {end: func(string) string { return "" }},
		"its end cannot be read":                 {end: func(string) string { return "in ten minutes" }},
	} {
		// The claim is named again after 590 seconds, and listing it takes so
		// long that the renewal is sent a second before its end or after it.
		for renewedAt, runs := range map[int]int{599: 3, 601: 0} {
			t.Run(fmt.Sprintf("%s, renewed after %d seconds", name, renewedAt), func(t *testing.T) {
				w, b := runningSealedPool(t)
				w.service.now = func() time.Time { return w.serviceClock.now().Add(c.ahead) }
				b.match()
				w.grants.claimFn = func(ctx context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
					_, _ = b.answerClaim(ctx, req)
					return nil, errors.New("no answer")
				}
				renewed := w.renewalTimes(t, b.answerRenew)
				if err := w.pass(t, w.service); err == nil {
					t.Fatal("the first pass did not fail")
				}
				w.wait(t, 590*time.Second)
				w.grants.claimFn = func(ctx context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
					answer, err := b.answerClaim(ctx, req)
					if c.end != nil {
						for i := range answer.Grants {
							answer.Grants[i].LeaseExpiresAt = c.end(answer.Grants[i].LeaseExpiresAt)
						}
					}
					return answer, err
				}
				w.hooks.setAfterPut(func(name string) error {
					if strings.Contains(name, "/grants/") {
						w.wait(t, time.Duration(renewedAt-590)*time.Second)
					}
					return nil
				})
				if err := w.pass(t, w.service); err != nil {
					t.Fatal(err)
				}
				if len(b.runs) != runs || !slices.Equal(renewed(), []int{renewedAt}) {
					t.Fatalf("the items ran %v times, renewed after %v seconds", b.runs, renewed())
				}
				want := map[string]auctionGrantSettleNumbers{}
				if runs > 0 {
					want["grant-1"] = bookNumbers(runs)
				}
				if got := b.settled(); !reflect.DeepEqual(got, want) {
					t.Fatalf("settled for %+v, want %+v", got, want)
				}
				w.finishElsewhere(t)
				b.requireFilled(t)
			})
		}
	}
}

// The first renewals of all grants that one claim brings are sent together. A
// grant that is worked on after another one does not wait for it: its claim is
// confirmed by then, and counts from the start.
func TestSealedPoolClaimsAreConfirmedTogether(t *testing.T) {
	for name, c := range map[string]struct{ first, runs int }{
		"the first one takes 569 seconds": {569, 3},
		"the first one takes 570 seconds": {570, 1},
	} {
		t.Run(name, func(t *testing.T) {
			w, b := runningSealedPool(t, 1, 2)
			w.service.lease = time.Hour
			b.match()
			b.match()
			renewed := w.renewalTimes(t, b.answerRenew)
			w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				status, id, answer, outcome, err := b.run(ctx, owner, endpoint, body, key, grant)
				if bookIndex(t, key) == 0 {
					waitUntil(t, func() bool { return len(renewed()) == 2 })
					w.waitWorking(ctx, t, time.Duration(c.first)*time.Second)
				}
				return status, id, answer, outcome, err
			}
			if err := w.pass(t, w.service); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(renewed(), []int{0, 0}) || len(b.runs) != c.runs {
				t.Fatalf("renewed after %v seconds; the items ran %v times", renewed(), b.runs)
			}
			w.finishElsewhere(t)
			b.requireFilled(t)
		})
	}
}

// After what is asked about the job, the check before a send asks for the claim
// and waits for nothing there: it answers while the claim's lock is held. So the
// job cannot end between the two unseen, and neither can the claim.
func TestSealedPoolCheckWaitsForNoClaim(t *testing.T) {
	for name, c := range map[string]struct {
		change func(w *sealedPoolWork, op *storageOperation)
		want   error
	}{
		"a second before the end":     {func(w *sealedPoolWork, _ *storageOperation) { w.serviceClock.advance(4 * time.Second) }, nil},
		"the claim's time is over":    {func(w *sealedPoolWork, _ *storageOperation) { w.serviceClock.advance(5 * time.Second) }, errAuctionGrantLost},
		"the job's lease is over":     {func(w *sealedPoolWork, _ *storageOperation) { w.serviceClock.advance(2 * time.Minute) }, errLeaseLost},
		"the job is another worker's": {func(_ *sealedPoolWork, op *storageOperation) { op.publishLoss() }, errLeaseLost},
		"the job's hard end has come": {func(w *sealedPoolWork, _ *storageOperation) { w.clocks.advance(5 * time.Second) }, errHardEnd},
		"it has on the running clock": {func(w *sealedPoolWork, _ *storageOperation) { w.clocks.advanceRunning(5 * time.Second) }, errHardEnd},
	} {
		t.Run(name, func(t *testing.T) {
			w, _ := runningSealedPool(t)
			w.waitTo(t, w.endBound()-5)
			pass, ctx := w.begin(t, w.service)
			// Five seconds are left of the claim, as of the job.
			renewer := w.service.startAuctionGrantRenewer(ctx, w.id, "grant-1", w.serviceClock.now().Add(-565*time.Second))
			defer renewer.stop()
			item, _ := w.service.sealedPoolItemContext(ctx, pass.op, 0, renewer)
			if err := sendcheck.Check(item); err != nil {
				t.Fatalf("five seconds before the end: %v", err)
			}
			renewer.mu.Lock()
			defer renewer.mu.Unlock()
			c.change(w, pass.op)
			answer := make(chan error, 1)
			go func() { answer <- sendcheck.Check(item) }()
			select {
			case err := <-answer:
				if !errors.Is(err, c.want) {
					t.Fatalf("the check says %v, want %v", err, c.want)
				}
			case <-time.After(2 * time.Minute):
				t.Fatal("the check waits for the claim's lock")
			}
		})
	}
}

// The function that a run gives for the loss of its claim is called once, whether
// it comes before the loss or after it, and a later time does not bring the claim
// back.
func TestAuctionGrantRenewerSaysALossOnce(t *testing.T) {
	for name, lostFirst := range map[string]bool{"the function comes first": false, "the loss comes first": true} {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(1_900_000_000, 0)
			called, reported := 0, 0
			r := &auctionGrantRenewer{onLostHook: func(string) { reported++ }}
			r.setGiveUpAt(now.Add(time.Second))
			if !r.heldAt(now) || r.lost() {
				t.Fatal("the claim is not held")
			}
			if lostFirst {
				r.markLost()
			}
			if lost := r.setOnLost(func() { called++ }); lost != lostFirst {
				t.Fatalf("the run is told that the claim is lost: %t, want %t", lost, lostFirst)
			}
			r.markLost()
			r.markLost()
			r.setGiveUpAt(now.Add(time.Hour))
			if called != 1 || reported != 1 {
				t.Errorf("the function was called %d times and the loss reported %d times", called, reported)
			}
			if r.heldAt(now) || !r.lost() {
				t.Error("the claim is held again")
			}
		})
	}
}

// What becomes of an item is decided as for an ordinary Pool job: an outcome
// that such a job keeps is the item's signed answer and counts for the grant,
// with the tokens that the provider reported if there are any. Any other one
// leaves the item to a later grant, and is reported when it is the provider's
// overload. The nine minutes of an item end it on one side or the other,
// depending on whether the provider had begun to answer.
func TestSealedPoolOutcomes(t *testing.T) {
	refusal := []byte(`{"error":{"message":"no","type":"invalid_request_error","code":"bad_request_of_this_item"}}`)
	usage := bookOutcome().Usage
	for name, c := range map[string]struct {
		status  int
		body    []byte
		outcome trustedrouter.AuctionGrantOutcome
		err     error
		// late says that the nine minutes are over when the outcome is there.
		late bool

		code     string
		tokens   int
		overload int
	}{
		"an answer that is too large": {
			status: http.StatusOK, outcome: trustedrouter.AuctionGrantOutcome{Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true, Usage: usage},
			err:  &ResponseTooLargeError{Usage: Usage{PromptTokens: bookInputTokens, CompletionTokens: bookOutputTokens}},
			code: "response_too_large", tokens: 1,
		},
		"the provider refuses the request": {
			status: http.StatusBadRequest, body: refusal,
			outcome: trustedrouter.AuctionGrantOutcome{Authorized: true, Failed: true, ProviderAttempts: 1, ProviderFailed: true, ProviderRawStatus: http.StatusBadRequest},
			code:    "bad_request_of_this_item",
		},
		"the gateway refuses the request": {
			status: http.StatusBadRequest, body: refusal,
			outcome: trustedrouter.AuctionGrantOutcome{Authorized: true, Failed: true, ErrorType: auctionErrorTypeAdapter},
			code:    "bad_request_of_this_item",
		},
		"nine minutes, and the answer had begun": {
			outcome: trustedrouter.AuctionGrantOutcome{Authorized: true, Failed: true, ProviderAttempts: 1, ProviderInterrupted: true, ProviderAnswered: true},
			late:    true, code: "pool_request_timeout",
		},
		"nine minutes without an answer": {
			outcome: trustedrouter.AuctionGrantOutcome{Authorized: true, Failed: true, ProviderAttempts: 1, ProviderInterrupted: true},
			late:    true, overload: http.StatusGatewayTimeout,
		},
		"the provider is overloaded": {
			status:   http.StatusServiceUnavailable,
			outcome:  trustedrouter.AuctionGrantOutcome{Authorized: true, Failed: true, ProviderAttempts: 1, ProviderFailed: true, ProviderRawStatus: http.StatusServiceUnavailable},
			overload: http.StatusServiceUnavailable,
		},
		"the provider fails without a status": {
			status:   http.StatusBadGateway,
			outcome:  trustedrouter.AuctionGrantOutcome{Authorized: true, Failed: true, ProviderAttempts: 1, ProviderFailed: true},
			overload: http.StatusGatewayTimeout,
		},
		"the gateway refuses the grant": {
			status:  http.StatusServiceUnavailable,
			outcome: trustedrouter.AuctionGrantOutcome{Authorized: true, Failed: true, ErrorType: "sealed_route_unavailable"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, b := runningSealedPool(t, 1)
			var deadline *manualDeadlineContext
			w.service.auctionItemContext = func(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
				if limit != 9*time.Minute {
					t.Errorf("an item has %s", limit)
				}
				deadline = newManualDeadlineContext(ctx)
				return deadline, deadline.Cancel
			}
			first := true
			w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				if !first {
					return b.run(ctx, owner, endpoint, body, key, grant)
				}
				first = false
				if c.late {
					deadline.Expire()
				}
				return c.status, "req", slices.Clone(c.body), c.outcome, c.err
			}
			w.look(t.Context(), w.service)
			want := auctionGrantSettleNumbers{}
			if c.code != "" {
				want = bookNumbers(c.tokens)
				want.DeliveredQuantity = 1
			}
			if got := b.settled()["grant-1"]; got != want || (w.named()[0] != "") != (c.code != "") {
				t.Fatalf("the grant was settled for %+v, want %+v; the record names %q", got, want, w.named())
			}
			var reported []int
			for _, report := range w.overloads() {
				reported = append(reported, report.StatusCode)
			}
			if c.overload == 0 && len(reported) != 0 || c.overload != 0 && !slices.Equal(reported, []int{c.overload}) {
				t.Fatalf("reported %v, want %d", reported, c.overload)
			}
			w.drive(t, w.service)
			counted := 2 + c.tokens
			if c.code == "" {
				counted = 3
			}
			w.requireFinished(t, sealedPoolEnd{
				status: StatusCompleted, codes: []string{c.code, "", ""},
				prompt: int64(counted) * bookInputTokens, completion: int64(counted) * bookOutputTokens, cost: b.charged,
			})
		})
	}
}

// The book's answers to a settlement. One that decides nothing leaves the
// numbers in the record, to be sent again, and no item runs before that. An
// answer that does not name the grant, or does not say that it is settled, is
// one of them, whatever else it says: the book may have made that very
// settlement, and says so when it is asked again. A
// refusal for certain ends the matter: the grant is charged with nothing, and
// its items keep their answers.
func TestSealedPoolSettlements(t *testing.T) {
	type settled = trustedrouter.AuctionGrantSettleResult
	for name, answer := range map[string]func(right settled) (*settled, error){
		"it is about another grant": func(right settled) (*settled, error) {
			right.GrantID, right.ChargedMicrodollars = "grant-2", right.ChargedMicrodollars+77
			return &right, nil
		},
		"it names no grant": func(right settled) (*settled, error) { right.GrantID = ""; return &right, nil },
		"it is pending":     func(right settled) (*settled, error) { right.Status = "pending"; return &right, nil },
		"it has no status":  func(right settled) (*settled, error) { right.Status = ""; return &right, nil },
		"it says nothing":   func(settled) (*settled, error) { return nil, nil },
		"the Pool is off":   nil,
	} {
		t.Run("nothing is decided, "+name, func(t *testing.T) {
			w, b := runningSealedPool(t, 2)
			w.grants.settleFn = func(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*settled, error) {
				if answer == nil {
					return nil, bookRefusal(http.StatusServiceUnavailable, "pool_unavailable")
				}
				right, err := b.answerSettle(ctx, req)
				if err != nil {
					return nil, err
				}
				return answer(*right)
			}
			for try := range 3 {
				now := w.custody()
				if there, passed := w.look(t.Context(), w.service); !there || !passed {
					t.Fatalf("try %d: there %t, passed %t", try, there, passed)
				}
				_, aj := w.loaded(t, w.service)
				if len(aj.Grants) != 1 || aj.Grants[0].State != auctionGrantStateClosing || *aj.Grants[0].Settle != bookNumbers(2) || aj.GrantCostMicrodollars != 0 {
					t.Fatalf("try %d: the record lists %+v and costs %d", try, aj.Grants, aj.GrantCostMicrodollars)
				}
				if aj.LeaseOwner != "" || aj.NextAttemptAt != now+30 {
					t.Fatalf("try %d: owner %q, next attempt in %d s", try, aj.LeaseOwner, aj.NextAttemptAt-now)
				}
				if len(b.runs) != 2 || len(w.logged("batch.auction_settle_waiting")) != try+1 || len(w.logged("batch.sealed_run_failed")) != 0 {
					t.Fatalf("try %d: runs %v; logged %q", try, b.runs, w.logged(""))
				}
				w.wait(t, time.Minute)
			}
			w.grants.settleFn = b.answerSettle
			w.drive(t, w.service)
			b.requireFilled(t)
		})
	}
	t.Run("it is refused", func(t *testing.T) {
		w, b := runningSealedPool(t, 3)
		w.lookUntil(t, w.service, func(name string) bool {
			grants := w.grantsNow(t)
			return name == w.name && len(grants) == 1 && grants[0].State == auctionGrantStateClosing
		})
		w.wait(t, 11*time.Minute)
		w.drive(t, w.worker(t, "worker-b"))
		if len(b.settled()) != 0 || b.charged != 0 || len(b.runs) != 3 {
			t.Fatalf("settled for %+v after %v runs", b.settled(), b.runs)
		}
		if lines := w.logged("batch.auction_settle_refused"); len(lines) != 1 || !strings.Contains(lines[0], `status=410 type="grant_lapsed"`) {
			t.Fatalf("logged %q", lines)
		}
		w.requireFinished(t, sealedPoolEnd{
			status: StatusCompleted, codes: make([]string, 3), prompt: 3 * bookInputTokens, completion: 3 * bookOutputTokens,
		})
	})
}

// A claim whose answer was lost does no work until the book names it again with
// the next claim. When it was claimed and stored but never listed in the
// record, it does none at all, whoever claims: the book gives it back to the
// order when it ends, and a later grant fills the order.
func TestSealedPoolClaimThatTheRecordDoesNotKnow(t *testing.T) {
	t.Run("its answer was lost", func(t *testing.T) {
		w, b := runningSealedPool(t)
		w.grants.claimFn = func(ctx context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			_, _ = b.answerClaim(ctx, req)
			return nil, errors.New("no answer")
		}
		w.look(t.Context(), w.service)
		_, aj := w.loaded(t, w.service)
		if len(b.runs) != 0 || len(aj.Grants) != 0 || aj.NextAttemptAt != w.custody()+30 {
			t.Fatalf("runs %v, grants %+v, next attempt %d", b.runs, aj.Grants, aj.NextAttemptAt)
		}
		if lines := w.logged("batch.sealed_run_failed"); !slices.Equal(lines, []string{fmt.Sprintf("batch.sealed_run_failed id=%q reason=pool", w.id)}) {
			t.Fatalf("logged %q", lines)
		}
		w.grants.claimFn = b.answerClaim
		w.wait(t, time.Minute)
		w.drive(t, w.service)
		if want := map[string]auctionGrantSettleNumbers{"grant-1": bookNumbers(3)}; !reflect.DeepEqual(b.settled(), want) {
			t.Fatalf("settled for %+v, want %+v", b.settled(), want)
		}
		b.requireFilled(t)
	})
	t.Run("it was never listed", func(t *testing.T) {
		w, b := runningSealedPool(t)
		w.lookUntil(t, w.service, func(name string) bool { return strings.Contains(name, "/grants/") })
		other := w.worker(t, "worker-b")
		w.wait(t, 3*time.Minute)
		before := len(w.grants.claimReqs)
		if _, passed := w.look(t.Context(), other); !passed {
			t.Fatal("no pass was made")
		}
		// The second claim says that there is nothing else.
		if n := len(w.grants.claimReqs) - before; n != 2 || len(b.runs) != 0 || len(w.grantsNow(t)) != 0 {
			t.Fatalf("%d claims, runs %v, grants %+v", n, b.runs, w.grantsNow(t))
		}
		w.drive(t, other)
		if want := map[string]auctionGrantSettleNumbers{"grant-2": bookNumbers(3)}; !reflect.DeepEqual(b.settled(), want) {
			t.Fatalf("settled for %+v, want %+v", b.settled(), want)
		}
		b.requireFilled(t)
	})
}

// An answer that the store does not take leaves its item open, and nothing more
// starts under the grant.
func TestSealedPoolAnswerIsNotStored(t *testing.T) {
	w, b := runningSealedPool(t, 3)
	w.hooks.setBeforePut(func(name string) error {
		if strings.HasPrefix(name, w.answers()) {
			return errors.New("503")
		}
		return nil
	})
	w.look(t.Context(), w.service)
	w.hooks.clearHooks()
	if want := map[string]auctionGrantSettleNumbers{"grant-1": {}}; !reflect.DeepEqual(b.settled(), want) || len(b.runs) != 1 {
		t.Fatalf("settled for %+v after %v runs", b.settled(), b.runs)
	}
	w.drive(t, w.service)
	if b.runs[0] != 2 {
		t.Fatalf("the items ran %v times", b.runs)
	}
	b.requireFilled(t)
}

// A write of an answer that ends with a panic is made again, as one that the store did
// not answer: the item is not run again.
func TestSealedPoolAnswerIsStoredAfterAPanic(t *testing.T) {
	w, b := runningSealedPool(t, 3)
	var panicked atomic.Bool
	w.hooks.setBeforePut(func(name string) error {
		if strings.HasPrefix(name, w.answers()) && panicked.CompareAndSwap(false, true) {
			panic("a defect")
		}
		return nil
	})
	w.look(t.Context(), w.service)
	w.hooks.clearHooks()
	if !panicked.Load() || len(b.runs) != 3 || b.runs[0] != 1 {
		t.Fatalf("panicked: %t, runs %v", panicked.Load(), b.runs)
	}
	b.requireFilled(t)
}

// A gateway that cannot write the job's record while it works off a grant ends
// its pass, and lets the job go as soon as the store takes a write again: its
// work has ended then, and not its lease.
func TestSealedPoolRecordIsNotWritten(t *testing.T) {
	w, b := runningSealedPool(t)
	var answered atomic.Bool
	var writes atomic.Int32
	w.hooks.setBeforePut(func(name string) error {
		if strings.HasPrefix(name, w.answers()) {
			answered.Store(true)
		}
		if name == w.name && answered.Load() && writes.Add(1) <= 1+auctionWriteRepeats {
			return errors.New("503")
		}
		return nil
	})
	now := w.custody()
	w.look(t.Context(), w.service)
	w.hooks.clearHooks()
	_, aj := w.loaded(t, w.service)
	if writes.Load() != 2+auctionWriteRepeats || aj.LeaseOwner != "" || aj.NextAttemptAt != now+30 {
		t.Fatalf("after %d writes: owner %q, next attempt in %d s", writes.Load(), aj.LeaseOwner, aj.NextAttemptAt-now)
	}
	if named := w.named(); !slices.Equal(named, make([]string, 3)) || len(b.settled()) != 0 {
		t.Fatalf("the record names %q; settled for %+v", named, b.settled())
	}
	w.drive(t, w.service)
	if b.runs[0] != 2 {
		t.Fatalf("the items ran %v times", b.runs)
	}
	b.requireFilled(t)
}

// A named answer that the store does not have any more. Its item is not run
// again. When the numbers of its grant are fixed after that, it does not count
// for them; when they are fixed already, they stay. Either way the client gets
// an error answer in its place. The pass that finds an answer gone says so in
// one line, for the job, and does not repeat it.
func TestSealedPoolNamedAnswerIsGone(t *testing.T) {
	gone := func(w *sealedPoolWork, first int) string {
		return fmt.Sprintf("batch.sealed_answer_gone id=%q count=1 first_index=%d level=error", w.id, first)
	}
	for name, c := range map[string]struct {
		state   string
		settled auctionGrantSettleNumbers
	}{
		"before its grant is closed": {auctionGrantStateOpen, bookNumbers(2)},
		"after its grant is closed":  {auctionGrantStateClosing, bookNumbers(3)},
	} {
		t.Run(name, func(t *testing.T) {
			w, b := runningSealedPool(t, 3)
			w.lookUntil(t, w.service, func(name string) bool {
				grants := w.grantsNow(t)
				return name == w.name && w.named()[2] != "" && len(grants) == 1 && grants[0].State == c.state
			})
			w.remove(t, w.answerName(t, 1))
			w.wait(t, 3*time.Minute)
			w.drive(t, w.worker(t, "worker-b"))
			if want := map[int]int{0: 1, 1: 1, 2: 1}; !maps.Equal(b.runs, want) {
				t.Fatalf("the items ran %v times, want %v", b.runs, want)
			}
			if got := b.settled(); len(got) != 1 || got["grant-1"] != c.settled {
				t.Fatalf("settled for %+v, want %+v", got, c.settled)
			}
			if got := w.logged("batch.sealed_answer_gone"); !slices.Equal(got, []string{gone(w, 1)}) {
				t.Fatalf("logged %q", got)
			}
			w.requireFinished(t, sealedPoolEnd{
				status: StatusExpired, codes: []string{"", sealedNotRunCode, ""}, prompt: 2 * bookInputTokens, completion: 2 * bookOutputTokens, cost: b.charged,
			})
		})
	}
	t.Run("while later grants deliver the others", func(t *testing.T) {
		w, b := runningSealedPool(t, 1, 1, 1)
		w.look(t.Context(), w.service)
		w.remove(t, w.answerName(t, 0))
		w.wait(t, time.Minute)
		if n := w.drive(t, w.service); n != 2 {
			t.Fatalf("%d more passes", n)
		}
		if want := map[int]int{0: 1, 1: 1, 2: 1}; !maps.Equal(b.runs, want) {
			t.Fatalf("the items ran %v times, want %v", b.runs, want)
		}
		if want := map[string]auctionGrantSettleNumbers{"grant-1": bookNumbers(1), "grant-2": bookNumbers(1), "grant-3": bookNumbers(1)}; !reflect.DeepEqual(b.settled(), want) {
			t.Fatalf("settled for %+v, want %+v", b.settled(), want)
		}
		if got := w.logged("batch.sealed_answer_gone"); !slices.Equal(got, []string{gone(w, 0), gone(w, 0)}) {
			t.Fatalf("logged %q", got)
		}
		w.requireFinished(t, sealedPoolEnd{
			status: StatusExpired, codes: []string{sealedNotRunCode, "", ""}, prompt: 2 * bookInputTokens, completion: 2 * bookOutputTokens, cost: b.charged,
		})
	})
	t.Run("one after the other, in two passes", func(t *testing.T) {
		w, b := runningSealedPool(t, 3)
		w.grants.settleFn = func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			return nil, bookRefusal(http.StatusServiceUnavailable, "pool_unavailable")
		}
		w.look(t.Context(), w.service)
		w.remove(t, w.answerName(t, 1))
		w.wait(t, time.Minute)
		w.look(t.Context(), w.service)
		w.wait(t, time.Minute)
		w.grants.settleFn = func(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			// Another one goes while the last pass is under way.
			w.remove(t, w.answerName(t, 2))
			return b.answerSettle(ctx, req)
		}
		w.look(t.Context(), w.service)
		if got, want := w.logged("batch.sealed_answer_gone"), []string{gone(w, 1), gone(w, 1), gone(w, 2)}; !slices.Equal(got, want) {
			t.Fatalf("logged %q, want %q", got, want)
		}
		if got := b.settled(); len(got) != 1 || got["grant-1"] != bookNumbers(3) {
			t.Fatalf("settled for %+v", got)
		}
		w.requireFinished(t, sealedPoolEnd{
			status: StatusExpired, codes: []string{"", sealedNotRunCode, sealedNotRunCode}, prompt: bookInputTokens, completion: bookOutputTokens, cost: b.charged,
		})
	})
}
