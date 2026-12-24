package batch

import (
	"context"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// A sealed Pool job from its create to what its client reads
// (docs/design/sealed-pool-orders.md). The gateways run by themselves: the
// create starts the job's work, and the loop of the Pool's worker finds what is
// due and what the book has matched. A test moves the clocks, lets a loop go
// round and says what the book does. It calls no step of a gateway. The client
// seals its requests and checks what it is sent with the format's own functions.

// poolWay is a job that its client has sealed, with the store, the clocks and
// the book of sealedPoolWork.
type poolWay struct {
	*sealedPoolWork
	body      []byte
	sealing   sealedfmt.Batch
	resultKey hpke.PrivateKey
	// receipt is the signature that the first answer had. Every later answer
	// has to have the same.
	receipt *[sealedfmt.SignatureSize]byte
	// putsAtTheEnd is how often the job's objects had been written when its
	// active record was removed.
	putsAtTheEnd atomic.Int64
}

// newPoolWay seals a create of n requests for an order of two hours. The store
// has no job yet.
func newPoolWay(t *testing.T, n int) *poolWay {
	t.Helper()
	return newPoolWayOf(t, n, sealedPoolTestBlock)
}

// newPoolWayOf is newPoolWay for the order that the pool object block asks for.
func newPoolWayOf(t *testing.T, n int, block string) *poolWay {
	t.Helper()
	w := newPoolWayWithoutACreate(t)
	body, sealing, resultKey := makePoolSealedCreate(t, w.sealed, "/v1/chat/completions", sealedPoolTestModel, block, poolWayRequests(n))
	w.hasSealed(t, body, sealing, resultKey)
	return w
}

func newPoolWayWithoutACreate(t *testing.T) *poolWay {
	t.Helper()
	w := &poolWay{sealedPoolWork: newSealedPoolWork(t, nil)}
	for _, name := range []string{w.name, w.manifestName, auctionInputObjectName(w.id)} {
		w.remove(t, name)
	}
	return w
}

func poolWayRequests(n int) [][]byte {
	requests := make([][]byte, n)
	for i := range requests {
		requests[i] = fmt.Appendf(nil, `{"custom_id":"item-%d","body":{"messages":[{"role":"user","content":"question %d"}]}}`, i, i)
	}
	return requests
}

// hasSealed gives w the create that its client has sealed.
func (w *poolWay) hasSealed(t *testing.T, body []byte, sealing sealedfmt.Batch, resultKey hpke.PrivateKey) {
	t.Helper()
	w.body, w.sealing, w.resultKey = body, sealing, resultKey
	w.id, w.name, w.manifestName = w.sealing.ID, auctionActiveJobName(w.sealing.ID), auctionManifestObjectName(w.sealing.ID)
	w.pool = sealedPoolJobOf(t, w.sealing, w.serviceClock.now().Unix())
	w.hooks.setBeforeDelete(func(name string) error {
		if name == w.name {
			w.putsAtTheEnd.Store(int64(w.jobPuts()))
			for name, there := range map[string]bool{w.summaryName(): true, auctionTerminalJobName(w.id): true, auctionInputObjectName(w.id): false} {
				if _, ok := w.store.object(name); ok != there {
					t.Errorf("%s: %t when the active record is removed", name, ok)
				}
			}
		}
		return nil
	})
}

// jobPuts is how often an object of the job was written.
func (w *poolWay) jobPuts() int {
	return len(slices.DeleteFunc(w.puts(), func(name string) bool { return !strings.Contains(name, w.id) }))
}

// open is the book that keeps account of the job's order (openBook). It lists
// the order as ready while it has a grant for it.
func (w *poolWay) open(t *testing.T, plan ...int) *sealedPoolBook {
	t.Helper()
	b := w.openBook(t, plan...)
	w.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		ready := &trustedrouter.AuctionOrdersReadyResult{}
		if b.offers() {
			ready.Orders = append(ready.Orders, trustedrouter.AuctionReadyOrder{OrderID: w.pool.OrderID, BatchID: w.id})
		}
		return ready, nil
	}
	return b
}

// poolGateway is a gateway that was started. The loop of its Pool worker stands
// still after each round until the test lets it go on.
type poolGateway struct {
	*Service
	way   *poolWay
	round chan time.Duration
	goOn  chan struct{}
	// pause is how long the loop waits before its next round.
	pause time.Duration
	// end is the end of the instance.
	end context.CancelFunc
}

// start starts a gateway, with the Pool's clients or without them.
func (w *poolWay) start(t *testing.T, id string, clients bool) *poolGateway {
	t.Helper()
	g := &poolGateway{Service: w.workerOn(t, id, w.hooks, clients), way: w, round: make(chan time.Duration), goOn: make(chan struct{})}
	g.keys, g.sealedPoolCreate, g.sealedFanOut = allowKeys{"owner": true}, "accept", noModelFansOut
	g.auctionSleep = func(ctx context.Context, d time.Duration) error {
		// Only the loop waits this long.
		if d < defaultAuctionLivePollInterval {
			return ctx.Err()
		}
		select {
		case g.round <- d:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-g.goOn:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	ctx, end := context.WithCancel(context.Background())
	g.end = end
	t.Cleanup(func() { g.stop(t) })
	mark, before := clockMarkName(id), w.generation(clockMarkName(id))
	g.Start(ctx)
	g.roundIsOver(t)
	// From here on the marks are written by wait alone.
	for end := time.Now().Add(30 * time.Second); w.generation(mark) == before; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s writes no marks", id)
		}
	}
	return g
}

// stop ends the instance and waits for all that it does.
func (g *poolGateway) stop(t *testing.T) {
	t.Helper()
	g.end()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !g.Stop(ctx) {
		t.Errorf("%s does not stop", g.workerID)
	}
}

func (g *poolGateway) roundIsOver(t *testing.T) {
	t.Helper()
	select {
	case g.pause = <-g.round:
	case <-time.After(30 * time.Second):
		t.Fatal("the loop's round does not end")
	}
	g.waitAuctionWorkerIdle()
}

// goRound lets the time pass that the gateway's loop waits, and the loop go
// round once. It waits for the work that the round started.
func (g *poolGateway) goRound(t *testing.T) {
	t.Helper()
	g.beginRound(t)
	g.roundIsOver(t)
}

// beginRound is goRound without the wait for what the round does.
func (g *poolGateway) beginRound(t *testing.T) {
	t.Helper()
	g.way.wait(t, g.pause)
	select {
	case g.goOn <- struct{}{}:
	case <-time.After(30 * time.Second):
		t.Fatal("the loop does not go on")
	}
}

// reached waits until a gateway has come to a point of its work.
func reached(t *testing.T, point <-chan struct{}) {
	t.Helper()
	select {
	case <-point:
	case <-time.After(30 * time.Second):
		t.Fatal("the gateway does not get there")
	}
}

// goRoundUntilTheEnd lets the loop go round until the job is finished. The scan
// of the stored jobs comes once a minute, and at most a round later when it gave
// a worker to a sealed job the last time. So five rounds are enough for one.
func (g *poolGateway) goRoundUntilTheEnd(t *testing.T) {
	t.Helper()
	for range 5 {
		if g.goRound(t); !g.way.isActive() {
			return
		}
	}
	t.Fatalf("the job is not finished; logged %q", g.way.logged(""))
}

func (w *poolWay) isActive() bool {
	_, ok := w.store.object(w.name)
	return ok
}

// create sends the client's create to g, waits for the work that it started
// and returns the answer's status and what it shows.
func (w *poolWay) create(t *testing.T, g *poolGateway) (int, Batch) {
	t.Helper()
	answer := g.CreateSealedAnswer(t.Context(), "owner", w.body)
	g.waitAuctionWorkerIdle()
	return w.answered(t, answer)
}

// answered checks an answer to the create as its client does.
func (w *poolWay) answered(t *testing.T, answer SealedAnswer) (int, Batch) {
	t.Helper()
	if answer.Err != nil {
		t.Fatalf("the create is answered %d %s", answer.Status, errorJSON(t, answer.Err))
	}
	return answer.Status, w.handedOn(t, answer.Body)
}

func (w *poolWay) handedOn(t *testing.T, body []byte) Batch {
	t.Helper()
	shown, receipt := answeredBatch(t, &sealedFixture{sealed: w.sealed}, body, w.sealing)
	if w.receipt == nil {
		w.receipt = &receipt
	}
	if receipt != *w.receipt {
		t.Fatalf("another receipt than before: %s", body)
	}
	return shown
}

// readRunning reads the job at g before its end.
func (w *poolWay) readRunning(t *testing.T, g *poolGateway) Batch {
	t.Helper()
	return w.handedOn(t, readSealedRunning(t, g.Service, "owner", sealedReadHeadersOf(w.sealing), w.id))
}

// requireRead reads the finished job at g and checks it as its client does:
// the summary, its list and every signature. It opens each answer. It returns
// what was read.
func (w *poolWay) requireRead(t *testing.T, g *poolGateway, want sealedPoolEnd) []byte {
	t.Helper()
	whole := readSealedFinished(t, g.Service, "owner", sealedReadHeadersOf(w.sealing), w.id)
	if head := `{"id":"` + w.id + `","status":"` + want.status + `","sealed":true,"final":{`; !strings.HasPrefix(string(whole), head) {
		t.Fatalf("the read is %s\nwant %s...", whole, head)
	}
	signed, answers, err := sealedfmt.ReadResponseParts(whole)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := sealedfmt.CheckFinished(signed, answers, w.sealing, w.sealed.epoch.ID, w.resultKey, w.sealed.signingPublicKey())
	if err != nil || len(opened) != len(want.codes) {
		t.Fatalf("the client's checks: %d answers, %v", len(opened), err)
	}
	failed := 0
	for index, answer := range opened {
		var item struct {
			CustomID string `json:"custom_id"`
			Response *struct {
				StatusCode int `json:"status_code"`
				Body       struct {
					ID string `json:"id"`
				} `json:"body"`
			} `json:"response"`
			Error *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(answer.Plaintext, &item); err != nil || item.CustomID != fmt.Sprintf("item-%d", index) {
			t.Fatalf("answer %d = %s, %v", index, answer.Plaintext, err)
		}
		if code := want.codes[index]; code != "" {
			failed++
			if item.Response != nil || item.Error == nil || item.Error.Code != code || item.Error.Message == "" {
				t.Fatalf("answer %d = %s, want the code %s", index, answer.Plaintext, code)
			}
		} else if item.Error != nil || item.Response == nil || item.Response.StatusCode != http.StatusOK || item.Response.Body.ID != fmt.Sprintf("answer-%d", index) {
			t.Fatalf("answer %d = %s, want the provider's", index, answer.Plaintext)
		}
	}
	summary, err := sealedfmt.ParseSummary(signed)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Status != want.status || summary.Failed != int64(failed) || summary.Completed != int64(len(opened)-failed) || summary.CreatedAt != w.pool.CreatedAt ||
		summary.Usage != (sealedfmt.Usage{PromptTokens: want.prompt, CompletionTokens: want.completion, CostMicrodollars: want.cost}) {
		t.Fatalf("the summary is %+v, want %+v", summary, want)
	}
	return whole
}

// requireCleanedUp checks what the store has of a finished job: everything but
// the input and the active record, and that nothing of it was written after
// the active record was removed.
func (w *poolWay) requireCleanedUp(t *testing.T) {
	t.Helper()
	for name, there := range map[string]bool{
		w.name: false, auctionInputObjectName(w.id): false, w.manifestName: true, auctionTerminalJobName(w.id): true, w.summaryName(): true,
	} {
		if _, ok := w.store.object(name); ok != there {
			t.Errorf("%s: %t in the store", name, ok)
		}
	}
	if puts := int64(w.jobPuts()); puts != w.putsAtTheEnd.Load() {
		t.Errorf("%d writes after the active record was removed", puts-w.putsAtTheEnd.Load())
	}
}

// requireOneOrder checks that the job's order was registered once, with the
// terms of the client's header and the bounds of its requests: the bytes of each
// one's body as they are stored, and the most tokens that its answer can have.
func (w *poolWay) requireOneOrder(t *testing.T) {
	t.Helper()
	want := trustedrouter.AuctionOrderRegisterRequest{
		OrderID: strings.TrimPrefix(w.id, "batch_"), BatchID: w.id, APIKeyLookupHash: trustedrouter.LookupHash("owner"),
		Grade: "professional", LimitBPS: 8500, LifetimeSeconds: w.pool.LifetimeSeconds, OnDeadline: "cancel",
		Requests: slices.Repeat([]trustedrouter.AuctionRequestBound{{108, 4096}}, w.pool.RequestCounts.Total),
	}
	if got := w.registerRequests(); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Fatalf("registered %+v\nwant %+v once", got, want)
	}
}

// The account has too little credit. The create is accepted all the same, and
// the batch ends with an answer for each request that says why.
func TestSealedPoolWayOfAnOrderThatIsRefused(t *testing.T) {
	w := newPoolWay(t, 2)
	w.orders.registerFn = w.placed("rejected", nil)
	g := w.start(t, "gateway-1", true)
	if status, shown := w.create(t, g); status != http.StatusAccepted || shown.Status != StatusValidating || shown.RequestCounts != (RequestCounts{Total: 2}) {
		t.Fatalf("the create is answered %d %+v", status, shown)
	}
	w.requireRead(t, g, sealedPoolEnd{status: StatusFailed, codes: []string{"pool_insufficient_balance", "pool_insufficient_balance"}})
	w.requireCleanedUp(t)
	if status, shown := w.create(t, g); status != http.StatusOK || shown.Status != StatusFailed || shown.RequestCounts != (RequestCounts{Total: 2, Failed: 2}) {
		t.Fatalf("sent again it is answered %d %+v", status, shown)
	}
	w.requireOneOrder(t)
}

// The order stands until its deadline, and nobody fills it.
func TestSealedPoolWayOfAnOrderThatNobodyFills(t *testing.T) {
	w := newPoolWay(t, 2)
	b := w.open(t)
	g := w.start(t, "gateway-1", true)
	if status, _ := w.create(t, g); status != http.StatusAccepted {
		t.Fatalf("the create is answered %d", status)
	}
	w.waitTo(t, w.deadline()-1-int64(g.pause/time.Second))
	g.goRound(t)
	if shown := w.readRunning(t, g); shown.Status != StatusInProgress || shown.RequestCounts != (RequestCounts{Total: 2}) {
		t.Fatalf("a second before the deadline the read shows %+v", shown)
	}
	g.goRoundUntilTheEnd(t)
	w.requireRead(t, g, sealedPoolEnd{status: StatusExpired, codes: notRun(2)})
	w.requireCleanedUp(t)
	w.requireOneOrder(t)
	if b.charged != 0 || len(b.runs) != 0 {
		t.Fatalf("charged %d, run %v", b.charged, b.runs)
	}
}

// The book fills the whole order at once. The owner's key is disabled after
// the order was registered: the job goes on, and only reading waits for a key.
func TestSealedPoolWayOfAnOrderThatIsFilled(t *testing.T) {
	for name, disabled := range map[string]bool{"the key stays": false, "the key is disabled": true} {
		t.Run(name, func(t *testing.T) {
			w := newPoolWay(t, 2)
			b := w.open(t)
			g := w.start(t, "gateway-1", true)
			if status, _ := w.create(t, g); status != http.StatusAccepted {
				t.Fatalf("the create is answered %d", status)
			}
			if disabled {
				g.keys = allowKeys{}
			}
			b.match()
			g.goRound(t)
			if disabled {
				_, apiErr := g.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(w.sealing), w.id)
				wantAPIError(t, "a read with the disabled key", apiErr, http.StatusUnauthorized, "invalid_api_key")
				g.keys = allowKeys{"owner": true}
			}
			w.requireRead(t, g, sealedPoolEnd{
				status: StatusCompleted, codes: []string{"", ""}, prompt: 2 * bookInputTokens, completion: 2 * bookOutputTokens, cost: b.charged,
			})
			w.requireCleanedUp(t)
			w.requireOneOrder(t)
			if settled := b.settled(); len(settled) != 1 || b.charged == 0 || !maps.Equal(b.runs, map[int]int{0: 1, 1: 1}) {
				t.Fatalf("settled %+v, charged %d, run %v", settled, b.charged, b.runs)
			}
		})
	}
}

// Two of three requests are filled, in two portions. A second gateway works off
// the second one, and at the deadline the third request is not run.
func TestSealedPoolWayOfAnOrderThatIsFilledInPart(t *testing.T) {
	w := newPoolWay(t, 3)
	b := w.open(t, 1, 1)
	var mu sync.Mutex
	ranAt := map[int]string{}
	run := w.executor.fn
	w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		stored, err := w.store.Get(ctx, w.name)
		if err != nil {
			return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, err
		}
		aj, err := w.service.loadAuctionJob(ctx, stored, "")
		if err != nil {
			return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, err
		}
		mu.Lock()
		ranAt[bookIndex(t, key)] = aj.LeaseOwner
		mu.Unlock()
		return run(ctx, owner, endpoint, body, key, grant)
	}
	first, second := w.start(t, "gateway-1", true), w.start(t, "gateway-2", true)
	if status, _ := w.create(t, first); status != http.StatusAccepted {
		t.Fatalf("the create is answered %d", status)
	}
	b.match()
	first.goRound(t)
	b.match()
	second.goRound(t)
	if shown := w.readRunning(t, first); shown.Status != StatusInProgress || shown.RequestCounts != (RequestCounts{Total: 3, Completed: 2}) {
		t.Fatalf("after two portions the read shows %+v", shown)
	}
	w.waitTo(t, w.deadline())
	second.goRoundUntilTheEnd(t)
	w.requireRead(t, first, sealedPoolEnd{
		status: StatusExpired, codes: []string{"", "", sealedNotRunCode}, prompt: 2 * bookInputTokens, completion: 2 * bookOutputTokens, cost: b.charged,
	})
	w.requireCleanedUp(t)
	w.requireOneOrder(t)
	if !maps.Equal(ranAt, map[int]string{0: "gateway-1", 1: "gateway-2"}) || !maps.Equal(b.runs, map[int]int{0: 1, 1: 1}) {
		t.Fatalf("run %v, at %v", b.runs, ranAt)
	}
	one := bookNumbers(1)
	if want := map[string]auctionGrantSettleNumbers{"grant-1": one, "grant-2": one}; !maps.Equal(b.settled(), want) {
		t.Fatalf("settled %+v, want %+v", b.settled(), want)
	}
	charge := bookCharge(trustedrouter.AuctionGrantSettleRequest{
		DeliveredQuantity: one.DeliveredQuantity, InputTokens: one.InputTokens, CachedTokens: one.CachedTokens, OutputTokens: one.OutputTokens,
	})
	if charge == 0 || b.charged != 2*charge {
		t.Fatalf("charged %d, want %d twice", b.charged, charge)
	}
}

// The book places the order, and its answer is lost. The order is filled before
// the job's record says that it is registered. The same registration is sent
// again, and the work goes on from the book's answer to it.
func TestSealedPoolWayOfAnOrderFilledBeforeItsRecord(t *testing.T) {
	w := newPoolWay(t, 2)
	b := w.open(t)
	place, answers := w.orders.registerFn, []string{}
	w.orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		answer, err := place(ctx, req)
		if answers = append(answers, answer.Status); len(answers) == 1 {
			return nil, errors.New("the answer is lost")
		}
		return answer, err
	}
	g := w.start(t, "gateway-1", true)
	if status, _ := w.create(t, g); status != http.StatusAccepted {
		t.Fatalf("the create is answered %d", status)
	}
	b.match()
	if _, aj := w.loaded(t, w.service); aj.State != auctionStateRegistering {
		t.Fatalf("control: the record is %+v", aj)
	}
	w.wait(t, defaultAuctionRetryDelay)
	g.goRoundUntilTheEnd(t)
	w.requireRead(t, g, sealedPoolEnd{
		status: StatusCompleted, codes: []string{"", ""}, prompt: 2 * bookInputTokens, completion: 2 * bookOutputTokens, cost: b.charged,
	})
	w.requireCleanedUp(t)
	if got := w.registerRequests(); len(got) != 2 || !reflect.DeepEqual(got[0], got[1]) || !slices.Equal(answers, []string{"new", "filled"}) {
		t.Fatalf("registered %+v\nanswered %q", got, answers)
	}
	if len(b.settled()) != 1 || b.charged == 0 || !maps.Equal(b.runs, map[int]int{0: 1, 1: 1}) {
		t.Fatalf("settled %+v, charged %d, run %v", b.settled(), b.charged, b.runs)
	}
}

// A gateway is stopped when the book has booked a settlement and before its
// answer arrives. While the book can be asked, another gateway sends the same
// numbers again, and the job ends with what was charged once. When nobody can
// ask it any more, the job ends at its hard end without that charge: the
// portion stays in the finished record with its numbers, and what the book has
// charged is more than what the signed summary says.
func TestSealedPoolWayOfASettlementThatWasNotNoted(t *testing.T) {
	for name, clients := range map[string]bool{"another gateway asks again": true, "nobody can ask the book": false} {
		t.Run(name, func(t *testing.T) {
			w := newPoolWay(t, 2)
			b := w.open(t)
			first, other := w.start(t, "gateway-1", true), w.start(t, "gateway-2", clients)
			if status, _ := w.create(t, first); status != http.StatusAccepted {
				t.Fatalf("the create is answered %d", status)
			}
			b.match()
			settle, booked := w.grants.settleFn, make(chan struct{})
			w.grants.settleFn = func(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				if _, err := settle(ctx, req); err != nil {
					t.Error(err)
				}
				close(booked)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			first.beginRound(t)
			reached(t, booked)
			first.stop(t)
			w.grants.settleFn = settle
			charge := b.charged
			if charge == 0 {
				t.Fatal("control: the book has charged nothing")
			}

			numbers := bookNumbers(2)
			want := sealedPoolEnd{status: StatusCompleted, codes: []string{"", ""}, prompt: 2 * bookInputTokens, completion: 2 * bookOutputTokens}
			if clients {
				want.cost = charge
				// Until then the job is the first gateway's.
				w.wait(t, 2*time.Minute)
			} else {
				want.unresolved = []auctionJobGrant{{ID: "grant-1", State: auctionGrantStateUnresolved, Settle: &numbers}}
				w.waitTo(t, w.endBound()+44-int64(other.pause/time.Second))
				if other.goRound(t); !w.isActive() {
					t.Fatal("the job is finished before the 45 seconds are over")
				}
			}
			other.goRoundUntilTheEnd(t)
			w.requireRead(t, other, want)
			w.requireCleanedUp(t)
			w.requireOneOrder(t)
			stored, err := w.store.Get(t.Context(), auctionTerminalJobName(w.id))
			if err != nil {
				t.Fatal(err)
			}
			if finished, err := w.service.loadAuctionJob(t.Context(), stored, ""); err != nil || !reflect.DeepEqual(finished.Grants, want.unresolved) {
				t.Fatalf("the finished record has the portions %+v, want %+v, %v", finished.Grants, want.unresolved, err)
			}
			if b.charged != charge || !maps.Equal(b.settled(), map[string]auctionGrantSettleNumbers{"grant-1": numbers}) || !maps.Equal(b.runs, map[int]int{0: 1, 1: 1}) {
				t.Fatalf("charged %d and before %d, settled %+v, run %v", b.charged, charge, b.settled(), b.runs)
			}
		})
	}
}

// A gateway has signed the job's summary, which is held up on its way to the
// store until the gateway's lease is over. An answer that it names is lost
// meanwhile. The gateway that takes the job up then signs the same selection.
func TestSealedPoolWayOfASummaryOnItsWay(t *testing.T) {
	w := newPoolWay(t, 2)
	b := w.open(t)
	first, second := w.start(t, "gateway-1", true), w.start(t, "gateway-2", true)
	if status, _ := w.create(t, first); status != http.StatusAccepted {
		t.Fatalf("the create is answered %d", status)
	}
	b.match()
	signed, goOn := make(chan struct{}), make(chan struct{})
	letGo := sync.OnceFunc(func() { close(goOn) })
	defer letGo()
	var held atomic.Bool
	w.hooks.setBeforePut(func(name string) error {
		if name == w.summaryName() && held.CompareAndSwap(false, true) {
			close(signed)
			<-goOn
		}
		return nil
	})
	first.beginRound(t)
	reached(t, signed)
	w.remove(t, w.answerName(t, 0))
	w.wait(t, 3*time.Minute)
	second.goRoundUntilTheEnd(t)
	w.requireCleanedUp(t)
	later, _ := w.store.object(w.summaryName())

	// The store has the second gateway's summary, so it would refuse the first
	// one's. Without it, it takes that, and shows what the first gateway signed.
	w.remove(t, w.summaryName())
	letGo()
	first.roundIsOver(t)
	earlier, ok := w.store.object(w.summaryName())
	if !ok || string(earlier.data) == string(later.data) {
		t.Fatalf("control: the first gateway's summary is %s", earlier.data)
	}
	var signedBoth []sealedfmt.Summary
	for _, data := range [][]byte{earlier.data, later.data} {
		summary, err := sealedfmt.ParseSummary(data)
		if err != nil {
			t.Fatal(err)
		}
		// Each was signed at its own time.
		summary.FinalizedAt, summary.EndedAt, summary.Sig = 0, 0, [sealedfmt.SignatureSize]byte{}
		signedBoth = append(signedBoth, summary)
	}
	if !reflect.DeepEqual(signedBoth[0], signedBoth[1]) || signedBoth[0].Status != StatusCompleted || signedBoth[0].Usage.CostMicrodollars != b.charged {
		t.Fatalf("one gateway signed %+v\nthe other one %+v", signedBoth[0], signedBoth[1])
	}
}

// The book never answers. A gateway without the Pool's clients ends the job once
// its order cannot be registered any more.
func TestSealedPoolWayWithoutTheBook(t *testing.T) {
	w := newPoolWay(t, 2)
	w.silentBook()
	g, alone := w.start(t, "gateway-1", true), w.start(t, "gateway-2", false)
	if status, _ := w.create(t, g); status != http.StatusAccepted {
		t.Fatalf("the create is answered %d", status)
	}
	w.waitTo(t, w.registerBefore()-1-int64(alone.pause/time.Second))
	alone.goRound(t)
	if shown := w.readRunning(t, alone); shown.Status != StatusValidating {
		t.Fatalf("while its order can still be registered the read shows %+v", shown)
	}
	alone.goRoundUntilTheEnd(t)
	w.requireRead(t, g, sealedPoolEnd{status: StatusExpired, codes: notRun(2)})
	w.requireCleanedUp(t)
	w.requireOneOrder(t)
}

// The client sends the same create to two gateways at the same time, and once
// more after the end. There is one job and one order, and one of the answers
// says that the job is new.
func TestSealedPoolWayOfACreateSentTwice(t *testing.T) {
	w := newPoolWay(t, 2)
	b := w.open(t)
	first, second := w.start(t, "gateway-1", true), w.start(t, "gateway-2", true)
	// Neither writes the record before both have found that there is none.
	both := make(chan struct{})
	var writing atomic.Int64
	w.hooks.setBeforePut(func(name string) error {
		if name != w.name || writing.Load() >= 2 {
			return nil
		}
		if writing.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
			return nil
		case <-time.After(30 * time.Second):
			return errors.New("the other create does not write the record")
		}
	})
	answers := make([]SealedAnswer, 2)
	var creates sync.WaitGroup
	for i, g := range []*poolGateway{first, second} {
		creates.Go(func() { answers[i] = g.CreateSealedAnswer(t.Context(), "owner", w.body) })
	}
	creates.Wait()
	first.waitAuctionWorkerIdle()
	second.waitAuctionWorkerIdle()
	w.hooks.setBeforePut(nil)
	statuses := map[int]int{}
	for _, answer := range answers {
		status, shown := w.answered(t, answer)
		if statuses[status]++; shown.ID != w.id || shown.CreatedAt != w.pool.CreatedAt {
			t.Fatalf("the create is answered %+v", shown)
		}
	}
	if !maps.Equal(statuses, map[int]int{http.StatusAccepted: 1, http.StatusOK: 1}) {
		t.Fatalf("the two creates are answered %v", statuses)
	}
	b.match()
	second.goRound(t)
	want := sealedPoolEnd{status: StatusCompleted, codes: []string{"", ""}, prompt: 2 * bookInputTokens, completion: 2 * bookOutputTokens, cost: b.charged}
	w.requireRead(t, first, want)
	w.requireCleanedUp(t)

	for _, g := range []*poolGateway{first, second} {
		if status, shown := w.create(t, g); status != http.StatusOK || shown.Status != StatusCompleted || shown.RequestCounts != (RequestCounts{Total: 2, Completed: 2}) {
			t.Fatalf("after the end the create is answered %d %+v", status, shown)
		}
		g.goRound(t)
	}
	w.requireCleanedUp(t)
	w.requireOneOrder(t)
	if len(b.settled()) != 1 || !maps.Equal(b.runs, map[int]int{0: 1, 1: 1}) {
		t.Fatalf("settled %+v, run %v", b.settled(), b.runs)
	}
}

// A create is held up right before it writes its record, and the same create at
// another gateway makes the job, which is finished and cleaned up meanwhile. The
// record that the first one then writes starts nothing. It goes away again, and
// what is finished stays as it is.
func TestSealedPoolWayOfACreateThatLandsLate(t *testing.T) {
	w := newPoolWay(t, 2)
	b := w.open(t)
	late, other := w.start(t, "gateway-1", true), w.start(t, "gateway-2", true)
	reached, goOn := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	w.hooks.setBeforePut(func(name string) error {
		if name == w.name && held.CompareAndSwap(false, true) {
			close(reached)
			<-goOn
		}
		return nil
	})
	answered := make(chan SealedAnswer, 1)
	go func() { answered <- late.CreateSealedAnswer(t.Context(), "owner", w.body) }()
	letGo := sync.OnceFunc(func() { close(goOn) })
	defer letGo()
	select {
	case <-reached:
	case answer := <-answered:
		t.Fatalf("the create is answered %d before it writes its record", answer.Status)
	}
	if status, _ := w.create(t, other); status != http.StatusAccepted {
		t.Fatalf("the other create is answered %d", status)
	}
	b.match()
	other.goRound(t)
	want := sealedPoolEnd{status: StatusCompleted, codes: []string{"", ""}, prompt: 2 * bookInputTokens, completion: 2 * bookOutputTokens, cost: b.charged}
	read := w.requireRead(t, other, want)
	w.requireCleanedUp(t)
	finished := w.generation(auctionTerminalJobName(w.id))

	letGo()
	if status, shown := w.answered(t, <-answered); status != http.StatusOK || shown.Status != StatusCompleted {
		t.Fatalf("the late create is answered %d %+v", status, shown)
	}
	late.waitAuctionWorkerIdle()
	if _, aj := w.loaded(t, w.service); aj.State != auctionStateRegistering || aj.LeaseOwner != "" || aj.NextAttemptAt != 0 {
		t.Fatalf("the late record is %+v", aj)
	}
	late.goRoundUntilTheEnd(t)
	w.requireCleanedUp(t)
	if again := w.requireRead(t, late, want); string(again) != string(read) || w.generation(auctionTerminalJobName(w.id)) != finished {
		t.Fatalf("afterwards the read is %s\nbefore it was %s", again, read)
	}
	w.requireOneOrder(t)
}

// The create that wrote the record starts the job's work, once, and is answered
// without waiting for it, also when it knows only from reading the record that
// its write stands. A create that finds the job starts nothing: the scan of the
// stored jobs finds the job.
func TestSealedPoolWorkIsStartedByOneCreate(t *testing.T) {
	t.Run("an acknowledged write", func(t *testing.T) {
		w := newPoolWay(t, 2)
		w.open(t)
		g := w.start(t, "gateway-1", true)
		answered := make(chan struct{})
		place := w.orders.registerFn
		w.orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			select {
			case <-answered:
				return place(ctx, req)
			case <-time.After(30 * time.Second):
				return nil, errors.New("the create waits for the registration")
			}
		}
		answer := g.CreateSealedAnswer(t.Context(), "owner", w.body)
		if !g.auctionWorker.isInFlight(w.id) {
			t.Error("the create's gateway does not work on the job")
		}
		close(answered)
		if status, shown := w.answered(t, answer); status != http.StatusAccepted || shown.Status != StatusValidating {
			t.Fatalf("the create is answered %d %+v", status, shown)
		}
		g.waitAuctionWorkerIdle()
		if _, aj := w.loaded(t, w.service); aj.State != auctionStateRegistered || aj.LeaseOwner != "" {
			t.Fatalf("the record is %+v", aj)
		}
		w.requireOneOrder(t)
	})
	t.Run("sent again while the job is due", func(t *testing.T) {
		w := newPoolWay(t, 2)
		w.silentBook()
		g := w.start(t, "gateway-1", true)
		if status, _ := w.create(t, g); status != http.StatusAccepted {
			t.Fatalf("the create is answered %d", status)
		}
		w.wait(t, defaultAuctionRetryDelay)
		record := w.generation(w.name)
		if status, shown := w.create(t, g); status != http.StatusOK || shown.Status != StatusValidating {
			t.Fatalf("sent again it is answered %d %+v", status, shown)
		}
		// Nothing was started, and there was something to start: the next scan
		// registers the order.
		g.waitAuctionWorkerIdle()
		if n := len(w.registerRequests()); n != 1 || w.generation(w.name) != record {
			t.Fatalf("%d registrations, want 1; the record was written again: %t", n, w.generation(w.name) != record)
		}
		w.open(t)
		w.wait(t, time.Minute)
		g.goRound(t)
		if _, aj := w.loaded(t, w.service); len(w.registerRequests()) != 2 || aj.State != auctionStateRegistered {
			t.Fatalf("after a scan: %d registrations, the record is %+v", len(w.registerRequests()), aj)
		}
	})
	// The one whose record is there first starts the work, and no other one.
	t.Run("another create's record came first", func(t *testing.T) {
		w := newPoolWay(t, 2)
		w.silentBook()
		first, g := w.start(t, "gateway-1", true), w.start(t, "gateway-2", true)
		came := false
		w.hooks.setBeforePut(func(name string) error {
			if name != w.name || came {
				return nil
			}
			came = true
			if status, _ := w.create(t, first); status != http.StatusAccepted {
				t.Errorf("the first create is answered %d", status)
			}
			// The job is due again: there is something to start.
			w.wait(t, defaultAuctionRetryDelay)
			return nil
		})
		if status, shown := w.create(t, g); status != http.StatusOK || shown.Status != StatusValidating || !came {
			t.Fatalf("the second create is answered %d %+v", status, shown)
		}
		if n := len(w.registerRequests()); n != 1 {
			t.Fatalf("%d registrations, want 1", n)
		}
		w.open(t)
		w.wait(t, time.Minute)
		g.goRound(t)
		if _, aj := w.loaded(t, w.service); len(w.registerRequests()) != 2 || aj.State != auctionStateRegistered {
			t.Fatalf("after a scan: %d registrations, the record is %+v", len(w.registerRequests()), aj)
		}
	})
	// An order of the shortest life can no longer be registered when the next
	// scan comes, a minute later.
	shortest := func(t *testing.T) (*poolWay, *poolGateway) {
		w := newPoolWayOf(t, 2, `{"max_price":"85%","finish_within":"60s","on_deadline":"cancel"}`)
		// The create reads its time on the service clock, and the end of the
		// time for registering is on the custody clock. Here they agree.
		w.serviceClock.advance(-sealedServiceAhead)
		w.pool = sealedPoolJobOf(t, w.sealing, w.serviceClock.now().Unix())
		if left := w.registerBefore() - w.custody(); left != 60 {
			t.Fatalf("%d seconds are left to register the order", left)
		}
		w.open(t)
		return w, w.start(t, "gateway-1", true)
	}
	t.Run("the look after its write failed", func(t *testing.T) {
		w, g := shortest(t)
		var written, failed atomic.Bool
		w.hooks.setAfterPut(func(name string) error {
			if name == w.name {
				written.Store(true)
			}
			return nil
		})
		w.hooks.setBeforeGet(func(_ context.Context, name string) error {
			if name == w.summaryName() && written.Load() && failed.CompareAndSwap(false, true) {
				return errors.New("no answer")
			}
			return nil
		})
		answer := g.CreateSealedAnswer(t.Context(), "owner", w.body)
		if answer.Err == nil || answer.Err.Status != http.StatusServiceUnavailable || !failed.Load() {
			t.Fatalf("the create is answered %d %s", answer.Status, errorJSON(t, answer.Err))
		}
		if lines := w.logged("batch.sealed_created"); len(lines) != 0 {
			t.Fatalf("a create that answers an error logs %q", lines)
		}
		g.waitAuctionWorkerIdle()
		if _, aj := w.loaded(t, w.service); aj.State != auctionStateRegistered || aj.LeaseOwner != "" {
			t.Fatalf("the record is %+v", aj)
		}
		w.requireOneOrder(t)
		if status, _ := w.create(t, g); status != http.StatusOK {
			t.Fatalf("sent again it is answered %d", status)
		}
		w.requireOneOrder(t)
	})
	t.Run("the answer to its write was lost", func(t *testing.T) {
		w, g := shortest(t)
		lost := false
		w.hooks.setAfterPut(func(name string) error {
			if name != w.name || lost {
				return nil
			}
			lost = true
			return errors.New("no answer")
		})
		if status, shown := w.create(t, g); status != http.StatusOK || shown.Status != StatusValidating || !lost {
			t.Fatalf("the create is answered %d %+v", status, shown)
		}
		g.waitAuctionWorkerIdle()
		if _, aj := w.loaded(t, w.service); aj.State != auctionStateRegistered || aj.LeaseOwner != "" {
			t.Fatalf("the record is %+v", aj)
		}
		w.requireOneOrder(t)
	})
}
