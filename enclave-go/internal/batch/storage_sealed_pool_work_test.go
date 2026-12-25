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
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// sealedPoolWork is a sealed Pool job with the gateways that work on it. They
// share the store, the keys, the book and the executor, and each has its own
// worker id. Their service clock reads ahead of the custody clock
// (sealedServiceAhead), so that a step that reads the one where it has to read
// the other is seen.
type sealedPoolWork struct {
	*sealedPoolFixture
	hooks        *finishHookStore
	signs        *signHookKeyring
	serviceClock *fakeServiceClock
	workers      []*Service
	// batch is the job as its client knows it.
	batch sealedfmt.Batch
	// book is the control plane's book when the test has one that keeps
	// account (openBook), and nil when the fakes answer for themselves.
	book *sealedPoolBook

	logMu sync.Mutex
	lines []string
}

func newSealedPoolWork(t *testing.T, change func(*auctionJob)) *sealedPoolWork {
	t.Helper()
	f := newSealedPoolFixture(t, change)
	w := &sealedPoolWork{
		sealedPoolFixture: f,
		hooks:             &finishHookStore{fakeTimedStore: f.store},
		signs:             &signHookKeyring{fakeSealedKeyring: f.sealed},
		serviceClock:      &fakeServiceClock{at: f.clocks.clocks().Custody().Add(sealedServiceAhead)},
	}
	w.batch = sealedfmt.Batch{ID: w.id, HeaderHash: [sealedfmt.HashSize]byte{0x33}, Header: sealedfmt.Header{
		Suite: sealedfmt.SuiteX25519, KeyID: strings.Repeat("0", 32), Endpoint: w.pool.Endpoint, Model: w.pool.Model,
		Count: int64(w.pool.RequestCounts.Total), Owner: w.pool.OwnerLookupHash,
		ResultSuite: sealedfmt.SuiteX25519, ResultKey: w.resultKey.PublicKey().Bytes(),
		Pool: &sealedfmt.PoolTerms{MaxPrice: "50%", FinishWithin: "3d", OnDeadline: "cancel", MinPrivacy: "confidential"},
	}}
	w.orders.registerFn = w.placed("new", nil)
	w.service = w.worker(t, "worker-a")
	// What the tests write themselves is sealed with this gateway's
	// permission, which wait renews.
	w.writer = &heldProtector{keys: &permittedKeys{keyring: w.keys, permissions: w.service.storage.marks.permissions}}
	return w
}

// createdSealedPool is the work on a job of three items that a gateway took from
// its client as a sealed create. That gateway is returned too. It reads the job
// for its owner, and no work is done there.
func createdSealedPool(t *testing.T) (*sealedPoolWork, *Service) {
	t.Helper()
	w := newSealedPoolWork(t, nil)
	front, err := New(Options{
		Store: w.hooks, Protector: noCloudProtector{t}, Keys: allowKeys{"owner": true}, Executor: &fakeOrdinaryExecutor{},
		Now: w.clocks.clocks().Custody, Logf: w.logf, SealedFanOutModel: noModelFansOut, SealedPoolCreate: sealedPoolCreateAccept,
		Auction: &AuctionOptions{Orders: w.orders, Grants: w.grants, Executor: w.executor, Route: trustedrouter.ConfidentialAuctionRoute},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := front.ConfigureHeldStorage(HeldRuntime{Keys: w.keys, Sealed: w.signs, Signer: w.signs, Clocks: w.clocks.clocks()}); err != nil {
		t.Fatal(err)
	}
	front.storage.marks.writeAll(t.Context())
	w.workers = append(w.workers, front)

	var requests [][]byte
	for _, item := range defaultSealedRunRequests() {
		request, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		requests = append(requests, request)
	}
	var body []byte
	body, w.batch, w.resultKey = makePoolSealedCreate(t, w.sealed, "/v1/chat/completions", sealedPoolTestModel, sealedPoolTestBlock, requests)
	if answer := front.CreateSealedAnswer(t.Context(), "owner", body); answer.Err != nil || answer.Status != http.StatusAccepted {
		t.Fatalf("the create = %d %s; logged %q", answer.Status, errorJSON(t, answer.Err), w.logged(""))
	}
	w.id, w.name, w.manifestName = w.batch.ID, auctionActiveJobName(w.batch.ID), auctionManifestObjectName(w.batch.ID)
	_, w.pool = w.loaded(t, w.service)
	w.held = w.pool.storage.job
	return w, front
}

// worker is another gateway over the same store.
func (w *sealedPoolWork) worker(t *testing.T, id string) *Service {
	t.Helper()
	return w.workerOn(t, id, w.hooks, true)
}

// workerOn is a gateway that reaches the store through store, with the Pool's
// clients or without them.
func (w *sealedPoolWork) workerOn(t *testing.T, id string, store ObjectStore, clients bool) *Service {
	t.Helper()
	var auction *AuctionOptions
	if clients {
		auction = &AuctionOptions{Orders: w.orders, Grants: w.grants, Executor: w.executor, Route: trustedrouter.ConfidentialAuctionRoute}
	}
	return w.workerWith(t, id, store, auction)
}

func (w *sealedPoolWork) workerWith(t *testing.T, id string, store ObjectStore, auction *AuctionOptions) *Service {
	t.Helper()
	opts := Options{
		Store: store, Protector: noCloudProtector{t}, Keys: keysNotAsked{t},
		Executor: &fakeOrdinaryExecutor{}, WorkerID: id, LeaseDuration: 2 * time.Minute, Now: w.serviceClock.now, Logf: w.logf,
		Auction: auction,
	}
	svc, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	untilDone := func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	svc.auctionSleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	svc.auctionLeaseWait, svc.auctionRenewWait = untilDone, untilDone
	if err := svc.ConfigureHeldStorage(HeldRuntime{Keys: w.keys, Sealed: w.signs, Signer: w.signs, Clocks: w.clocks.clocks()}); err != nil {
		t.Fatal(err)
	}
	svc.storage.marks.writeAll(t.Context())
	w.workers = append(w.workers, svc)
	return svc
}

// keysNotAsked is the check of a caller's key on a gateway where no work asks
// for one: a sealed Pool job goes on when its owner's key is disabled.
type keysNotAsked struct{ t *testing.T }

func (k keysNotAsked) ValidateKey(context.Context, string, string) error {
	k.t.Error("a worker asked for a key")
	return errors.New("no key")
}

func (k keysNotAsked) ValidateKeyInfo(ctx context.Context, bearer, route string) (*trustedrouter.KeyIdentity, error) {
	return nil, k.ValidateKey(ctx, bearer, route)
}

// frontWorker is a gateway that reaches the store through the Cloud Storage
// adapter and a front, with a hook in the adapter's wait for its token.
func (w *sealedPoolWork) frontWorker(t *testing.T, id string) (*Service, *storeFront, *frontTokens) {
	t.Helper()
	front, tokens := &storeFront{store: w.hooks}, &frontTokens{}
	return w.workerOn(t, id, NewGCSStoreForTest(storeFrontBucket, &http.Client{Transport: front}, tokens), true), front, tokens
}

// wait moves every clock by d and renews every gateway's permission.
func (w *sealedPoolWork) wait(t *testing.T, d time.Duration) {
	t.Helper()
	w.clocks.advance(d)
	w.serviceClock.advance(d)
	w.store.advance(d)
	for _, svc := range w.workers {
		svc.storage.marks.writeAll(t.Context())
	}
}

// waitTo is wait up to a time of the custody clock.
func (w *sealedPoolWork) waitTo(t *testing.T, at int64) {
	t.Helper()
	w.wait(t, time.Unix(at, 0).Sub(w.clocks.clocks().Custody()))
}

// waitWorking is wait while a gateway works on the job in ctx and looks for a
// marker of it, as its heartbeat does. The clocks go on by minutes in no time.
// Whatever else the gateway has begun would then take that long, so it is let
// end first, or come to where it waits.
func (w *sealedPoolWork) waitWorking(ctx context.Context, t *testing.T, d time.Duration) {
	t.Helper()
	waitForRest(t)
	for ; d > 0; d -= time.Minute {
		w.wait(t, min(d, time.Minute))
		if op := storageFrom(ctx); op != nil {
			if err := op.clear.lookUnder(t.Context(), op.checkLease); err != nil {
				t.Error(err)
			}
		}
	}
}

// waitUntil waits for what another goroutine of the test brings about.
func waitUntil(t *testing.T, came func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !came(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Error("waited for ten seconds")
			return
		}
	}
}

// waitForRest waits until every other goroutine waits: for another one, for a
// lock or for a time of the real clock.
func waitForRest(t *testing.T) {
	t.Helper()
	states := []string{"chan ", "select", "semacquire", "sync.", "sleep", "IO wait"}
	waitUntil(t, func() bool {
		for _, stack := range strings.Split(string(allStacks()), "\n\n")[1:] {
			_, state, _ := strings.Cut(stack, "[")
			waits := slices.ContainsFunc(states, func(s string) bool { return strings.HasPrefix(state, s) })
			// The one that hands on the process's signals waits in a system call.
			if !waits && !strings.Contains(stack, "os/signal.loop(") {
				return false
			}
		}
		return true
	})
}

// The times of the job, on the custody clock.
func (w *sealedPoolWork) registerBefore() int64 {
	return sealedPoolRegisterBefore(w.pool.CreatedAt, int64(w.pool.LifetimeSeconds))
}
func (w *sealedPoolWork) deadlineBound() int64 { return w.held.manifest.DeadlineBound }
func (w *sealedPoolWork) endBound() int64      { return *w.pool.EndBound }
func (w *sealedPoolWork) custody() int64       { return w.clocks.clocks().Custody().Unix() }

// placed is the book's answer to a registration, with the order's status and
// what change does to the answer.
func (w *sealedPoolWork) placed(status string, change func(*trustedrouter.AuctionOrderRegisterResult)) func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
	return func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		result := &trustedrouter.AuctionOrderRegisterResult{
			OrderID: req.OrderID, Status: status, WorkspaceID: "workspace-test",
			ExpiresAt:    time.Unix(w.pool.CreatedAt+int64(w.pool.LifetimeSeconds), 0).UTC().Format(time.RFC3339),
			CeilingPrice: 40, HoldMicrodollars: 1234,
		}
		if change != nil {
			change(result)
		}
		return result, nil
	}
}

// loaded is the job's record as svc loads it, with the stored object.
func (w *sealedPoolWork) loaded(t *testing.T, svc *Service) (StoredObject, auctionJob) {
	t.Helper()
	stored, err := w.store.Get(t.Context(), w.name)
	if err != nil {
		t.Fatal(err)
	}
	aj, err := svc.loadAuctionJob(t.Context(), stored, "")
	if err != nil {
		t.Fatal(err)
	}
	return stored, aj
}

// pass is one pass of svc over the job, from the record as it is stored.
func (w *sealedPoolWork) pass(t *testing.T, svc *Service) error {
	t.Helper()
	stored, aj := w.loaded(t, svc)
	return svc.passSealedPoolJob(t.Context(), stored, aj)
}

// lease has svc take the job, with the operation holding the lease in a
// context that the returned function ends.
func (w *sealedPoolWork) lease(t *testing.T, svc *Service) (*auctionJobLease, context.Context, context.CancelFunc) {
	t.Helper()
	stored, aj := w.loaded(t, svc)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	lease, ok, err := svc.claimAuctionJob(t.Context(), stored, aj)
	if err != nil || !ok {
		t.Fatalf("the claim: %v, %v", ok, err)
	}
	lease.holdOperation(ctx)
	return lease, ctx, cancel
}

// begin has svc take the job and returns the pass that it would make, and the
// context of its work, with nothing done yet.
func (w *sealedPoolWork) begin(t *testing.T, svc *Service) (*sealedPoolPass, context.Context) {
	t.Helper()
	lease, ctx, cancel := w.lease(t, svc)
	_, late := svc.sealedFinishWindow(lease.held)
	return &sealedPoolPass{service: svc, op: lease.held, lease: lease, endWork: cancel, stopHeartbeat: func() {}, late: late},
		storageContext(ctx, lease.held)
}

func (w *sealedPoolWork) logf(format string, args ...any) {
	w.logMu.Lock()
	defer w.logMu.Unlock()
	w.lines = append(w.lines, fmt.Sprintf(format, args...))
}

// logged returns the lines so far that begin with prefix.
func (w *sealedPoolWork) logged(prefix string) []string {
	w.logMu.Lock()
	defer w.logMu.Unlock()
	return slices.DeleteFunc(slices.Clone(w.lines), func(line string) bool { return !strings.HasPrefix(line, prefix) })
}

// puts are the names written so far.
func (w *sealedPoolWork) puts() []string {
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	return slices.Clone(w.store.puts)
}

// generation is the generation of the object with this name, 0 for none.
func (w *sealedPoolWork) generation(name string) int64 {
	object, _ := w.store.object(name)
	return object.generation
}

// keep has the gateway store an answer for each of the items under the grant
// that answers names for it, with fixed tokens, and name it in the record. The
// record's grants are then those given.
func (w *sealedPoolWork) keep(t *testing.T, answers map[int]string, grants ...auctionJobGrant) {
	t.Helper()
	lease, ctx, _ := w.lease(t, w.service)
	job, _ := lease.snapshot()
	states, _, err := w.service.loadSealedPoolStates(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	run := lease.nextRunName()
	for index, grantID := range answers {
		customID := fmt.Sprintf("item-%d", index)
		states[index], err = w.service.storeSealedPoolAnswer(ctx, lease.held, index, run, Result{
			ID: resultID(w.id, customID), CustomID: customID,
			Response: &ResultResponse{StatusCode: 200, RequestID: "req", Body: map[string]any{"answer": customID}},
			Usage:    Usage{PromptTokens: 100, CompletionTokens: 50},
		}, grantID, auctionCappedTokens{Input: 6, Cached: 4, Output: 5})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := lease.update(ctx, func(aj *auctionJob) {
		aj.KeptResults, aj.Grants = encodeAuctionKeptResults(states), grants
	}); err != nil {
		t.Fatal(err)
	}
	if err := lease.releaseAt(ctx, 0); err != nil {
		t.Fatal(err)
	}
}

// answerName is where the item's answer that the record names is stored.
func (w *sealedPoolWork) answerName(t *testing.T, index int) string {
	t.Helper()
	_, aj := w.loaded(t, w.service)
	runs, err := decodeAuctionKeptResults(aj.KeptResults, aj.RequestCounts.Total)
	if err != nil || runs[index] == "" {
		t.Fatalf("item %d has no kept answer: %v", index, err)
	}
	name, err := sealedfmt.AnswerName(w.id, int64(index), runs[index])
	if err != nil {
		t.Fatal(err)
	}
	return name
}

// remove deletes an object as the store's own rule would.
func (w *sealedPoolWork) remove(t *testing.T, name string) {
	t.Helper()
	if _, ok := w.store.object(name); !ok {
		t.Fatalf("%s is not there", name)
	}
	if err := w.store.Delete(t.Context(), name, 0); err != nil {
		t.Fatal(err)
	}
}

func (w *sealedPoolWork) summaryName() string {
	name, _ := sealedfmt.SummaryName(w.id)
	return name
}

// sealedPoolEnd is what a finished job has to say.
type sealedPoolEnd struct {
	status string
	// codes has the code of each item's error answer, and "" for an item that
	// has a response.
	codes                    []string
	prompt, completion, cost int64
	unresolved               []auctionJobGrant
}

func notRun(n int) []string { return slices.Repeat([]string{sealedNotRunCode}, n) }

// requireFinished checks the finished job as its client does, and then what
// the store holds of it: the finished record that says what the summary says,
// and no active record and no input any more.
func (w *sealedPoolWork) requireFinished(t *testing.T, want sealedPoolEnd) sealedfmt.Summary {
	t.Helper()
	object, ok := w.store.object(w.summaryName())
	if !ok {
		t.Fatalf("there is no summary; logged %q", w.logged(""))
	}
	summary, err := sealedfmt.ParseSummary(object.data)
	if err != nil {
		t.Fatal(err)
	}
	runs, err := sealedfmt.KeptRuns(summary.Kept, summary.Count)
	if err != nil {
		t.Fatal(err)
	}
	var answers [][]byte
	for index, run := range runs {
		name, err := sealedfmt.AnswerName(w.id, int64(index), run)
		if err != nil {
			t.Fatal(err)
		}
		stored, ok := w.store.object(name)
		if !ok {
			t.Fatalf("%s is not there", name)
		}
		answer, err := sealedfmt.ReturnedAnswer(stored.data)
		if err != nil {
			t.Fatal(err)
		}
		answers = append(answers, answer)
	}
	opened, err := sealedfmt.CheckFinished(object.data, answers, w.batch, heldTestEpoch, w.resultKey, w.sealed.signingPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	failed := 0
	for index, answer := range opened {
		var item struct {
			CustomID string          `json:"custom_id"`
			Response json.RawMessage `json:"response"`
			Error    *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(answer.Plaintext, &item); err != nil {
			t.Fatal(err)
		}
		code := ""
		if item.Error != nil {
			code = item.Error.Code
			failed++
			if item.Error.Message == "" {
				t.Errorf("item %d's error says nothing", index)
			}
		}
		if item.CustomID != fmt.Sprintf("item-%d", index) || code != want.codes[index] || (code == "") != (len(item.Response) > 4) {
			t.Fatalf("item %d = %s, want the code %q", index, answer.Plaintext, want.codes[index])
		}
	}
	if summary.Status != want.status || summary.Failed != int64(failed) || summary.Completed != int64(len(opened)-failed) ||
		summary.Usage != (sealedfmt.Usage{PromptTokens: want.prompt, CompletionTokens: want.completion, CostMicrodollars: want.cost}) ||
		summary.CreatedAt != w.pool.CreatedAt || summary.EndedAt != min(summary.FinalizedAt, w.endBound()) {
		t.Fatalf("the summary is %+v, want %+v", summary, want)
	}

	stored, err := w.store.Get(t.Context(), auctionTerminalJobName(w.id))
	if err != nil {
		t.Fatalf("the finished record: %v", err)
	}
	finished, err := w.service.loadAuctionJob(t.Context(), stored, "")
	if err != nil {
		t.Fatalf("the finished record does not load: %v", err)
	}
	if finished.Status != want.status || finished.publicBatch().Status != want.status || finished.FinalizedAt == nil || *finished.FinalizedAt != summary.FinalizedAt ||
		finished.RequestCounts != (RequestCounts{Total: len(opened), Completed: len(opened) - failed, Failed: failed}) ||
		finished.Usage == nil || int64(finished.Usage.PromptTokens) != want.prompt || int64(finished.Usage.CompletionTokens) != want.completion ||
		finished.Usage.Cost != float64(want.cost)/1e6 || finished.LeaseOwner != "" || finished.LeaseUntil != 0 || finished.NextAttemptAt != 0 || finished.Ending != nil {
		t.Fatalf("the finished record is %+v", finished)
	}
	kept := make([]sealedfmt.Kept, len(finished.KeptResults))
	for i, entry := range finished.KeptResults {
		kept[i] = sealedfmt.Kept{Run: entry.Run, Items: entry.Items}
	}
	if !reflect.DeepEqual(kept, summary.Kept) || len(finished.Grants) != len(want.unresolved) ||
		len(want.unresolved) > 0 && !reflect.DeepEqual(finished.Grants, want.unresolved) {
		t.Fatalf("the finished record names %+v and the grants %+v; want %+v and %+v", kept, finished.Grants, summary.Kept, want.unresolved)
	}
	for _, name := range []string{w.name, auctionInputObjectName(w.id)} {
		if _, ok := w.store.object(name); ok {
			t.Errorf("%s is still there", name)
		}
	}
	if _, ok := w.store.object(w.manifestName); !ok {
		t.Error("the manifest is gone")
	}
	return summary
}

// look has svc look at the job once, as its scan does or, when the book has a
// grant for it, the list of ready orders: with one pass if there is something
// to do. It reports whether the job has an active record.
func (w *sealedPoolWork) look(ctx context.Context, svc *Service) (there, passed bool) {
	if w.book != nil {
		w.book.match()
	}
	if _, ok := w.store.object(w.name); !ok {
		return false, false
	}
	stored, err := svc.store.Get(ctx, w.name)
	if err != nil {
		return true, false
	}
	aj, err := svc.loadAuctionJob(ctx, stored, "")
	if err != nil || !svc.sealedPoolJobDue(aj) && (w.book == nil || !w.book.offers()) {
		return true, false
	}
	svc.runSealedPoolJob(ctx, stored, aj)
	return true, true
}

// drive has svc look at the job again and again, with the scan's wait between
// two looks, until the job is finished, and returns how many passes it took.
func (w *sealedPoolWork) drive(t *testing.T, svc *Service) int {
	t.Helper()
	passes := 0
	for range 60 {
		there, passed := w.look(t.Context(), svc)
		if !there {
			return passes
		}
		if passed {
			passes++
		}
		w.wait(t, defaultAuctionScanInterval)
	}
	t.Fatalf("the job is not finished; logged %q", w.logged(""))
	return 0
}
