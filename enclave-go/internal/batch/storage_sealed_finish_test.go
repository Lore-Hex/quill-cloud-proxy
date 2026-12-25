package batch

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// errFinishStop is what the tests' hooks make the store answer where an
// instance stops: the write or the deletion did not happen.
var errFinishStop = errors.New("the instance stopped here")

// finishHookStore is the store of the held tests with a hook on deletions,
// which that store does not have. An error from the hook means that the
// deletion did not happen.
type finishHookStore struct {
	*fakeTimedStore
	hookMu       sync.Mutex
	beforeDelete func(name string) error
}

func (s *finishHookStore) Delete(ctx context.Context, name string, generation int64) error {
	s.hookMu.Lock()
	hook := s.beforeDelete
	s.hookMu.Unlock()
	if hook != nil {
		if err := hook(name); err != nil {
			return err
		}
	}
	return s.fakeTimedStore.Delete(ctx, name, generation)
}

// The hooks are set under the locks that the store reads them under, so
// that a run's goroutines see them as they are.
func (s *finishHookStore) setBeforeDelete(hook func(name string) error) {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	s.beforeDelete = hook
}

func (s *finishHookStore) setBeforePut(hook func(name string) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beforePut = hook
}

func (s *finishHookStore) setAfterPut(hook func(name string) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.afterPut = hook
}

func (s *finishHookStore) setBeforeGet(hook func(ctx context.Context, name string) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beforeGet = hook
}

func (s *finishHookStore) clearHooks() {
	s.setBeforeDelete(nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beforePut, s.afterPut, s.beforeGet = nil, nil, nil
}

// signHookKeyring is the fixture's sealed keyring with a hook that runs
// after each signature it makes, before the signed bytes are written.
type signHookKeyring struct {
	*fakeSealedKeyring
	mu        sync.Mutex
	afterSign func(message []byte)
}

func (k *signHookKeyring) Sign(epoch format3.EpochID, until HeldUntil, message []byte) ([]byte, error) {
	sig, err := k.fakeSealedKeyring.Sign(epoch, until, message)
	k.mu.Lock()
	hook := k.afterSign
	k.mu.Unlock()
	if err == nil && hook != nil {
		hook(message)
	}
	return sig, err
}

func (k *signHookKeyring) setAfterSign(hook func(message []byte)) {
	k.mu.Lock()
	k.afterSign = hook
	k.mu.Unlock()
}

// sealedServiceAhead is how far the workers' service clock reads ahead of the
// custody clock in the finisher's tests. The two clocks are apart, so that a
// step that reads the one where it has to read the other is seen: the window
// of the hard end and the summary's times are on the custody clock, a lease
// and the claim's view of the deadline on the service clock. No test places
// a claim in the 90 seconds before the deadline, where the claim would see
// the deadline 90 seconds early.
const sealedServiceAhead = 90 * time.Second

// fakeServiceClock is the workers' service clock (Options.Now) in the
// finisher's tests. It moves with the custody clock (passTo) unless a test
// steps it alone, and it can be set to step by itself after a number of
// reads, as a clock that is stepped between two reads of one worker.
type fakeServiceClock struct {
	mu sync.Mutex
	at time.Time
	// reads, when positive, is how many reads are left before the clock
	// moves by jump.
	reads int
	jump  time.Duration
}

func (c *fakeServiceClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := c.at
	if c.reads > 0 {
		c.reads--
		if c.reads == 0 {
			c.at = c.at.Add(c.jump)
		}
	}
	return at
}

func (c *fakeServiceClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

// stepAfterReads has the next reads reads answer as the clock is, and the
// clock move by d after the last of them.
func (c *fakeServiceClock) stepAfterReads(reads int, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads, c.jump = reads, d
}

// sealedFinishFixture is a sealed managed job made by the sealed create, with
// the run's fixture around it: worker services on one store, the held clocks
// and the workers' service clock apart from them, the held and the sealed
// keyrings, and an executor that records its calls. The job's items are
// item-0, item-1 and so on.
type sealedFinishFixture struct {
	*sealedRunFixture
	hooks        *finishHookStore
	signs        *signHookKeyring
	serviceClock *fakeServiceClock
	batch        sealedfmt.Batch
	body         []byte
	// created is the record the create wrote.
	created   job
	summaryAt string
	answerAt  []string
}

// newSealedFinishWorld makes the services, the keys and the create's body,
// and sends no create.
func newSealedFinishWorld(t *testing.T, count int) *sealedFinishFixture {
	t.Helper()
	clocks := newFakeClocks()
	store := newFakeTimedStore()
	f := &sealedFinishFixture{
		sealedRunFixture: &sealedRunFixture{
			store:       store,
			clocks:      clocks,
			keys:        newFakeKeyring(heldTestEpoch),
			sealed:      newFakeSealedKeyring(t, clocks.clocks().Custody().Unix()),
			executor:    &sealedRunExecutor{},
			resultSuite: sealedfmt.SuiteX25519,
		},
		hooks:        &finishHookStore{fakeTimedStore: store},
		serviceClock: &fakeServiceClock{at: clocks.clocks().Custody().Add(sealedServiceAhead)},
	}
	f.signs = &signHookKeyring{fakeSealedKeyring: f.sealed}
	f.service = f.newWorker(t, "batch_worker_sealed_1")
	requests := make([][]byte, count)
	for i := range requests {
		requests[i] = fmt.Appendf(nil, `{"custom_id":"item-%d","body":{"messages":[{"role":"user","content":"item %d"}]}}`, i, i)
	}
	var resultKey hpke.PrivateKey
	f.body, f.batch, resultKey = makeDefaultSealedCreate(t, f.sealed, requests)
	f.resultKey = resultKey
	f.id = f.batch.ID
	f.name = activeJobName(f.id)
	f.manifestName = manifestObjectName(f.id)
	f.summaryAt = summaryNameOf(t, f.id)
	for i := range count {
		f.answerAt = append(f.answerAt, answerNameOf(t, f.id, int64(i)))
	}
	return f
}

// newSealedFinishFixture is newSealedFinishWorld after the job's create.
func newSealedFinishFixture(t *testing.T, count int) *sealedFinishFixture {
	t.Helper()
	f := newSealedFinishWorld(t, count)
	f.create(t)
	clearStoreActivity(f.store)
	f.clearLogs()
	return f
}

// create sends the job's create as its client does, and keeps the record
// that the create wrote.
func (f *sealedFinishFixture) create(t *testing.T) {
	t.Helper()
	status, _, apiErr := f.service.CreateSealed(t.Context(), "owner", f.body)
	if apiErr != nil || status != http.StatusAccepted {
		t.Fatalf("the create: %d %#v", status, apiErr)
	}
	f.keepCreated(t)
}

func (f *sealedFinishFixture) keepCreated(t *testing.T) {
	t.Helper()
	stored, err := f.store.Get(t.Context(), f.name)
	if err != nil {
		t.Fatalf("the create's record: %v", err)
	}
	created, err := f.service.loadSealedJob(t.Context(), stored)
	if err != nil {
		t.Fatalf("the create's record does not load: %v", err)
	}
	if created.Status != StatusValidating || created.LeaseOwner != "" {
		t.Fatalf("the create's record is %+v", created)
	}
	f.created, f.managed, f.held = created, created, created.storage.job
}

// newWorker is a worker service on the fixture's store and clocks, with the
// fixture's service clock as its own, and its holder marks written once, so
// that it may use the epoch.
func (f *sealedFinishFixture) newWorker(t *testing.T, workerID string) *Service {
	t.Helper()
	return f.newWorkerOn(t, workerID, f.hooks, f.keys)
}

// newWorkerOn is newWorker with its own way to the fixture's store (store)
// and its own held keyring (keys), which stands in front of the fixture's
// held keys.
func (f *sealedFinishFixture) newWorkerOn(t *testing.T, workerID string, store ObjectStore, keys HeldKeyring) *Service {
	t.Helper()
	return f.newWorkerWith(t, workerID, store, keys, nil)
}

// newWorkerConfigured is newWorker whose held runtime configure changes
// first, when it is not nil.
func (f *sealedFinishFixture) newWorkerConfigured(t *testing.T, workerID string, configure func(*HeldRuntime)) *Service {
	t.Helper()
	return f.newWorkerWith(t, workerID, f.hooks, f.keys, configure)
}

// newWorkerWith is the worker of newWorkerOn whose held runtime configure
// changes first, when it is not nil.
func (f *sealedFinishFixture) newWorkerWith(t *testing.T, workerID string, store ObjectStore, keys HeldKeyring, configure func(*HeldRuntime)) *Service {
	t.Helper()
	svc, err := New(Options{
		Store:                 store,
		Protector:             noCloudProtector{t},
		Keys:                  allowKeys{"owner": true, "other": true},
		Executor:              f.executor,
		NativeAuthorizer:      failingNativeAuthorizer{t},
		NativeProviders:       []NativeProvider{failingNativeProvider{t}},
		NativeSubmitProviders: []string{"parasail"},
		WorkerID:              workerID,
		Concurrency:           1,
		LeaseDuration:         2 * time.Minute,
		Now:                   f.serviceClock.now,
		Logf:                  f.logf,
		SealedFanOutModel:     noModelFansOut,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	runtime := HeldRuntime{
		Keys:   keys,
		Sealed: f.signs,
		Signer: f.signs,
		Clocks: f.clocks.clocks(),
	}
	if configure != nil {
		configure(&runtime)
	}
	if err := svc.ConfigureHeldStorage(runtime); err != nil {
		t.Fatal(err)
	}
	svc.storage.marks.writeAll(t.Context())
	return svc
}

// end is the job's hard end, and deadline its deadline.
func (f *sealedFinishFixture) end() int64      { return f.held.endBound }
func (f *sealedFinishFixture) deadline() int64 { return f.created.ExpiresAt }
func (f *sealedFinishFixture) now() int64      { return f.clocks.clocks().Custody().Unix() }

// passTo moves the held clocks, the service clock and the store's on to the
// custody time at, and has the workers write their holder marks again, as
// their periodic task does, so that their permission stands.
func (f *sealedFinishFixture) passTo(t *testing.T, at int64, workers ...*Service) {
	t.Helper()
	d := time.Duration(at-f.now()) * time.Second
	if d < 0 {
		t.Fatalf("the clocks cannot go back to %d from %d", at, f.now())
	}
	f.clocks.advance(d)
	f.serviceClock.advance(d)
	f.store.advance(d)
	for _, w := range append([]*Service{f.service}, workers...) {
		w.storage.marks.writeAll(t.Context())
	}
}

// claim is a worker's claim of the sealed job (Service.claim), as the
// worker's loop makes it for the active record its listing found; a job
// without an active record is not listed, and no worker takes it. It
// returns the job, its operation, the generation of the claim's write and
// whether the job was claimed for processAndFinishSealed. Within the claim
// a finished status goes to finishSealedFound and a job past its deadline
// to expireSealed; another worker's live lease or a next attempt that has
// not come (attemptDue) leaves the job.
func (f *sealedFinishFixture) claim(t *testing.T, svc *Service) (job, *storageOperation, int64, bool, error) {
	t.Helper()
	if !f.has(f.name) {
		return job{}, nil, 0, false, nil
	}
	j, generation, claimed, err := svc.claim(t.Context(), f.name)
	return j, j.storage, generation, claimed, err
}

// work is one turn of a worker at the job: claim, then the sealed run with
// finishing for a job that it claimed.
func (f *sealedFinishFixture) work(t *testing.T, svc *Service) error {
	t.Helper()
	j, op, generation, claimed, err := f.claim(t, svc)
	if err != nil || !claimed {
		return err
	}
	return svc.processAndFinishSealed(t.Context(), j, op, generation)
}

// runItems runs every item with the sealed run (processSealed), which
// leaves the job at finalizing with an answer for every index, and does not
// finish it.
func (f *sealedFinishFixture) runItems(t *testing.T, svc *Service) {
	t.Helper()
	j, op, generation, claimed, err := f.claim(t, svc)
	if err != nil || !claimed {
		t.Fatalf("the claim before the run: %v %v", claimed, err)
	}
	if err := svc.processSealed(t.Context(), j, op, generation); err != nil {
		t.Fatalf("the run: %v", err)
	}
}

// storeAnswer stores a real answer for one item as the sealed run stores it,
// with the usage of the executor's own answer.
func (f *sealedFinishFixture) storeAnswer(t *testing.T, svc *Service, index int) {
	t.Helper()
	_, op, _ := f.openWorkerOp(t, svc)
	customID := fmt.Sprintf("item-%d", index)
	result := Result{
		ID:       resultID(f.id, customID),
		CustomID: customID,
		Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-sealed", Body: map[string]any{"id": "chatcmpl-sealed"}},
		Usage:    Usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15, CostMicrodollars: 1500, Cost: 0.0015},
	}
	if _, err := svc.storeSealedAnswer(t.Context(), op, index, result); err != nil {
		t.Fatalf("the answer of item %d: %v", index, err)
	}
}

// sign is the epoch's signature, as the instance makes it.
func (f *sealedFinishFixture) sign(message []byte) ([]byte, error) {
	return f.sealed.Sign(heldTestEpoch, lastingUntil, message)
}

func (f *sealedFinishFixture) signatures() int {
	_, _, _, signatures := f.sealed.counts()
	return signatures
}

// summaryOf is a summary of this job that says want.
func (f *sealedFinishFixture) summaryOf(want sealedFinishWant) sealedfmt.Summary {
	return sealedfmt.Summary{
		BatchID:     f.id,
		HeaderHash:  f.batch.HeaderHash,
		Epoch:       heldTestEpoch,
		Status:      want.status,
		Count:       f.batch.Header.Count,
		Completed:   want.completed,
		Failed:      want.failed,
		CreatedAt:   f.created.CreatedAt,
		FinalizedAt: want.finalizedAt,
		EndedAt:     want.endedAt,
		Usage:       want.usage,
	}
}

func (f *sealedFinishFixture) has(name string) bool {
	_, ok := f.store.object(name)
	return ok
}

func (f *sealedFinishFixture) data(t *testing.T, name string) ([]byte, int64) {
	t.Helper()
	object, ok := f.store.object(name)
	if !ok {
		t.Fatalf("%s is not stored", name)
	}
	return object.data, object.generation
}

// record reads the active record as it is stored.
func (f *sealedFinishFixture) record(t *testing.T) job {
	t.Helper()
	stored, err := f.store.Get(t.Context(), f.name)
	if err != nil {
		t.Fatalf("the active record: %v", err)
	}
	j, err := f.service.loadSealedJob(t.Context(), stored)
	if err != nil {
		t.Fatalf("the active record does not load: %v", err)
	}
	return j
}

// writes returns the names written and deleted since the store's activity
// was last cleared, with the generation each write was conditioned on.
func (f *sealedFinishFixture) writes() (puts []string, conditions []int64, deletes []string) {
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	return slices.Clone(f.store.puts), slices.Clone(f.store.conditions), slices.Clone(f.store.deletes)
}

func (f *sealedFinishFixture) linesWith(prefix string) []string {
	var lines []string
	for _, line := range f.logLines() {
		if strings.HasPrefix(line, prefix) {
			lines = append(lines, line)
		}
	}
	return lines
}

// requireOneFinalLine checks that batch.final was written once in all, with
// these words, and that batch.completed never was.
func (f *sealedFinishFixture) requireOneFinalLine(t *testing.T, status string, completed, failed int) {
	t.Helper()
	want := fmt.Sprintf("batch.final id=%q status=%s completed=%d failed=%d", f.id, status, completed, failed)
	if lines := f.linesWith("batch.final "); len(lines) != 1 || lines[0] != want {
		t.Fatalf("batch.final lines %q, want one %q", lines, want)
	}
	if lines := f.linesWith("batch.completed "); len(lines) != 0 {
		t.Fatalf("a sealed job wrote %q", lines)
	}
}

// sealedFinishWant is what the summary of a finished job says.
type sealedFinishWant struct {
	status            string
	completed, failed int64
	usage             sealedfmt.Usage
	finalizedAt       int64
	endedAt           int64
}

// requireFinished checks the stored state of a finished job: the summary is
// the job's and says want, and its signature is the epoch's; the finished
// record is the create's record with the summary's status, times, counts
// and usage; the input and the active record are gone; the manifest and one
// answer for every index stay, and nothing else does; and a read with the two
// headers serves the stored summary and every answer, which the client's
// checks accept. It returns the opened answers in index order.
func (f *sealedFinishFixture) requireFinished(t *testing.T, want sealedFinishWant) []sealedfmt.OpenedAnswer {
	t.Helper()
	ctx := t.Context()
	stored, err := f.store.Get(ctx, f.summaryAt)
	if err != nil {
		t.Fatalf("the summary: %v", err)
	}
	if err := sealedfmt.VerifySummary(f.sealed.signingPublicKey(), stored.Data, f.id); err != nil {
		t.Fatalf("the summary's signature: %v", err)
	}
	summary, err := sealedfmt.ParseSummary(stored.Data)
	if err != nil {
		t.Fatal(err)
	}
	wantSummary := f.summaryOf(want)
	wantSummary.Sig = summary.Sig
	if !reflect.DeepEqual(summary, wantSummary) {
		t.Fatalf("the summary is\n%+v\nwant\n%+v", summary, wantSummary)
	}

	finishedStored, err := f.store.Get(ctx, terminalJobName(f.id))
	if err != nil {
		t.Fatalf("the finished record: %v", err)
	}
	finished, err := f.service.loadSealedJob(ctx, finishedStored)
	if err != nil {
		t.Fatalf("the finished record does not load: %v", err)
	}
	wantRecord := f.created
	wantRecord.Status = want.status
	finalizedAt := want.finalizedAt
	wantRecord.FinalizedAt = &finalizedAt
	wantRecord.EndedAt = want.endedAt
	wantRecord.RequestCounts = RequestCounts{Total: int(summary.Count), Completed: int(want.completed), Failed: int(want.failed)}
	wantRecord.Usage = &Usage{
		PromptTokens:     int(want.usage.PromptTokens),
		CompletionTokens: int(want.usage.CompletionTokens),
		TotalTokens:      int(want.usage.PromptTokens + want.usage.CompletionTokens),
		Cost:             float64(want.usage.CostMicrodollars) / 1_000_000,
		IsBYOK:           want.usage.IsBYOK,
	}
	gotJSON, err := json.Marshal(finished)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, err := json.Marshal(wantRecord)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("the finished record is\n%s\nwant\n%s", gotJSON, wantJSON)
	}

	wantNames := append([]string{f.manifestName, f.summaryAt, terminalJobName(f.id)}, f.answerAt...)
	slices.Sort(wantNames)
	if names := nonHolderStoreNames(f.store); !slices.Equal(names, wantNames) {
		t.Fatalf("the store holds\n%q\nwant\n%q", names, wantNames)
	}

	header, enc := f.batch.ReadHeaders()
	read, apiErr := f.service.prepareSealedRead(ctx, trustedrouter.LookupHash("owner"), SealedReadHeaders{Header: header, Enc: enc, Sent: true}, f.id)
	if apiErr != nil || read == nil {
		t.Fatalf("the finished read: %v %v", read, apiErr)
	}
	whole, err := readSealedWhole(t, read)
	if err != nil {
		t.Fatalf("the finished read: %v", err)
	}
	readSummary, answers, err := sealedfmt.ReadResponseParts(whole)
	if err != nil || !bytes.Equal(readSummary, stored.Data) {
		t.Fatalf("the read's summary is not the stored one: %v", err)
	}
	opened, err := sealedfmt.CheckFinished(readSummary, answers, f.batch, heldTestEpoch, f.resultKey, f.sealed.signingPublicKey())
	if err != nil {
		t.Fatalf("the client's checks refuse the finished job: %v", err)
	}
	return opened
}

// openedResult decodes an opened answer.
func openedResult(t *testing.T, opened sealedfmt.OpenedAnswer) Result {
	t.Helper()
	var result Result
	if err := json.Unmarshal(opened.Plaintext, &result); err != nil {
		t.Fatalf("answer %d: %v", opened.Index, err)
	}
	return result
}

// notRunErrorOfTheVectors is the error member of the answer of an item that
// did not run, as testdata/sealed-batches/answers.json writes it.
func notRunErrorOfTheVectors(t *testing.T) any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "sealed-batches", "answers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Answers []struct {
				Plaintext string `json:"plaintext"`
			} `json:"answers"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, c := range vectors.Cases {
		for _, a := range c.Answers {
			var answer struct {
				Error map[string]any `json:"error"`
			}
			if json.Unmarshal([]byte(a.Plaintext), &answer) == nil && answer.Error["code"] == sealedNotRunCode {
				return any(answer.Error)
			}
		}
	}
	t.Fatal("the vectors have no answer of an item that did not run")
	return nil
}

// markerFor is the job's lost marker, as an instance that gave the job up
// writes it.
func (f *sealedFinishFixture) markerFor(t *testing.T) []byte {
	t.Helper()
	marker := format3.Marker{BatchID: f.id, Epoch: heldTestEpoch, Owner: trustedrouter.LookupHash("owner"), Phase: format3.PhaseMarked, At: f.now()}
	data, err := marker.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// executorFailing answers every item with this usage, but those whose
// index it names, which fail with a provider's error that carries none.
func executorFailing(indexes ...int) func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
	return func(_ context.Context, _, _ string, _ []byte, key string) (int, string, []byte, error) {
		for _, index := range indexes {
			if strings.HasSuffix(key, fmt.Sprintf(":%d", index)) {
				return http.StatusInternalServerError, "req-failed", []byte(`{"error":{"message":"provider error","type":"server_error","code":"upstream_failed"}}`), nil
			}
		}
		return http.StatusOK, "req-" + key, []byte(`{"id":"cmpl","usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1500}}`), nil
	}
}

// A worker that runs every item before the deadline finishes the job under
// its own lease and heartbeat: the summary of the answers that count, the
// finished record made from it, the input removed and the active record
// last. Each item runs once; batch.final is written once, by the writer of
// the summary, and batch.completed never.
func TestSealedFinishAfterTheRun(t *testing.T) {
	f := newSealedFinishFixture(t, 3)
	f.executor.fn = executorFailing(2)
	if err := f.work(t, f.service); err != nil {
		t.Fatalf("the worker: %v", err)
	}
	now := f.now()
	opened := f.requireFinished(t, sealedFinishWant{
		status: sealedfmt.StatusCompleted, completed: 2, failed: 1,
		usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
		finalizedAt: now, endedAt: now,
	})
	calls := f.executor.snapshotCalls()
	ran := map[int64]int{}
	for _, call := range calls {
		ran[call.sealedIndex]++
	}
	if len(calls) != 3 || ran[0] != 1 || ran[1] != 1 || ran[2] != 1 {
		t.Fatalf("the items ran %v times", ran)
	}
	for i, answer := range opened {
		result := openedResult(t, answer)
		if result.CustomID != fmt.Sprintf("item-%d", i) || (i == 2) != (result.Error != nil) || (i == 2) != (result.Response == nil) {
			t.Fatalf("answer %d is %+v", i, result)
		}
	}
	f.requireOneFinalLine(t, sealedfmt.StatusCompleted, 2, 1)
	if lines := f.linesWith("batch.sealed_run_failed "); len(lines) != 0 {
		t.Fatalf("the run failed: %q", lines)
	}
}

// After the hard end every index gets an answer that counts: an item that
// never ran gets the error answer batch_item_not_run, sealed and signed as
// every answer is, with the error member of the answer vectors; an answer
// that lands at an item's name first is the item's, and the finisher counts
// the item by its state and writes nothing over it.
func TestSealedFinishGivesEveryIndexAnAnswerThatCounts(t *testing.T) {
	f := newSealedFinishFixture(t, 3)
	f.storeAnswer(t, f.service, 0)
	// Item 2's real answer, to land while the finisher writes its error
	// answers.
	f.storeAnswer(t, f.service, 2)
	realAnswer, _ := f.data(t, f.answerAt[2])
	if err := f.store.Delete(t.Context(), f.answerAt[2], 0); err != nil {
		t.Fatal(err)
	}
	f.passTo(t, f.end()+sealedFinishGraceSeconds)
	clearStoreActivity(f.store)
	var landed atomic.Bool
	f.hooks.setBeforePut(func(name string) error {
		if name == f.answerAt[2] && landed.CompareAndSwap(false, true) {
			putUnseen(f.store, f.answerAt[2], realAnswer)
		}
		return nil
	})
	if err := f.work(t, f.service); err != nil {
		t.Fatalf("the worker: %v", err)
	}
	f.hooks.clearHooks()
	if !landed.Load() {
		t.Fatal("the finisher did not write item 2's error answer")
	}
	opened := f.requireFinished(t, sealedFinishWant{
		status: sealedfmt.StatusExpired, completed: 2, failed: 1,
		usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
		finalizedAt: f.now(), endedAt: f.end(),
	})

	notRun := Result{
		ID:       resultID(f.id, "item-1"),
		CustomID: "item-1",
		Error:    map[string]any{"code": "batch_item_not_run", "message": "The item did not run before the job's hard end."},
	}
	wantPlain, err := json.Marshal(notRun)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened[1].Plaintext, wantPlain) {
		t.Fatalf("the answer of the item that did not run is\n%s\nwant\n%s", opened[1].Plaintext, wantPlain)
	}
	var member struct {
		Error any `json:"error"`
	}
	if err := json.Unmarshal(opened[1].Plaintext, &member); err != nil || !reflect.DeepEqual(member.Error, notRunErrorOfTheVectors(t)) {
		t.Fatalf("the error member %v is not the vectors' (%v)", member.Error, err)
	}
	if result := openedResult(t, opened[2]); result.Response == nil || result.Error != nil {
		t.Fatalf("item 2's answer is not its real one: %+v", result)
	}
	if stored, _ := f.data(t, f.answerAt[2]); !bytes.Equal(stored, realAnswer) {
		t.Fatal("the answer that landed first was written over")
	}
	puts, conditions, _ := f.writes()
	for i, name := range puts {
		if slices.Contains(f.answerAt, name) && conditions[i] != 0 {
			t.Fatalf("an answer was written at generation %d", conditions[i])
		}
	}
	f.requireOneFinalLine(t, sealedfmt.StatusExpired, 2, 1)
}

// What counts for an item is what its stored answer says, for whoever
// finishes the job. An item had run, its answer was lost from the store, and
// an object with the state of that run stands where an ordinary job keeps an
// item's state. The finisher answers the item with batch_item_not_run and
// counts that answer, and so does a worker that takes the job over after the
// finisher stopped before its summary: the object is not read by either.
func TestSealedFinishCountsWhatTheStoredAnswersSay(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		t.Run(fmt.Sprintf("taken over %v", stopped), func(t *testing.T) {
			f := newSealedFinishFixture(t, 1)
			f.storeAnswer(t, f.service, 0)
			ran, _ := f.data(t, f.answerAt[0])
			_, artifact, err := sealedfmt.ParseStoredAnswer(ran)
			if err != nil {
				t.Fatal(err)
			}
			state, err := artifact.Encode()
			if err != nil {
				t.Fatal(err)
			}
			stray := itemStateName(f.id, 0)
			putUnseen(f.store, stray, state)
			if err := f.store.Delete(t.Context(), f.answerAt[0], 0); err != nil {
				t.Fatal(err)
			}
			f.passTo(t, f.end()+sealedFinishGraceSeconds)
			clearStoreActivity(f.store)
			worker := f.service
			if stopped {
				f.hooks.setBeforePut(func(name string) error {
					if name == f.summaryAt {
						return errFinishStop
					}
					return nil
				})
				if err := f.work(t, worker); !errors.Is(err, errFinishStop) {
					t.Fatalf("the worker did not stop at its summary: %v", err)
				}
				f.hooks.clearHooks()
				if !f.has(f.answerAt[0]) {
					t.Fatal("the item got no error answer before the stop")
				}
				worker = f.newWorker(t, "batch_worker_sealed_2")
				f.passTo(t, f.now()+int64((2*time.Minute+time.Second)/time.Second), worker)
			}
			if err := f.work(t, worker); err != nil {
				t.Fatalf("the worker: %v", err)
			}
			if slices.Contains(storeGets(f.store), stray) || !f.has(stray) {
				t.Fatal("the object at the ordinary state's name was read or deleted")
			}
			if err := f.store.Delete(t.Context(), stray, 0); err != nil {
				t.Fatal(err)
			}
			f.requireFinished(t, sealedFinishWant{
				status: sealedfmt.StatusExpired, failed: 1, finalizedAt: f.now(), endedAt: f.end(),
			})
			f.requireOneFinalLine(t, sealedfmt.StatusExpired, 0, 1)
		})
	}
}

// A stop after any step leaves the active record, and the next worker takes
// the job up from it and ends with the same stored state: in time from the
// run's answers, and after the hard end with error answers. No answer
// stored before the stop is replaced, and batch.final is written once.
func TestSealedFinishStopAfterEachStepIsTakenUp(t *testing.T) {
	type stop struct {
		name string
		late bool
		// at is the object whose write (put) or deletion fails; nil for no
		// stop.
		at  func(f *sealedFinishFixture) string
		put bool
		// summarized: the summary was written before the stop.
		summarized bool
	}
	answer := func(index int) func(*sealedFinishFixture) string {
		return func(f *sealedFinishFixture) string { return f.answerAt[index] }
	}
	summary := func(f *sealedFinishFixture) string { return f.summaryAt }
	finished := func(f *sealedFinishFixture) string { return terminalJobName(f.id) }
	input := func(f *sealedFinishFixture) string { return inputObjectName(f.id) }
	active := func(f *sealedFinishFixture) string { return f.name }
	stops := []stop{
		{name: "during step 1, after the record says expired", late: true, at: answer(1), put: true},
		{name: "during step 1, after one error answer", late: true, at: answer(2), put: true},
		{name: "after step 1", late: true, at: summary, put: true},
		{name: "after step 1, in time", at: summary, put: true},
	}
	for _, late := range []bool{false, true} {
		when := ", in time"
		if late {
			when = ""
		}
		stops = append(stops,
			stop{name: "after step 2" + when, late: late, at: finished, put: true, summarized: true},
			stop{name: "after step 3" + when, late: late, at: input, summarized: true},
			stop{name: "after step 4" + when, late: late, at: active, summarized: true},
			stop{name: "after step 5" + when, late: late, summarized: true},
		)
	}
	for _, s := range stops {
		t.Run(s.name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 3)
			want := sealedFinishWant{
				status: sealedfmt.StatusCompleted, completed: 3,
				usage: sealedfmt.Usage{PromptTokens: 30, CompletionTokens: 15, CostMicrodollars: 4500},
			}
			if s.late {
				f.storeAnswer(t, f.service, 0)
				f.passTo(t, f.end()+sealedFinishGraceSeconds)
				want = sealedFinishWant{
					status: sealedfmt.StatusExpired, completed: 1, failed: 2,
					usage:   sealedfmt.Usage{PromptTokens: 10, CompletionTokens: 5, CostMicrodollars: 1500},
					endedAt: f.end(),
				}
			}
			first := f.now()
			if s.at != nil {
				name := s.at(f)
				var once atomic.Bool
				fail := func(n string) error {
					if n == name && once.CompareAndSwap(false, true) {
						return errFinishStop
					}
					return nil
				}
				if s.put {
					f.hooks.setBeforePut(fail)
				} else {
					f.hooks.setBeforeDelete(fail)
				}
			}
			err := f.work(t, f.service)
			f.hooks.clearHooks()
			if s.at == nil && err != nil {
				t.Fatalf("the worker: %v", err)
			}
			if s.at != nil {
				if !errors.Is(err, errFinishStop) {
					t.Fatalf("the worker did not stop: %v", err)
				}
				if !f.has(f.name) {
					t.Fatal("a stop before step 5 removed the active record")
				}
				if f.has(f.summaryAt) != s.summarized {
					t.Fatalf("the summary is there: %v, want %v", f.has(f.summaryAt), s.summarized)
				}
			}
			before := map[string][]byte{}
			for _, name := range f.answerAt {
				if object, ok := f.store.object(name); ok {
					before[name] = object.data
				}
			}

			next := f.newWorker(t, "batch_worker_sealed_2")
			f.passTo(t, f.now()+int64((2*time.Minute+time.Second)/time.Second), next)
			if err := f.work(t, next); err != nil {
				t.Fatalf("the next worker: %v", err)
			}
			want.finalizedAt = f.now()
			if s.summarized {
				want.finalizedAt = first
			}
			if !s.late {
				want.endedAt = want.finalizedAt
			}
			f.requireFinished(t, want)
			for name, data := range before {
				if after, _ := f.data(t, name); !bytes.Equal(after, data) {
					t.Fatalf("%s was replaced", name)
				}
			}
			if lines := f.linesWith("batch.final "); len(lines) != 1 {
				t.Fatalf("batch.final lines %q", lines)
			}
			if runs := len(f.executor.snapshotCalls()); (s.late && runs != 0) || (!s.late && runs != 3) {
				t.Fatalf("the items ran %d times", runs)
			}
		})
	}
}

// Something at the summary's name that is not this job's summary finishes
// nothing and deletes nothing, also when the worker's own summary cannot be
// written over it; the worker replaces it at its generation with the
// summary it makes, and the job is finished from that.
func TestSealedFinishReplacesWhatIsNotTheJobsSummary(t *testing.T) {
	cases := []struct {
		name string
		make func(t *testing.T, f *sealedFinishFixture, s sealedfmt.Summary) []byte
	}{
		{"bytes that are not a summary", func(*testing.T, *sealedFinishFixture, sealedfmt.Summary) []byte {
			return []byte(`{"v":1}`)
		}},
		{"a summary of another batch", func(t *testing.T, f *sealedFinishFixture, s sealedfmt.Summary) []byte {
			s.BatchID = heldTestID
			return mustSummary(t, s, f.sign)
		}},
		{"a summary of another header", func(t *testing.T, f *sealedFinishFixture, s sealedfmt.Summary) []byte {
			s.HeaderHash[0] ^= 1
			return mustSummary(t, s, f.sign)
		}},
		{"a summary of another count", func(t *testing.T, f *sealedFinishFixture, s sealedfmt.Summary) []byte {
			s.Count++
			return mustSummary(t, s, f.sign)
		}},
		{"a summary of another epoch", func(t *testing.T, f *sealedFinishFixture, s sealedfmt.Summary) []byte {
			s.Epoch[0] ^= 1
			return mustSummary(t, s, f.sign)
		}},
		{"a summary signed by another key", func(t *testing.T, _ *sealedFinishFixture, s sealedfmt.Summary) []byte {
			_, other, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			return mustSummary(t, s, func(message []byte) ([]byte, error) { return ed25519.Sign(other, message), nil })
		}},
		{"a summary changed after it was signed", func(t *testing.T, f *sealedFinishFixture, s sealedfmt.Summary) []byte {
			parsed, err := sealedfmt.ParseSummary(mustSummary(t, s, f.sign))
			if err != nil {
				t.Fatal(err)
			}
			parsed.Completed, parsed.Failed = parsed.Completed-1, parsed.Failed+1
			changed, err := parsed.Encode()
			if err != nil {
				t.Fatal(err)
			}
			return changed
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			f.runItems(t, f.service)
			now := f.now()
			want := sealedFinishWant{
				status: sealedfmt.StatusCompleted, completed: 2,
				usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
				finalizedAt: now, endedAt: now,
			}
			planted := c.make(t, f, f.summaryOf(want))
			generation := putUnseen(f.store, f.summaryAt, planted)
			clearStoreActivity(f.store)

			var once atomic.Bool
			f.hooks.setBeforePut(func(name string) error {
				if name == f.summaryAt && once.CompareAndSwap(false, true) {
					return errFinishStop
				}
				return nil
			})
			if err := f.work(t, f.service); !errors.Is(err, errFinishStop) {
				t.Fatalf("the worker did not stop at its summary: %v", err)
			}
			f.hooks.clearHooks()
			if data, at := f.data(t, f.summaryAt); at != generation || !bytes.Equal(data, planted) {
				t.Fatal("the object at the summary's name changed")
			}
			if _, _, deletes := f.writes(); len(deletes) != 0 || f.has(terminalJobName(f.id)) {
				t.Fatalf("the object finished the job: deletions %q", deletes)
			}
			for _, name := range append([]string{inputObjectName(f.id), f.name}, f.answerAt...) {
				if !f.has(name) {
					t.Fatalf("%s was deleted", name)
				}
			}

			clearStoreActivity(f.store)
			if err := f.work(t, f.service); err != nil {
				t.Fatalf("the worker: %v", err)
			}
			puts, conditions, _ := f.writes()
			index := slices.Index(puts, f.summaryAt)
			if index < 0 || conditions[index] != generation {
				t.Fatalf("the summary was written at %v, want at the generation %d", conditions, generation)
			}
			f.requireFinished(t, want)
			f.requireOneFinalLine(t, sealedfmt.StatusCompleted, 2, 0)
		})
	}
}

func mustSummary(t *testing.T, s sealedfmt.Summary, sign sealedfmt.SignFunc) []byte {
	t.Helper()
	data, err := sealedfmt.MakeSummary(s, sign)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Two finishers of one job: the one whose create-only write of the summary
// is refused reads the summary that is there and checks it, and a worker
// that still holds the job completes steps 3 to 5 from it. Only one summary
// is ever stored, both workers accept the one finished record, it is made
// from the stored summary and not from what the second worker counted, and
// only the writer of the summary writes batch.final. The first worker's
// lease has run out by then: it stops at the check of the stored summary,
// before it signs, and writes nothing more.
func TestSealedFinishTwoFinishers(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	first := f.service
	second := f.newWorker(t, "batch_worker_sealed_2")
	f.runItems(t, first)
	clearStoreActivity(f.store)

	atWrite, release := make(chan struct{}), make(chan struct{})
	var once atomic.Bool
	var summaryMu sync.Mutex
	var summaryPuts []int64
	f.hooks.setBeforePut(func(name string) error {
		if name != f.summaryAt {
			return nil
		}
		f.store.mu.Lock()
		condition := f.store.conditions[len(f.store.conditions)-1]
		f.store.mu.Unlock()
		summaryMu.Lock()
		summaryPuts = append(summaryPuts, condition)
		summaryMu.Unlock()
		if once.CompareAndSwap(false, true) {
			close(atWrite)
			<-release
		}
		return nil
	})
	done := make(chan error, 1)
	go func() { done <- f.work(t, first) }()
	<-atWrite
	firstAt := f.now()

	// The first worker's lease has run out on the service clock while it
	// waits for its write; the second takes the job and finishes it, at a
	// later custody time, so that the two summaries differ. The first
	// worker's look for the job's marker is still within its 90 seconds.
	f.serviceClock.advance(2*time.Minute + time.Second)
	f.clocks.advanceCustody(2*time.Minute + time.Second)
	if err := f.work(t, second); err != nil {
		t.Fatalf("the second worker: %v", err)
	}
	secondAt := f.now()
	_, finishedAt := f.data(t, terminalJobName(f.id))
	signatures := f.signatures()
	clearStoreActivity(f.store)
	close(release)
	if err := <-done; !errors.Is(err, errLeaseLost) {
		t.Fatalf("the first worker: %v, want the lease lost", err)
	}
	if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 || f.signatures() != signatures {
		t.Fatalf("the first worker went on without its lease: wrote %q, deleted %q", puts, deletes)
	}
	f.hooks.clearHooks()
	if secondAt == firstAt {
		t.Fatal("the two summaries would be the same")
	}

	f.requireFinished(t, sealedFinishWant{
		status: sealedfmt.StatusCompleted, completed: 2,
		usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
		finalizedAt: secondAt, endedAt: secondAt,
	})
	if _, at := f.data(t, terminalJobName(f.id)); at != finishedAt {
		t.Fatal("the first worker wrote the finished record again")
	}
	stored, err := f.store.Get(t.Context(), terminalJobName(f.id))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []*Service{first, second} {
		if _, err := w.loadSealedJob(t.Context(), stored); err != nil {
			t.Fatalf("%s does not accept the finished record: %v", w.workerID, err)
		}
	}
	if summaryWrites := len(summaryPuts); summaryWrites != 2 || summaryPuts[0] != 0 || summaryPuts[1] != 0 {
		t.Fatalf("writes of the summary at the generations %v, want one of each worker, both create-only", summaryPuts)
	}
	f.requireOneFinalLine(t, sealedfmt.StatusCompleted, 2, 0)
}

// A worker whose rewrite of the record is refused has lost the job: it
// writes no error answer and no summary, and signs nothing.
func TestSealedFinishWorkerThatLostTheRecordWritesNoSummary(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("late=%v", late), func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			if late {
				f.passTo(t, f.end()+sealedFinishGraceSeconds)
			} else {
				f.runItems(t, f.service)
			}
			clearStoreActivity(f.store)
			signatures := f.signatures()
			// Another worker's write of the record lands right after this
			// worker's claim.
			var once atomic.Bool
			f.hooks.setAfterPut(func(name string) error {
				if name == f.name && once.CompareAndSwap(false, true) {
					data, _ := f.data(t, f.name)
					putUnseen(f.store, f.name, data)
				}
				return nil
			})
			if err := f.work(t, f.service); !errors.Is(err, errLeaseLost) {
				t.Fatalf("the worker: %v, want the lease lost", err)
			}
			f.hooks.clearHooks()
			if f.has(f.summaryAt) || f.signatures() != signatures {
				t.Fatal("a worker that lost the job wrote or signed a summary")
			}
			if late && (f.has(f.answerAt[0]) || f.has(f.answerAt[1])) {
				t.Fatal("a worker that lost the job wrote an error answer")
			}
			if f.record(t).Status == StatusExpired {
				t.Fatal("a worker that lost the job wrote the record")
			}
		})
	}

	// A worker whose lease has run out when the summary would be written has
	// lost the job as well: another worker may hold it.
	t.Run("the lease ran out before the summary", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		f.runItems(t, f.service)
		clearStoreActivity(f.store)
		signatures := f.signatures()
		// The second look for the summary is finishing's, after the run's
		// own look and its run of nothing.
		var looks atomic.Int32
		f.hooks.setBeforeGet(func(_ context.Context, name string) error {
			if name == f.summaryAt && looks.Add(1) == 2 {
				f.serviceClock.advance(2*time.Minute + time.Second)
			}
			return nil
		})
		if err := f.work(t, f.service); !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		f.hooks.clearHooks()
		if looks.Load() != 2 {
			t.Fatalf("%d looks for the summary, want 2", looks.Load())
		}
		if f.has(f.summaryAt) || f.signatures() != signatures {
			t.Fatal("a worker whose lease ran out wrote or signed a summary")
		}
	})
}

// A worker that finds the job's record with a finished status under another
// worker's live lease leaves the job: that worker is finishing it. Once the
// lease has run out, the worker writes its own lease into the record before
// it does anything else, and leaves the job when that write is refused;
// otherwise it takes the job over and finishes it.
func TestSealedFinishLeavesAJobAnotherWorkerHolds(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	f.passTo(t, f.end()+sealedFinishGraceSeconds)
	var once atomic.Bool
	f.hooks.setBeforePut(func(name string) error {
		if name == f.answerAt[0] && once.CompareAndSwap(false, true) {
			return errFinishStop
		}
		return nil
	})
	if err := f.work(t, f.service); !errors.Is(err, errFinishStop) {
		t.Fatalf("the first worker: %v", err)
	}
	f.hooks.clearHooks()
	if status := f.record(t).Status; status != StatusExpired {
		t.Fatalf("the record says %s", status)
	}

	second := f.newWorker(t, "batch_worker_sealed_2")
	clearStoreActivity(f.store)
	signatures := f.signatures()
	if err := f.work(t, second); err != nil {
		t.Fatalf("the second worker: %v", err)
	}
	if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 || f.signatures() != signatures {
		t.Fatalf("the second worker took a job that another worker holds: wrote %q, deleted %q", puts, deletes)
	}

	// Once the lease has run out, another worker's write of the record that
	// lands first refuses this worker's write of its lease: it leaves the
	// job as well.
	f.passTo(t, f.now()+int64((2*time.Minute+time.Second)/time.Second), second)
	clearStoreActivity(f.store)
	var first atomic.Bool
	f.hooks.setBeforePut(func(name string) error {
		if name == f.name && first.CompareAndSwap(false, true) {
			data, _ := f.data(t, f.name)
			putUnseen(f.store, f.name, data)
		}
		return nil
	})
	if err := f.work(t, second); err != nil {
		t.Fatalf("the second worker: %v", err)
	}
	f.hooks.clearHooks()
	if puts, _, deletes := f.writes(); len(puts) != 1 || len(deletes) != 0 || f.signatures() != signatures {
		t.Fatalf("the second worker went on after its lease was refused: wrote %q, deleted %q", puts, deletes)
	}

	if err := f.work(t, second); err != nil {
		t.Fatalf("the second worker after the lease: %v", err)
	}
	f.requireFinished(t, sealedFinishWant{status: sealedfmt.StatusExpired, failed: 2, finalizedAt: f.now(), endedAt: f.end()})
	f.requireOneFinalLine(t, sealedfmt.StatusExpired, 0, 2)
}

// A finished name that holds a record of another schema is passed over: the
// finisher stops at step 3 and leaves that record, the input, the state
// objects and the active record as they are, also when it comes back with
// the summary written.
func TestSealedFinishPassesOverAFinishedRecordOfAnotherSchema(t *testing.T) {
	for _, schema := range []int64{format3.RecordSchema, unknownSchema} {
		t.Run(fmt.Sprintf("schema %d", schema), func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			f.runItems(t, f.service)
			active, _ := f.data(t, f.name)
			envelope, ok := format3.ParseEnvelope(active)
			if !ok {
				t.Fatal("the active record is not an envelope")
			}
			envelope.Schema = schema
			incumbent, err := envelope.Encode()
			if err != nil {
				t.Fatal(err)
			}
			generation := putUnseen(f.store, terminalJobName(f.id), incumbent)
			for attempt := range 2 {
				if err := f.work(t, f.service); !errors.Is(err, errFormatNewer) {
					t.Fatalf("attempt %d: %v, want the pass-over", attempt, err)
				}
				if data, at := f.data(t, terminalJobName(f.id)); at != generation || !bytes.Equal(data, incumbent) {
					t.Fatalf("attempt %d changed the finished record of another schema", attempt)
				}
				for _, name := range append([]string{inputObjectName(f.id), f.name, f.summaryAt}, f.answerAt...) {
					if !f.has(name) {
						t.Fatalf("attempt %d: %s is gone", attempt, name)
					}
				}
			}
			f.requireOneFinalLine(t, sealedfmt.StatusCompleted, 2, 0)
		})
	}
}

// The summary's status is expired when the deadline or the hard end stopped
// items, and completed otherwise; its counts and usage total the item
// states; ended_at is finalized_at for a job finished before its hard end,
// and the hard end for one finished after it.
func TestSealedFinishStatusTimesCountsAndUsage(t *testing.T) {
	byok := func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
		return http.StatusOK, "req-byok", []byte(`{"id":"cmpl","usage":{"prompt_tokens":7,"completion_tokens":3,"cost_microdollars":0,"provider_usage":{"usage_type":"byok"}}}`), nil
	}
	cases := []struct {
		name string
		// before is what happened before the worker comes, at when.
		before func(t *testing.T, f *sealedFinishFixture)
		when   func(f *sealedFinishFixture) int64
		want   func(f *sealedFinishFixture, at int64) sealedFinishWant
	}{
		{
			name: "every item ran before the deadline",
			when: func(f *sealedFinishFixture) int64 { return f.now() },
			want: func(_ *sealedFinishFixture, at int64) sealedFinishWant {
				return sealedFinishWant{status: sealedfmt.StatusCompleted, completed: 3,
					usage: sealedfmt.Usage{PromptTokens: 30, CompletionTokens: 15, CostMicrodollars: 4500}, finalizedAt: at, endedAt: at}
			},
		},
		{
			name: "every item answered, finished between the deadline and the hard end",
			before: func(t *testing.T, f *sealedFinishFixture) {
				f.executor.fn = executorFailing(1)
				f.runItems(t, f.service)
			},
			when: func(f *sealedFinishFixture) int64 { return f.deadline() + 60 },
			want: func(_ *sealedFinishFixture, at int64) sealedFinishWant {
				return sealedFinishWant{status: sealedfmt.StatusCompleted, completed: 2, failed: 1,
					usage: sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000}, finalizedAt: at, endedAt: at}
			},
		},
		{
			name: "every item answered, finished after the hard end",
			before: func(t *testing.T, f *sealedFinishFixture) {
				f.runItems(t, f.service)
			},
			when: func(f *sealedFinishFixture) int64 { return f.end() + 3600 },
			want: func(f *sealedFinishFixture, at int64) sealedFinishWant {
				return sealedFinishWant{status: sealedfmt.StatusCompleted, completed: 3,
					usage: sealedfmt.Usage{PromptTokens: 30, CompletionTokens: 15, CostMicrodollars: 4500}, finalizedAt: at, endedAt: f.end()}
			},
		},
		{
			name: "nothing ran by the hard end",
			when: func(f *sealedFinishFixture) int64 { return f.end() + sealedFinishGraceSeconds },
			want: func(f *sealedFinishFixture, at int64) sealedFinishWant {
				return sealedFinishWant{status: sealedfmt.StatusExpired, failed: 3, finalizedAt: at, endedAt: f.end()}
			},
		},
		{
			name: "one item ran by the hard end",
			before: func(t *testing.T, f *sealedFinishFixture) {
				f.storeAnswer(t, f.service, 1)
			},
			when: func(f *sealedFinishFixture) int64 { return f.end() + 2*3600 },
			want: func(f *sealedFinishFixture, at int64) sealedFinishWant {
				return sealedFinishWant{status: sealedfmt.StatusExpired, completed: 1, failed: 2,
					usage: sealedfmt.Usage{PromptTokens: 10, CompletionTokens: 5, CostMicrodollars: 1500}, finalizedAt: at, endedAt: f.end()}
			},
		},
		{
			name: "every item on the caller's own provider key",
			before: func(_ *testing.T, f *sealedFinishFixture) {
				f.executor.fn = byok
			},
			when: func(f *sealedFinishFixture) int64 { return f.now() },
			want: func(_ *sealedFinishFixture, at int64) sealedFinishWant {
				return sealedFinishWant{status: sealedfmt.StatusCompleted, completed: 3,
					usage: sealedfmt.Usage{PromptTokens: 21, CompletionTokens: 9, IsBYOK: true}, finalizedAt: at, endedAt: at}
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 3)
			if c.before != nil {
				c.before(t, f)
			}
			at := c.when(f)
			f.passTo(t, at)
			if err := f.work(t, f.service); err != nil {
				t.Fatalf("the worker: %v", err)
			}
			want := c.want(f, at)
			f.requireFinished(t, want)
			f.requireOneFinalLine(t, want.status, int(want.completed), int(want.failed))
		})
	}
}

// A job left at finalizing, its run stopped after the last answer, is
// finished by the next worker from the states that the run's own load
// gives, with nothing run again.
func TestSealedFinishAJobLeftAtFinalizing(t *testing.T) {
	f := newSealedFinishFixture(t, 3)
	f.executor.fn = executorFailing(0)
	f.runItems(t, f.service)
	if f.record(t).Status != StatusFinalizing {
		t.Fatal("the run did not leave the job at finalizing")
	}
	next := f.newWorker(t, "batch_worker_sealed_2")
	f.passTo(t, f.now()+int64((2*time.Minute+time.Second)/time.Second), next)
	if err := f.work(t, next); err != nil {
		t.Fatalf("the next worker: %v", err)
	}
	if runs := len(f.executor.snapshotCalls()); runs != 3 {
		t.Fatalf("the items ran %d times", runs)
	}
	at := f.now()
	f.requireFinished(t, sealedFinishWant{
		status: sealedfmt.StatusCompleted, completed: 2, failed: 1,
		usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
		finalizedAt: at, endedAt: at,
	})
}

// Every write and deletion of finishing, and every signature, asks the
// operation's check first: the epoch's permission, that the job is clear,
// and that the worker still holds the job's lease. A check that refuses at
// any point stops the finisher there: the act is not done, nor anything
// after it, and nothing more is signed.
func TestSealedFinishAsksTheCheckBeforeEveryAct(t *testing.T) {
	kinds := []struct {
		name   string
		refuse func(t *testing.T, f *sealedFinishFixture)
		want   error
	}{
		{"the permission has ended", func(_ *testing.T, f *sealedFinishFixture) {
			f.clocks.advanceRunning(heldPermissionFor + time.Second)
		}, errHeldKeyUnavailable},
		{"the look for the marker is older than 90 seconds", func(_ *testing.T, f *sealedFinishFixture) {
			f.clocks.advanceRunning(heldClearFor + time.Second)
		}, errHeldNotClear},
		{"the job's marker was seen", func(t *testing.T, f *sealedFinishFixture) {
			putUnseen(f.store, lostMarkerName(f.id), f.markerFor(t))
			if _, err := f.service.looks.look(context.Background(), f.id); err != nil {
				t.Error(err)
			}
		}, errHeldNotClear},
		{"the lease has run out on the service clock", func(_ *testing.T, f *sealedFinishFixture) {
			f.serviceClock.advance(2*time.Minute + time.Second)
		}, errLeaseLost},
	}
	type point struct {
		name string
		// arm sets the hook that refuses at the point.
		arm func(f *sealedFinishFixture, refuse func())
		// planted: a summary of the job is stored before the worker comes.
		planted bool
		// left is what is stored after the refusal, of the job's own names.
		left func(f *sealedFinishFixture) []string
		// status is the active record's status after the refusal.
		status string
	}
	afterPut := func(name func(*sealedFinishFixture) string, nth int32) func(*sealedFinishFixture, func()) {
		return func(f *sealedFinishFixture, refuse func()) {
			var seen atomic.Int32
			target := name(f)
			f.hooks.setAfterPut(func(n string) error {
				if n == target && seen.Add(1) == nth {
					refuse()
				}
				return nil
			})
		}
	}
	beforeDelete := func(name func(*sealedFinishFixture) string) func(*sealedFinishFixture, func()) {
		return func(f *sealedFinishFixture, refuse func()) {
			var once atomic.Bool
			target := name(f)
			f.hooks.setBeforeDelete(func(n string) error {
				if n == target && once.CompareAndSwap(false, true) {
					refuse()
				}
				return nil
			})
		}
	}
	// beforeTheRecordsWrite refuses in the first wait that paces a write of
	// the active record after the claim's: the expired mark's.
	beforeTheRecordsWrite := func(f *sealedFinishFixture, refuse func()) {
		var once atomic.Bool
		f.service.managedWait = func(ctx context.Context, _ time.Duration) error {
			if once.CompareAndSwap(false, true) {
				refuse()
			}
			return ctx.Err()
		}
	}
	// afterSummarySigned refuses once the epoch has signed the summary, before
	// the summary is written.
	afterSummarySigned := func(f *sealedFinishFixture, refuse func()) {
		var once atomic.Bool
		f.signs.setAfterSign(func(message []byte) {
			if bytes.HasPrefix(message, []byte("trustedrouter-sealed-v1/batch-final\x00")) && once.CompareAndSwap(false, true) {
				refuse()
			}
		})
	}
	active := func(f *sealedFinishFixture) string { return f.name }
	summary := func(f *sealedFinishFixture) string { return f.summaryAt }
	finished := func(f *sealedFinishFixture) string { return terminalJobName(f.id) }
	answer := func(index int) func(*sealedFinishFixture) string {
		return func(f *sealedFinishFixture) string { return f.answerAt[index] }
	}
	input := func(f *sealedFinishFixture) string { return inputObjectName(f.id) }
	names := func(f *sealedFinishFixture, answers []int, more ...string) []string {
		left := append([]string{f.manifestName, f.name}, more...)
		for _, i := range answers {
			left = append(left, f.answerAt[i])
		}
		return left
	}
	points := []point{
		{
			name: "the load of the answers", arm: afterPut(active, 1),
			left: func(f *sealedFinishFixture) []string {
				return names(f, []int{0}, inputObjectName(f.id))
			},
			status: StatusInProgress,
		},
		{
			// The load asks the check before it reads an answer; the refusal
			// comes in the wait that paces the record's writes, just before
			// the mark is written.
			name: "the expired mark of the record", arm: beforeTheRecordsWrite,
			left: func(f *sealedFinishFixture) []string {
				return names(f, []int{0}, inputObjectName(f.id))
			},
			status: StatusInProgress,
		},
		{
			name: "the open of the input for the error answers", arm: afterPut(active, 2),
			left: func(f *sealedFinishFixture) []string {
				return names(f, []int{0}, inputObjectName(f.id))
			},
			status: StatusExpired,
		},
		{
			name: "the second error answer", arm: afterPut(answer(1), 1),
			left: func(f *sealedFinishFixture) []string {
				return names(f, []int{0, 1}, inputObjectName(f.id))
			},
			status: StatusExpired,
		},
		{
			name: "the summary", arm: afterPut(answer(2), 1),
			left: func(f *sealedFinishFixture) []string {
				return names(f, []int{0, 1, 2}, inputObjectName(f.id))
			},
			status: StatusExpired,
		},
		{
			name: "the write of the signed summary", arm: afterSummarySigned,
			left: func(f *sealedFinishFixture) []string {
				return names(f, []int{0, 1, 2}, inputObjectName(f.id))
			},
			status: StatusExpired,
		},
		{
			name: "the finished record", arm: afterPut(summary, 1),
			left: func(f *sealedFinishFixture) []string {
				return names(f, []int{0, 1, 2}, inputObjectName(f.id), f.summaryAt)
			},
			status: StatusExpired,
		},
		{
			name: "the deletion of the input", arm: afterPut(finished, 1),
			left: func(f *sealedFinishFixture) []string {
				return names(f, []int{0, 1, 2}, inputObjectName(f.id), f.summaryAt, terminalJobName(f.id))
			},
			status: StatusExpired,
		},
		{
			name: "the deletion of the active record", arm: beforeDelete(input),
			left: func(f *sealedFinishFixture) []string {
				return names(f, []int{0, 1, 2}, f.summaryAt, terminalJobName(f.id))
			},
			status: StatusExpired,
		},
		{
			name: "the check of a stored summary", arm: afterPut(active, 1), planted: true,
			left: func(f *sealedFinishFixture) []string {
				return names(f, []int{0}, inputObjectName(f.id), f.summaryAt)
			},
			status: StatusInProgress,
		},
	}
	for _, p := range points {
		for _, k := range kinds {
			t.Run(p.name+"/"+k.name, func(t *testing.T) {
				f := newSealedFinishFixture(t, 3)
				f.storeAnswer(t, f.service, 0)
				f.passTo(t, f.end()+sealedFinishGraceSeconds)
				var planted []byte
				if p.planted {
					planted = mustSummary(t, f.summaryOf(sealedFinishWant{
						status: sealedfmt.StatusExpired, completed: 1, failed: 2,
						usage:       sealedfmt.Usage{PromptTokens: 10, CompletionTokens: 5, CostMicrodollars: 1500},
						finalizedAt: f.now(), endedAt: f.end(),
					}), f.sign)
					putUnseen(f.store, f.summaryAt, planted)
				}
				clearStoreActivity(f.store)
				var signatures atomic.Int64
				signatures.Store(-1)
				p.arm(f, func() {
					k.refuse(t, f)
					signatures.Store(int64(f.signatures()))
				})
				err := f.work(t, f.service)
				f.hooks.clearHooks()
				f.signs.setAfterSign(nil)
				if !errors.Is(err, k.want) {
					t.Fatalf("the worker: %v, want %v", err, k.want)
				}
				if signatures.Load() < 0 {
					t.Fatal("the worker did not reach the point")
				}
				if f.signatures() != int(signatures.Load()) {
					t.Fatal("something was signed after the check refused")
				}
				left := p.left(f)
				slices.Sort(left)
				var stored []string
				for _, name := range nonHolderStoreNames(f.store) {
					if name != lostMarkerName(f.id) {
						stored = append(stored, name)
					}
				}
				if !slices.Equal(stored, left) {
					t.Fatalf("after the refusal the store holds\n%q\nwant\n%q", stored, left)
				}
				// The record is read with the permission back.
				f.service.storage.marks.writeAll(t.Context())
				if status := f.record(t).Status; status != p.status {
					t.Fatalf("the record says %s, want %s", status, p.status)
				}
				if p.planted {
					if data, _ := f.data(t, f.summaryAt); !bytes.Equal(data, planted) {
						t.Fatal("the stored summary changed")
					}
				}
				if lines := f.linesWith("batch.final "); len(lines) > 1 {
					t.Fatalf("batch.final lines %q", lines)
				}
			})
		}
	}
}

// The hard end, on the custody clock: before it, a job whose every item has
// an answer is finished, and one with an item that has none waits; from it
// until 45 seconds after it nothing of the job is written or signed; from
// then on the job is finished with what is stored, whoever comes. A worker
// that reaches the hard end while finishing stops there.
func TestSealedFinishAtTheHardEnd(t *testing.T) {
	requireWaiting := func(t *testing.T, f *sealedFinishFixture, signatures int) {
		t.Helper()
		if f.signatures() != signatures {
			t.Fatal("something was signed")
		}
		puts, _, deletes := f.writes()
		for _, name := range puts {
			if name != f.name {
				t.Fatalf("%s was written", name)
			}
		}
		if len(deletes) != 0 {
			t.Fatalf("%q were deleted", deletes)
		}
		record := f.record(t)
		if record.LeaseOwner != "" || record.LeaseUntil != 0 || record.NextAttemptAt != f.end()+sealedFinishGraceSeconds {
			t.Fatalf("the lease was not given back until 45 seconds after the hard end: %+v", record)
		}
	}

	t.Run("before the hard end an item without an answer waits", func(t *testing.T) {
		f := newSealedFinishFixture(t, 3)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.deadline()+60)
		clearStoreActivity(f.store)
		signatures := f.signatures()
		if err := f.work(t, f.service); err != nil {
			t.Fatalf("the worker: %v", err)
		}
		requireWaiting(t, f, signatures)

		f.passTo(t, f.end()+sealedFinishGraceSeconds-1)
		clearStoreActivity(f.store)
		if err := f.work(t, f.service); err != nil {
			t.Fatalf("the worker: %v", err)
		}
		if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 || f.signatures() != signatures {
			t.Fatalf("a worker took the job before its next attempt: %q %q", puts, deletes)
		}

		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		if err := f.work(t, f.service); err != nil {
			t.Fatalf("the worker: %v", err)
		}
		f.requireFinished(t, sealedFinishWant{
			status: sealedfmt.StatusExpired, completed: 1, failed: 2,
			usage:       sealedfmt.Usage{PromptTokens: 10, CompletionTokens: 5, CostMicrodollars: 1500},
			finalizedAt: f.now(), endedAt: f.end(),
		})
	})

	for _, answered := range []bool{false, true} {
		for _, after := range []int64{0, sealedFinishGraceSeconds - 1} {
			t.Run(fmt.Sprintf("in the 45 seconds after the hard end nothing is written or signed/%d seconds after, every item answered=%v", after, answered), func(t *testing.T) {
				f := newSealedFinishFixture(t, 3)
				if answered {
					f.runItems(t, f.service)
				} else {
					f.storeAnswer(t, f.service, 0)
				}
				f.passTo(t, f.end()+after)
				clearStoreActivity(f.store)
				signatures := f.signatures()
				if err := f.work(t, f.service); err != nil {
					t.Fatalf("the worker: %v", err)
				}
				requireWaiting(t, f, signatures)
			})
		}
	}

	t.Run("a job that nobody held at its hard end is finished by the first worker after", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		f.passTo(t, f.end()+5*24*3600)
		if err := f.work(t, f.service); err != nil {
			t.Fatalf("the worker: %v", err)
		}
		f.requireFinished(t, sealedFinishWant{status: sealedfmt.StatusExpired, failed: 2, finalizedAt: f.now(), endedAt: f.end()})
	})

	t.Run("the hard end reached before the summary stops the finisher", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		f.runItems(t, f.service)
		f.passTo(t, f.end()-10)
		clearStoreActivity(f.store)
		signatures := f.signatures()
		var once atomic.Bool
		f.hooks.setBeforeGet(func(_ context.Context, name string) error {
			if name == f.summaryAt && once.CompareAndSwap(false, true) {
				f.clocks.advance(20 * time.Second)
			}
			return nil
		})
		if err := f.work(t, f.service); !errors.Is(err, errHardEnd) {
			t.Fatalf("the worker: %v, want the hard end", err)
		}
		f.hooks.clearHooks()
		if f.signatures() != signatures || f.has(f.summaryAt) {
			t.Fatal("a summary was signed or written at the hard end")
		}
		if _, _, deletes := f.writes(); len(deletes) != 0 {
			t.Fatalf("%q were deleted at the hard end", deletes)
		}
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		if err := f.work(t, f.service); err != nil {
			t.Fatalf("the worker: %v", err)
		}
		f.requireFinished(t, sealedFinishWant{status: sealedfmt.StatusCompleted, completed: 2,
			usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
			finalizedAt: f.now(), endedAt: f.end()})
	})

	t.Run("the hard end reached after the summary leaves the rest to a worker after it", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		f.runItems(t, f.service)
		f.passTo(t, f.end()-10)
		summarizedAt := f.now()
		clearStoreActivity(f.store)
		var once atomic.Bool
		f.hooks.setAfterPut(func(name string) error {
			if name == f.summaryAt && once.CompareAndSwap(false, true) {
				f.clocks.advance(20 * time.Second)
			}
			return nil
		})
		if err := f.work(t, f.service); !errors.Is(err, errHardEnd) {
			t.Fatalf("the worker: %v, want the hard end", err)
		}
		f.hooks.clearHooks()
		if f.has(terminalJobName(f.id)) || !f.has(inputObjectName(f.id)) {
			t.Fatal("the finisher went on after the hard end")
		}
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		if err := f.work(t, f.service); err != nil {
			t.Fatalf("the worker: %v", err)
		}
		f.requireFinished(t, sealedFinishWant{status: sealedfmt.StatusCompleted, completed: 2,
			usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
			finalizedAt: summarizedAt, endedAt: summarizedAt})
		f.requireOneFinalLine(t, sealedfmt.StatusCompleted, 2, 0)
	})

	t.Run("an epoch that may no longer be used finishes nothing", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		clearStoreActivity(f.store)
		signatures := f.signatures()
		f.keys.setUsable(heldTestEpoch, false)
		if err := f.work(t, f.service); !errors.Is(err, errHeldKeyUnavailable) {
			t.Fatalf("the worker: %v", err)
		}
		if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 || f.signatures() != signatures {
			t.Fatalf("a worker without the epoch wrote %q, deleted %q", puts, deletes)
		}
	})
}

// A create of the same body that stalled just before its create-only write
// of the active record makes that write after a finisher deleted the
// active record: an active record with the create's status stands beside a
// summary, a finished record and no input. A worker that takes it looks
// for the summary before it reads the input or runs anything, finds the
// job finished, and completes steps 3 to 5 from the summary: it deletes the
// active record, runs nothing, sends nothing to a provider and writes no
// answer, state or summary, and the finished read answers as before.
func TestSealedFinishAnActiveRecordBesideItsSummary(t *testing.T) {
	for _, afterDeadline := range []bool{false, true} {
		t.Run(fmt.Sprintf("taken after the deadline=%v", afterDeadline), func(t *testing.T) {
			f := newSealedFinishWorld(t, 3)
			ctx := t.Context()
			var want sealedFinishWant
			var read []byte
			var stalled atomic.Bool
			f.hooks.setBeforePut(func(name string) error {
				if name != f.name || !stalled.CompareAndSwap(false, true) {
					return nil
				}
				// The create below waits here, after its input and before
				// its record. Meanwhile another create of the same body
				// writes the record, and a worker runs and finishes the job.
				status, _, apiErr := f.service.CreateSealed(ctx, "owner", f.body)
				if apiErr != nil || status != http.StatusAccepted {
					t.Errorf("the other create: %d %#v", status, apiErr)
					return nil
				}
				f.keepCreated(t)
				if err := f.work(t, f.service); err != nil {
					t.Errorf("the worker: %v", err)
					return nil
				}
				at := f.now()
				want = sealedFinishWant{
					status: sealedfmt.StatusCompleted, completed: 3,
					usage:       sealedfmt.Usage{PromptTokens: 30, CompletionTokens: 15, CostMicrodollars: 4500},
					finalizedAt: at, endedAt: at,
				}
				f.requireFinished(t, want)
				read = f.wholeRead(t)
				return nil
			})
			status, _, apiErr := f.service.CreateSealed(ctx, "owner", f.body)
			f.hooks.clearHooks()
			if t.Failed() {
				t.FailNow()
			}
			// It wrote its record and then found the summary: it answers
			// the finished job.
			if apiErr != nil || status != http.StatusOK {
				t.Fatalf("the stalled create: %d %#v", status, apiErr)
			}

			// The record the stalled create wrote, beside the finished job.
			putBack := f.record(t)
			createdJSON, _ := json.Marshal(f.created)
			putBackJSON, _ := json.Marshal(putBack)
			if !bytes.Equal(createdJSON, putBackJSON) || f.has(inputObjectName(f.id)) {
				t.Fatalf("the record put back is\n%s\nwant the create's\n%s", putBackJSON, createdJSON)
			}
			summary, summaryAt := f.data(t, f.summaryAt)
			_, finishedAt := f.data(t, terminalJobName(f.id))
			if afterDeadline {
				f.passTo(t, f.deadline()+60)
			}

			taker := f.newWorker(t, "batch_worker_sealed_2")
			clearStoreActivity(f.store)
			calls := len(f.executor.snapshotCalls())
			if err := f.work(t, taker); err != nil {
				t.Fatalf("the worker that takes it: %v", err)
			}
			if f.has(f.name) {
				t.Fatal("the active record is still there")
			}
			if len(f.executor.snapshotCalls()) != calls {
				t.Fatal("the worker ran an item")
			}
			// The claim writes the active record, and step 3's create-only
			// write of the finished record is refused by the one there,
			// which says the same.
			puts, _, _ := f.writes()
			for _, name := range puts {
				if name != f.name && name != terminalJobName(f.id) {
					t.Fatalf("the worker wrote %s", name)
				}
			}
			if slices.Contains(storeGets(f.store), inputObjectName(f.id)) {
				t.Fatal("the worker read the input")
			}
			if data, at := f.data(t, f.summaryAt); at != summaryAt || !bytes.Equal(data, summary) {
				t.Fatal("the summary changed")
			}
			if _, at := f.data(t, terminalJobName(f.id)); at != finishedAt {
				t.Fatal("the finished record was written again")
			}
			f.requireFinished(t, want)
			if again := f.wholeRead(t); !bytes.Equal(again, read) {
				t.Fatal("the finished read answers differently")
			}
			f.requireOneFinalLine(t, sealedfmt.StatusCompleted, 3, 0)
		})
	}
}

// wholeRead is the whole answer of a read of the job with its two headers.
func (f *sealedFinishFixture) wholeRead(t *testing.T) []byte {
	t.Helper()
	header, enc := f.batch.ReadHeaders()
	read, apiErr := f.service.prepareSealedRead(t.Context(), trustedrouter.LookupHash("owner"), SealedReadHeaders{Header: header, Enc: enc, Sent: true}, f.id)
	if apiErr != nil || read == nil {
		t.Fatalf("the finished read: %v %v", read, apiErr)
	}
	whole, err := readSealedWhole(t, read)
	if err != nil {
		t.Fatal(err)
	}
	return whole
}

// Only a job whose record says sealed and whose verified context is a
// worker's operation on a sealed managed job of schema 2 is finished as a
// sealed job; the run with finishing and the finisher refuse every other,
// and write nothing.
func TestSealedFinishTakesOnlyASealedManagedJob(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	j, op, generation := f.claimForRun(t, f.service)
	if !sealedManagedJob(j) {
		t.Fatal("the sealed managed job is not taken")
	}
	other := func(change func(h *heldJob)) *storageOperation {
		h := *op.job
		change(&h)
		return &storageOperation{job: &h, protector: op.protector, clear: op.clear}
	}
	cases := []struct {
		name string
		job  func() job
	}{
		{"a record that does not say sealed", func() job { o := j; o.Sealed = false; return o }},
		{"a record of today's format that says sealed", func() job { o := j; o.storage = nil; return o }},
		{"a context of schema 1", func() job {
			o := j
			o.storage = other(func(h *heldJob) { h.schema = format3.RecordSchema })
			return o
		}},
		{"an unsealed job of schema 2", func() job {
			o := j
			o.storage = other(func(h *heldJob) { h.sealed = false; h.seal = nil })
			return o
		}},
		{"a context that does not say sealed", func() job { o := j; o.storage = other(func(h *heldJob) { h.sealed = false }); return o }},
		{"a Pool job", func() job {
			o := j
			o.storage = other(func(h *heldJob) { h.manifest.Kind = format3.KindPool })
			return o
		}},
		{"a context without its seal", func() job { o := j; o.storage = other(func(h *heldJob) { h.seal = nil }); return o }},
		{"an operation without a clearance", func() job {
			o := j
			o.storage = &storageOperation{job: op.job, protector: op.protector}
			return o
		}},
		{"an operation without a job", func() job {
			o := j
			o.storage = &storageOperation{protector: op.protector, clear: op.clear}
			return o
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := c.job()
			if sealedManagedJob(o) {
				t.Fatal("taken as a sealed managed job")
			}
			if o.storage == nil || !o.Sealed {
				return
			}
			clearStoreActivity(f.store)
			if err := f.service.processAndFinishSealed(t.Context(), o, o.storage, generation); !errors.Is(err, errSealedConflict) {
				t.Fatalf("the run with finishing: %v", err)
			}
			lease := f.service.newJobLease(o, generation, true)
			if _, err := f.service.finishSealed(t.Context(), lease, func() {}, nil); !errors.Is(err, errSealedConflict) {
				t.Fatalf("the finisher: %v", err)
			}
			if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 {
				t.Fatalf("wrote %q, deleted %q", puts, deletes)
			}
		})
	}
	t.Run("a record of another batch than its context", func(t *testing.T) {
		o := j
		o.ID = heldTestID
		clearStoreActivity(f.store)
		if err := f.service.processAndFinishSealed(t.Context(), o, op, generation); !errors.Is(err, errSealedConflict) {
			t.Fatalf("the run with finishing: %v", err)
		}
		if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 {
			t.Fatalf("wrote %q, deleted %q", puts, deletes)
		}
	})
}

// The finisher keeps the create's boundary: it names neither today's
// protector nor the helpers that fall back to it, and reaches the held
// protector only through the service's storage.
func TestSealedFinisherKeepsTheHeldBoundary(t *testing.T) {
	const name = "storage_sealed_finish.go"
	file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	requireHeldCreateBoundary(t, name, file)
}

// sendMark is what the store and the keyring have seen at one moment: the
// writes and deletions asked of the store, and the signatures made.
type sendMark struct{ puts, deletes, signatures int }

func (f *sealedFinishFixture) sendMark() sendMark {
	puts, _, deletes := f.writes()
	return sendMark{puts: len(puts), deletes: len(deletes), signatures: f.signatures()}
}

// requireNothingSentSince fails the test when a write or a deletion was asked
// of the store, or a signature made, after the mark.
func (f *sealedFinishFixture) requireNothingSentSince(t *testing.T, mark sendMark) {
	t.Helper()
	puts, _, deletes := f.writes()
	if len(puts) != mark.puts || len(deletes) != mark.deletes || f.signatures() != mark.signatures {
		t.Fatalf("sent after the mark: wrote %q, deleted %q, %d signatures",
			puts[min(mark.puts, len(puts)):], deletes[min(mark.deletes, len(deletes)):], f.signatures()-mark.signatures)
	}
}

// markSends keeps one sendMark for a hook that runs in another goroutine.
type markSends struct {
	mu   sync.Mutex
	mark sendMark
	set  bool
}

func (m *markSends) take(f *sealedFinishFixture) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mark, m.set = f.sendMark(), true
}

func (m *markSends) get(t *testing.T) sendMark {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.set {
		t.Fatal("the worker did not reach the point")
	}
	return m.mark
}

// The finisher reads the two bounds of its lease together, under the
// lease's lock, while the heartbeat replaces them: run with the race
// detector, a read of either bound without the lock is reported. The
// heartbeat renews the lease after the finisher's last look at the record,
// and the service clock is fixed and takes no lock that could order the two.
//
//   - The renewal is acknowledged before the finisher checks its lease ahead
//     of the summary: the finisher goes on from the store's acknowledgment,
//     before the heartbeat has stored the new bounds in the lease.
//   - The renewal lands while the finisher, having read the bounds, samples
//     the clocks: its sample of the service clock in that check waits, with
//     nothing that orders the two, until the heartbeat has stored the
//     renewal.
func TestSealedFinishReadsTheLeaseWhileTheHeartbeatRenewsIt(t *testing.T) {
	type schedule struct {
		// wake runs in the finisher at the summary's finalized_at, the first
		// sample of the custody clock after the look for the summary, which
		// is after the finisher's last look at the record and before its
		// check of the lease.
		wake func(f *sealedFinishFixture, wake chan<- struct{}, renewed <-chan struct{}) func()
		// renewWait is the heartbeat's wait.
		renewWait func(wake <-chan struct{}) func(context.Context, time.Duration) error
	}
	waitFor := func(wake <-chan struct{}, delay time.Duration) func(context.Context, time.Duration) error {
		return func(ctx context.Context, _ time.Duration) error {
			select {
			case <-wake:
				time.Sleep(delay)
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	// inLeaseCheck reports whether the service clock is sampled by the
	// lease's own check (jobLease.deadline), which only the finisher calls
	// once the heartbeat runs.
	inLeaseCheck := func() bool {
		pcs := make([]uintptr, 16)
		frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
		for {
			frame, more := frames.Next()
			if strings.HasSuffix(frame.Function, ".(*jobLease).deadline") {
				return true
			}
			if !more {
				return false
			}
		}
	}
	schedules := map[string]schedule{
		"the renewal is acknowledged before the finisher checks its lease": {
			wake: func(_ *sealedFinishFixture, wake chan<- struct{}, renewed <-chan struct{}) func() {
				return func() {
					wake <- struct{}{}
					select {
					case <-renewed:
					case <-time.After(2 * time.Minute):
						t.Error("the heartbeat did not renew the lease")
					}
				}
			},
			renewWait: func(wake <-chan struct{}) func(context.Context, time.Duration) error { return waitFor(wake, 0) },
		},
		"the renewal lands while the finisher samples the clocks in its check": {
			wake: func(_ *sealedFinishFixture, wake chan<- struct{}, _ <-chan struct{}) func() {
				return func() { wake <- struct{}{} }
			},
			renewWait: func(wake <-chan struct{}) func(context.Context, time.Duration) error {
				return waitFor(wake, 100*time.Millisecond)
			},
		},
	}
	for name, s := range schedules {
		t.Run(name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 1)
			f.storeAnswer(t, f.service, 0)
			f.passTo(t, f.end()+sealedFinishGraceSeconds)
			w := f.newWorker(t, "batch_worker_sealed_2")
			fixed := f.serviceClock.now()
			// armed is set and read by the finisher alone: the heartbeat also
			// reads the service clock, but never in the lease's own check, so
			// it never reaches armed.
			var armed bool
			slow := name == "the renewal lands while the finisher samples the clocks in its check"
			w.now = func() time.Time {
				if slow && inLeaseCheck() && armed {
					armed = false
					time.Sleep(500 * time.Millisecond)
				}
				return fixed
			}
			wake := make(chan struct{}, 1)
			w.managedRenewWait = s.renewWait(wake)
			var looked, woken, acknowledged atomic.Bool
			renewed := make(chan struct{})
			f.hooks.setBeforeGet(func(_ context.Context, name string) error {
				if name == f.summaryAt {
					looked.Store(true)
				}
				return nil
			})
			f.hooks.setAfterPut(func(name string) error {
				if name == f.name && woken.Load() && acknowledged.CompareAndSwap(false, true) {
					close(renewed)
				}
				return nil
			})
			wakeHeartbeat := s.wake(f, wake, renewed)
			custody := w.storage.custody
			w.storage.custody = func() time.Time {
				if looked.Load() && woken.CompareAndSwap(false, true) {
					armed = true
					wakeHeartbeat()
				}
				return custody()
			}
			if err := f.work(t, w); err != nil {
				t.Fatalf("the worker: %v", err)
			}
			f.hooks.clearHooks()
			if !acknowledged.Load() {
				t.Fatal("the heartbeat's renewal was not stored while the finisher worked")
			}
			if slow && armed {
				t.Fatal("the finisher did not check its lease after the heartbeat was woken")
			}
			f.requireFinished(t, sealedFinishWant{
				status: sealedfmt.StatusCompleted, completed: 1,
				usage:       sealedfmt.Usage{PromptTokens: 10, CompletionTokens: 5, CostMicrodollars: 1500},
				finalizedAt: f.now(), endedAt: f.end(),
			})
		})
	}
}

// Once the worker's lease is past, or the heartbeat has found the lease lost
// and ended the work, the worker signs nothing, writes nothing and deletes
// nothing of the job: not an error answer, not the summary, not the
// finished record, not a deletion, and not an answer or a state of the run.
// The service clock is stepped past the lease alone; the running clock, the
// clearance and the custody clock stay as they are.
func TestSealedFinishStopsOnceTheLeaseIsPast(t *testing.T) {
	const past = 2*time.Minute + time.Second

	t.Run("the lease runs out while the input is read for the error answers", func(t *testing.T) {
		f := newSealedFinishFixture(t, 3)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		clearStoreActivity(f.store)
		var marked markSends
		var once atomic.Bool
		f.hooks.setBeforeGet(func(_ context.Context, name string) error {
			if name == inputObjectName(f.id) && once.CompareAndSwap(false, true) {
				f.serviceClock.advance(past)
				marked.take(f)
			}
			return nil
		})
		if err := f.work(t, f.service); !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		f.hooks.clearHooks()
		f.requireNothingSentSince(t, marked.get(t))
		if f.record(t).Status != StatusExpired {
			t.Fatal("the input was not read after the expired mark")
		}
		if f.has(f.answerAt[1]) || f.has(f.answerAt[2]) {
			t.Fatal("an error answer was written")
		}
	})

	t.Run("the elapsed clock passes the lease while the input is read for the error answers", func(t *testing.T) {
		f := newSealedFinishFixture(t, 3)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		// A one-second lease whose heartbeat never renews it, and a read of
		// the input that takes longer than that; the service clock stands.
		w := f.newWorker(t, "batch_worker_sealed_2")
		w.lease = time.Second
		w.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
			<-ctx.Done()
			return ctx.Err()
		}
		clearStoreActivity(f.store)
		var marked markSends
		var once atomic.Bool
		f.hooks.setBeforeGet(func(_ context.Context, name string) error {
			if name == inputObjectName(f.id) && once.CompareAndSwap(false, true) {
				time.Sleep(1100 * time.Millisecond)
				marked.take(f)
			}
			return nil
		})
		if err := f.work(t, w); !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		f.hooks.clearHooks()
		f.requireNothingSentSince(t, marked.get(t))
		if f.record(t).Status != StatusExpired {
			t.Fatal("the input was not read after the expired mark")
		}
	})

	t.Run("the lease runs out once the summary is signed", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		f.runItems(t, f.service)
		clearStoreActivity(f.store)
		var marked markSends
		var once atomic.Bool
		f.signs.setAfterSign(func(message []byte) {
			if bytes.HasPrefix(message, []byte("trustedrouter-sealed-v1/batch-final\x00")) && once.CompareAndSwap(false, true) {
				f.serviceClock.advance(past)
				marked.take(f)
			}
		})
		err := f.work(t, f.service)
		f.signs.setAfterSign(nil)
		if !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		f.requireNothingSentSince(t, marked.get(t))
		if f.has(f.summaryAt) || f.has(terminalJobName(f.id)) {
			t.Fatal("the summary or the finished record was written")
		}
		for _, name := range append([]string{inputObjectName(f.id), f.name}, f.answerAt...) {
			if !f.has(name) {
				t.Fatalf("%s was deleted", name)
			}
		}
	})

	t.Run("a worker that resumes after another worker finished the job", func(t *testing.T) {
		f := newSealedFinishFixture(t, 3)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		first := f.service
		second := f.newWorker(t, "batch_worker_sealed_2")
		// The first worker waits right after its first error answer has
		// landed, before it writes the next one.
		landed, resume := make(chan struct{}), make(chan struct{})
		var once atomic.Bool
		f.hooks.setAfterPut(func(name string) error {
			if name == f.answerAt[1] && once.CompareAndSwap(false, true) {
				close(landed)
				<-resume
			}
			return nil
		})
		done := make(chan error, 1)
		go func() { done <- f.work(t, first) }()
		<-landed
		// Its lease runs out; the second worker takes the job over, counts
		// item 1 by its answer and finishes the job.
		f.serviceClock.advance(past)
		if err := f.work(t, second); err != nil {
			close(resume)
			<-done
			t.Fatalf("the second worker: %v", err)
		}
		mark := f.sendMark()
		close(resume)
		if err := <-done; !errors.Is(err, errLeaseLost) {
			t.Fatalf("the first worker: %v, want the lease lost", err)
		}
		f.hooks.clearHooks()
		f.requireNothingSentSince(t, mark)
		f.requireFinished(t, sealedFinishWant{
			status: sealedfmt.StatusExpired, completed: 1, failed: 2,
			usage:       sealedfmt.Usage{PromptTokens: 10, CompletionTokens: 5, CostMicrodollars: 1500},
			finalizedAt: f.now(), endedAt: f.end(),
		})
	})

	t.Run("the heartbeat finds the lease lost while the input is read", func(t *testing.T) {
		f := newSealedFinishFixture(t, 3)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		w := f.newWorker(t, "batch_worker_sealed_2")
		wake := make(chan struct{}, 1)
		w.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
			select {
			case <-wake:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		clearStoreActivity(f.store)
		var marked markSends
		var once atomic.Bool
		f.hooks.setBeforeGet(func(ctx context.Context, name string) error {
			if name != inputObjectName(f.id) || !once.CompareAndSwap(false, true) {
				return nil
			}
			// Another write of the record lands, the heartbeat's renewal is
			// refused, which the operation records, and the heartbeat ends
			// the work; the input is still returned.
			stored, ok := f.store.object(f.name)
			if !ok {
				t.Error("no active record")
				return nil
			}
			putUnseen(f.store, f.name, stored.data)
			wake <- struct{}{}
			select {
			case <-ctx.Done():
				if !errors.Is(ctx.Err(), context.Canceled) {
					t.Errorf("the work ended with %v, want it cancelled by the heartbeat", ctx.Err())
				}
			case <-time.After(2 * time.Minute):
				t.Error("the heartbeat did not end the work")
			}
			marked.take(f)
			return nil
		})
		if err := f.work(t, w); !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		f.hooks.clearHooks()
		f.requireNothingSentSince(t, marked.get(t))
		if lines := f.linesWith("batch.lease_renewal_failed "); len(lines) != 1 {
			t.Fatalf("lease renewal lines %q", lines)
		}
		if f.has(f.answerAt[1]) || f.has(f.answerAt[2]) {
			t.Fatal("an error answer was written")
		}
	})

	t.Run("the lease runs out while the run executes an item", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		var marked markSends
		var once atomic.Bool
		f.executor.fn = func(_ context.Context, _, _ string, _ []byte, key string) (int, string, []byte, error) {
			if once.CompareAndSwap(false, true) {
				f.serviceClock.advance(past)
				marked.take(f)
			}
			return http.StatusOK, "req-" + key, []byte(`{"id":"cmpl","usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1500}}`), nil
		}
		clearStoreActivity(f.store)
		if err := f.work(t, f.service); !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		f.requireNothingSentSince(t, marked.get(t))
		for i := range 2 {
			if f.has(f.answerAt[i]) {
				t.Fatalf("item %d's answer was written", i)
			}
		}
	})
}

// The lease that the operation holds is the one the store last
// acknowledged: once the heartbeat has renewed it, the worker goes on past
// the end of the lease that its claim wrote.
func TestSealedFinishGoesOnUnderARenewedLease(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	f.runItems(t, f.service)
	wake := make(chan struct{}, 1)
	renewed := make(chan struct{})
	var waits atomic.Int32
	f.service.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
		// The heartbeat waits again once its renewal is stored and the lease
		// holds the new bounds.
		if waits.Add(1) == 2 {
			close(renewed)
		}
		select {
		case <-wake:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var once atomic.Bool
	f.hooks.setBeforeGet(func(_ context.Context, name string) error {
		if name != f.summaryAt || !once.CompareAndSwap(false, true) {
			return nil
		}
		// A minute into the claim's lease the heartbeat renews it; then the
		// service clock passes the end of the claim's lease, and not the
		// renewed one's.
		f.serviceClock.advance(time.Minute)
		wake <- struct{}{}
		select {
		case <-renewed:
		case <-time.After(2 * time.Minute):
			t.Error("the heartbeat did not renew the lease")
		}
		f.serviceClock.advance(70 * time.Second)
		return nil
	})
	if err := f.work(t, f.service); err != nil {
		t.Fatalf("the worker: %v", err)
	}
	f.hooks.clearHooks()
	if waits.Load() < 2 {
		t.Fatal("the heartbeat did not renew the lease")
	}
	at := f.now()
	f.requireFinished(t, sealedFinishWant{
		status: sealedfmt.StatusCompleted, completed: 2,
		usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
		finalizedAt: at, endedAt: at,
	})
}

// A sealed job's next attempt is a time of the custody clock, the clock the
// finisher names it on, and the claim compares it with that clock: with the
// service clock stepped back behind the custody clock, the job is taken at
// its next attempt on the custody clock.
func TestSealedFinishNextAttemptIsOnTheCustodyClock(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	f.storeAnswer(t, f.service, 0)
	f.passTo(t, f.end()+1)
	if err := f.work(t, f.service); err != nil {
		t.Fatalf("the worker in the 45 seconds: %v", err)
	}
	record := f.record(t)
	if record.LeaseUntil != 0 || record.NextAttemptAt != f.end()+sealedFinishGraceSeconds {
		t.Fatalf("the lease was not given back until 45 seconds after the hard end: %+v", record)
	}
	f.passTo(t, f.end()+sealedFinishGraceSeconds)
	// The service clock is stepped back to a second after the hard end.
	f.serviceClock.advance(-sealedServiceAhead - time.Duration(sealedFinishGraceSeconds-1)*time.Second)
	if err := f.work(t, f.service); err != nil {
		t.Fatalf("the worker at the next attempt: %v", err)
	}
	f.requireFinished(t, sealedFinishWant{
		status: sealedfmt.StatusExpired, completed: 1, failed: 1,
		usage:       sealedfmt.Usage{PromptTokens: 10, CompletionTokens: 5, CostMicrodollars: 1500},
		finalizedAt: f.now(), endedAt: f.end(),
	})
}

// A record that a finisher marked expired can carry a next attempt: a
// worker whose custody clock reads less than another's takes the marked
// job in the 45 seconds after the hard end, and gives it back until their
// end. That worker passes over the job until its next attempt comes on the
// custody clock, whatever the service clock reads, and then finishes it.
func TestSealedFinishTerminalNextAttempt(t *testing.T) {
	f := newSealedFinishFixture(t, 3)
	f.storeAnswer(t, f.service, 0)
	f.passTo(t, f.end()+sealedFinishGraceSeconds)
	var once atomic.Bool
	f.hooks.setBeforePut(func(name string) error {
		if name == f.answerAt[1] && once.CompareAndSwap(false, true) {
			return errFinishStop
		}
		return nil
	})
	if err := f.work(t, f.service); !errors.Is(err, errFinishStop) {
		t.Fatalf("the first worker: %v", err)
	}
	f.hooks.clearHooks()
	if f.record(t).Status != StatusExpired {
		t.Fatal("the record was not marked expired")
	}

	// The second worker's custody clock reads a second after the hard end,
	// and its service clock is past the first worker's lease.
	second := f.newWorker(t, "batch_worker_sealed_2")
	f.clocks.advanceCustody(-time.Duration(sealedFinishGraceSeconds-1) * time.Second)
	f.serviceClock.advance(2*time.Minute + time.Second)
	if err := f.work(t, second); err != nil {
		t.Fatalf("the second worker in the 45 seconds: %v", err)
	}
	record := f.record(t)
	if record.Status != StatusExpired || record.LeaseUntil != 0 || record.NextAttemptAt != f.end()+sealedFinishGraceSeconds {
		t.Fatalf("the marked job was not given back until 45 seconds after the hard end: %+v", record)
	}

	clearStoreActivity(f.store)
	signatures := f.signatures()
	f.clocks.advanceCustody(time.Second)
	if err := f.work(t, second); err != nil {
		t.Fatalf("the second worker before the next attempt: %v", err)
	}
	if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 || f.signatures() != signatures {
		t.Fatalf("a worker took the marked job before its next attempt: wrote %q, deleted %q", puts, deletes)
	}

	// At the next attempt on the custody clock, with the service clock
	// stepped back far behind it, the job is finished.
	f.clocks.advanceCustody(time.Duration(sealedFinishGraceSeconds-2) * time.Second)
	f.serviceClock.advance(-10 * time.Minute)
	if err := f.work(t, second); err != nil {
		t.Fatalf("the second worker at the next attempt: %v", err)
	}
	f.requireFinished(t, sealedFinishWant{
		status: sealedfmt.StatusExpired, completed: 1, failed: 2,
		usage:       sealedfmt.Usage{PromptTokens: 10, CompletionTokens: 5, CostMicrodollars: 1500},
		finalizedAt: f.now(), endedAt: f.end(),
	})
}

// The two checks of the lease before a finisher's work begins: the one
// before the lease is written into a finished record (finishSealedFound),
// and the one after the lease's write, before the heartbeat and the first
// read (finishSealedLeased). Each stops the worker once the lease is past,
// on the service clock or on the elapsed clock, when the time passes
// between the lease's sample and the check.
func TestSealedFinishEarlyLeaseChecks(t *testing.T) {
	// markedAndLeft is a job that a first worker marked expired and left,
	// its lease run out, and a second worker that comes to it.
	markedAndLeft := func(t *testing.T) (*sealedFinishFixture, *Service) {
		t.Helper()
		f := newSealedFinishFixture(t, 3)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		var once atomic.Bool
		f.hooks.setBeforePut(func(name string) error {
			if name == f.answerAt[1] && once.CompareAndSwap(false, true) {
				return errFinishStop
			}
			return nil
		})
		if err := f.work(t, f.service); !errors.Is(err, errFinishStop) {
			t.Fatalf("the first worker: %v", err)
		}
		f.hooks.clearHooks()
		second := f.newWorker(t, "batch_worker_sealed_2")
		f.passTo(t, f.now()+int64((2*time.Minute+time.Second)/time.Second), second)
		clearStoreActivity(f.store)
		return f, second
	}
	// The first read of the custody clock in a worker's turn at a finished
	// record is the look at its next attempt, after the lease's sample and
	// before the lease's check.
	atTheNextAttempt := func(w *Service, do func()) *atomic.Bool {
		var done atomic.Bool
		custody := w.storage.custody
		w.storage.custody = func() time.Time {
			if done.CompareAndSwap(false, true) {
				do()
			}
			return custody()
		}
		return &done
	}
	requireNoLeaseWritten := func(t *testing.T, f *sealedFinishFixture, err error) {
		t.Helper()
		if !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 {
			t.Fatalf("the worker wrote %q, deleted %q", puts, deletes)
		}
	}

	t.Run("before the lease's write, the service clock passes the lease", func(t *testing.T) {
		f, second := markedAndLeft(t)
		done := atTheNextAttempt(second, func() { f.serviceClock.advance(2*time.Minute + time.Second) })
		err := f.work(t, second)
		if !done.Load() {
			t.Fatal("the worker did not look at the next attempt")
		}
		requireNoLeaseWritten(t, f, err)
	})

	t.Run("before the lease's write, the elapsed clock passes the lease", func(t *testing.T) {
		f, second := markedAndLeft(t)
		second.lease = time.Second
		done := atTheNextAttempt(second, func() { time.Sleep(1100 * time.Millisecond) })
		err := f.work(t, second)
		if !done.Load() {
			t.Fatal("the worker did not look at the next attempt")
		}
		requireNoLeaseWritten(t, f, err)
	})

	// afterTheLeasesWrite runs do in the store's answer to the worker's
	// write of its lease, and returns how many reads and listings the store
	// had answered by then.
	afterTheLeasesWrite := func(f *sealedFinishFixture, do func()) func() (int, int) {
		var mu sync.Mutex
		gets, lists := -1, -1
		var once atomic.Bool
		f.hooks.setAfterPut(func(name string) error {
			if name == f.name && once.CompareAndSwap(false, true) {
				do()
				f.store.mu.Lock()
				g, l := len(f.store.gets), len(f.store.lists)
				f.store.mu.Unlock()
				mu.Lock()
				gets, lists = g, l
				mu.Unlock()
			}
			return nil
		})
		return func() (int, int) {
			mu.Lock()
			defer mu.Unlock()
			return gets, lists
		}
	}
	requireNothingAfterTheLease := func(t *testing.T, f *sealedFinishFixture, err error, seen func() (int, int)) {
		t.Helper()
		f.hooks.clearHooks()
		if !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		gets, lists := seen()
		if gets < 0 {
			t.Fatal("the worker did not write its lease")
		}
		f.store.mu.Lock()
		after := slices.Clone(f.store.gets[gets:])
		listed := len(f.store.lists) - lists
		f.store.mu.Unlock()
		if len(after) != 0 || listed != 0 {
			t.Fatalf("after its lease ran out the worker read %q and listed %d times", after, listed)
		}
		if puts, _, deletes := f.writes(); len(puts) != 1 || len(deletes) != 0 {
			t.Fatalf("the worker wrote %q, deleted %q", puts, deletes)
		}
	}

	t.Run("in the lease's write, the service clock passes the lease", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		clearStoreActivity(f.store)
		seen := afterTheLeasesWrite(f, func() { f.serviceClock.advance(2*time.Minute + time.Second) })
		err := f.work(t, f.service)
		requireNothingAfterTheLease(t, f, err, seen)
	})

	t.Run("in the lease's write, the elapsed clock passes the lease", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		f.service.lease = time.Second
		clearStoreActivity(f.store)
		seen := afterTheLeasesWrite(f, func() { time.Sleep(1100 * time.Millisecond) })
		err := f.work(t, f.service)
		requireNothingAfterTheLease(t, f, err, seen)
	})
}

// A worker that takes a job with an item without an answer just before the
// hard end gives its lease back across the hard end, until 45 seconds after
// it: the release asks the permission, the clearance, the lease and the
// generation, but not the hard end. Another worker takes the job at that
// time and finishes it.
func TestSealedFinishReleasesTheLeaseAcrossTheHardEnd(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	f.storeAnswer(t, f.service, 0)
	f.passTo(t, f.end()-1)
	first := f.service
	// The release waits for the record's write gap, in which the hard end
	// comes.
	first.managedWait = func(ctx context.Context, d time.Duration) error {
		f.clocks.advance(d)
		f.serviceClock.advance(d)
		f.store.advance(d)
		return ctx.Err()
	}
	if err := f.work(t, first); err != nil {
		t.Fatalf("the first worker: %v", err)
	}
	if f.now() < f.end() {
		t.Fatal("the release did not cross the hard end")
	}
	record := f.record(t)
	if record.LeaseOwner != "" || record.LeaseUntil != 0 || record.NextAttemptAt != f.end()+sealedFinishGraceSeconds {
		t.Fatalf("the lease was not given back until 45 seconds after the hard end: %+v", record)
	}

	second := f.newWorker(t, "batch_worker_sealed_2")
	f.passTo(t, f.end()+sealedFinishGraceSeconds, second)
	if err := f.work(t, second); err != nil {
		t.Fatalf("the second worker: %v", err)
	}
	f.requireFinished(t, sealedFinishWant{
		status: sealedfmt.StatusExpired, completed: 1, failed: 1,
		usage:       sealedfmt.Usage{PromptTokens: 10, CompletionTokens: 5, CostMicrodollars: 1500},
		finalizedAt: f.now(), endedAt: f.end(),
	})
}

// A release that crosses the hard end is asked for everything but the hard
// end: the permission, the clearance, the lease's time and the lease's
// generation. Each refused in the wait that paces the release, once the hard
// end has come, keeps the release from being written: the record stays as
// the first worker's lease left it, or as the write that came first left it.
func TestSealedFinishReleaseAcrossTheHardEndAsksTheRest(t *testing.T) {
	cases := []struct {
		name   string
		refuse func(t *testing.T, f *sealedFinishFixture)
		want   error
	}{
		{"the permission has ended", func(_ *testing.T, f *sealedFinishFixture) {
			f.clocks.advanceRunning(heldPermissionFor + time.Second)
		}, errHeldKeyUnavailable},
		{"the look for the marker is older than 90 seconds", func(_ *testing.T, f *sealedFinishFixture) {
			f.clocks.advanceRunning(heldClearFor + time.Second)
		}, errHeldNotClear},
		{"the lease has run out on the service clock", func(_ *testing.T, f *sealedFinishFixture) {
			f.serviceClock.advance(2*time.Minute + time.Second)
		}, errLeaseLost},
		{"another write of the record came first", func(t *testing.T, f *sealedFinishFixture) {
			data, _ := f.data(t, f.name)
			putUnseen(f.store, f.name, data)
		}, errLeaseLost},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			f.storeAnswer(t, f.service, 0)
			f.passTo(t, f.end()-1)
			first := f.service
			var refused atomic.Bool
			var kept []byte
			var keptAt int64
			first.managedWait = func(ctx context.Context, d time.Duration) error {
				f.clocks.advance(d)
				f.serviceClock.advance(d)
				f.store.advance(d)
				if f.now() >= f.end() && refused.CompareAndSwap(false, true) {
					c.refuse(t, f)
					kept, keptAt = f.data(t, f.name)
				}
				return ctx.Err()
			}
			if err := f.work(t, first); !errors.Is(err, c.want) {
				t.Fatalf("the first worker: %v, want %v", err, c.want)
			}
			if !refused.Load() {
				t.Fatal("the release did not wait past the hard end")
			}
			if data, at := f.data(t, f.name); at != keptAt || !bytes.Equal(data, kept) {
				t.Fatalf("the release was written at %d over the record at %d", at, keptAt)
			}
		})
	}
}

// requireVisibleStatus checks the status and finalized_at of a create's
// answer.
func requireVisibleStatus(t *testing.T, status int, answer []byte, apiErr *APIError, want string, finalizedAt *int64) {
	t.Helper()
	if apiErr != nil || status != http.StatusOK {
		t.Fatalf("the create: %d %#v", status, apiErr)
	}
	var members struct {
		Status      string          `json:"status"`
		FinalizedAt json.RawMessage `json:"finalized_at"`
	}
	if err := json.Unmarshal(answer, &members); err != nil {
		t.Fatal(err)
	}
	wantAt := "null"
	if finalizedAt != nil {
		wantAt = fmt.Sprint(*finalizedAt)
	}
	if members.Status != want || string(members.FinalizedAt) != wantAt {
		t.Fatalf("the create answers status %q, finalized_at %s, want %q, %s", members.Status, members.FinalizedAt, want, wantAt)
	}
}

// The status and finalized_at that the active record of a sealed job shows:
// one marked expired shows finalizing with no finalized_at, even if the
// record carries a time; every other active record shows its own.
func TestSealedActiveBatch(t *testing.T) {
	at := int64(1_800_000_000)
	cases := []struct {
		name       string
		status     string
		wantStatus string
		wantAt     bool
	}{
		{"marked expired", StatusExpired, StatusFinalizing, false},
		{"at finalizing", StatusFinalizing, StatusFinalizing, true},
		{"in progress", StatusInProgress, StatusInProgress, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			shown := sealedActiveBatch(Batch{Status: c.status, FinalizedAt: &at})
			status, finalizedAt := shown.Status, shown.FinalizedAt
			if status != c.wantStatus {
				t.Fatalf("status %q, want %q", status, c.wantStatus)
			}
			if c.wantAt != (finalizedAt != nil) || (finalizedAt != nil && *finalizedAt != at) {
				t.Fatalf("finalized_at %v, want the record's: %v", finalizedAt, c.wantAt)
			}
		})
	}
}

// The expired mark that a finisher writes into the active record before
// its error answers is the finisher's own: until the summary exists, an
// answer made from the active record shows such a job as finalizing, with
// no finalized_at. The finished record shows its status and time.
func TestSealedFinishShowsTheExpiredMarkAsFinalizing(t *testing.T) {
	stopAfterTheMark := func(t *testing.T, f *sealedFinishFixture) {
		t.Helper()
		var once atomic.Bool
		f.hooks.setBeforePut(func(name string) error {
			if name == f.answerAt[1] && once.CompareAndSwap(false, true) {
				return errFinishStop
			}
			return nil
		})
		if err := f.work(t, f.service); !errors.Is(err, errFinishStop) {
			t.Errorf("the worker: %v", err)
		}
		f.hooks.clearHooks()
		if f.record(t).Status != StatusExpired || f.has(f.summaryAt) {
			t.Error("the job is not marked expired without a summary")
		}
	}
	finishedAt := func(t *testing.T, f *sealedFinishFixture) *int64 {
		t.Helper()
		data, _ := f.data(t, f.summaryAt)
		summary, err := sealedfmt.ParseSummary(data)
		if err != nil {
			t.Fatal(err)
		}
		return &summary.FinalizedAt
	}

	t.Run("a create of the job again, after the mark and after the summary", func(t *testing.T) {
		f := newSealedFinishFixture(t, 3)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		stopAfterTheMark(t, f)
		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", f.body)
		requireVisibleStatus(t, status, answer, apiErr, StatusFinalizing, nil)
		if !bytes.Contains(answer, []byte(`"status":"finalizing"`)) {
			t.Fatalf("the answer %s does not say finalizing", answer)
		}

		next := f.newWorker(t, "batch_worker_sealed_2")
		f.passTo(t, f.now()+int64((2*time.Minute+time.Second)/time.Second), next)
		if err := f.work(t, next); err != nil {
			t.Fatalf("the next worker: %v", err)
		}
		status, answer, apiErr = f.service.CreateSealed(t.Context(), "owner", f.body)
		requireVisibleStatus(t, status, answer, apiErr, StatusExpired, finishedAt(t, f))
	})

	// A create of the same body whose create-only write of the record is
	// refused answers from the record it finds: the active record, or the
	// finished record once the job is finished.
	stalledCreate := func(t *testing.T, during func(f *sealedFinishFixture)) (*sealedFinishFixture, int, []byte, *APIError) {
		t.Helper()
		f := newSealedFinishWorld(t, 3)
		ctx := t.Context()
		var stalled atomic.Bool
		f.hooks.setBeforePut(func(name string) error {
			if name != f.name || !stalled.CompareAndSwap(false, true) {
				return nil
			}
			status, _, apiErr := f.service.CreateSealed(ctx, "owner", f.body)
			if apiErr != nil || status != http.StatusAccepted {
				t.Errorf("the other create: %d %#v", status, apiErr)
				return nil
			}
			f.keepCreated(t)
			f.storeAnswer(t, f.service, 0)
			f.passTo(t, f.end()+sealedFinishGraceSeconds)
			during(f)
			return nil
		})
		status, answer, apiErr := f.service.CreateSealed(ctx, "owner", f.body)
		f.hooks.clearHooks()
		if t.Failed() {
			t.FailNow()
		}
		return f, status, answer, apiErr
	}

	t.Run("a create whose record write is refused by the marked active record", func(t *testing.T) {
		f, status, answer, apiErr := stalledCreate(t, func(f *sealedFinishFixture) {
			stopAfterTheMark(t, f)
		})
		requireVisibleStatus(t, status, answer, apiErr, StatusFinalizing, nil)
		if f.record(t).Status != StatusExpired {
			t.Fatal("the active record is not marked expired")
		}
	})

	t.Run("a create whose record write is refused, and the job finished before it looks", func(t *testing.T) {
		f, status, answer, apiErr := stalledCreate(t, func(f *sealedFinishFixture) {
			// Once the create's write is refused, the job is finished before
			// the create reads the active record.
			var once atomic.Bool
			f.hooks.setBeforeGet(func(_ context.Context, name string) error {
				if name != f.name || !once.CompareAndSwap(false, true) {
					return nil
				}
				if err := f.work(t, f.service); err != nil {
					t.Errorf("the worker: %v", err)
				}
				return nil
			})
		})
		if f.has(f.name) || !f.has(terminalJobName(f.id)) {
			t.Fatal("the job was not finished before the create looked")
		}
		requireVisibleStatus(t, status, answer, apiErr, StatusExpired, finishedAt(t, f))
	})
}

// A summary that names another job, header, count or epoch than the job's is
// not the job's summary, whoever signed it: the finisher tells so by those
// four alone, before it signs anything to compare, and signs only its own
// summary.
func TestSealedFinishChecksASummarysIdentityBeforeSigning(t *testing.T) {
	cases := []struct {
		name   string
		change func(s *sealedfmt.Summary)
	}{
		{"another batch", func(s *sealedfmt.Summary) { s.BatchID = heldTestID }},
		{"another header", func(s *sealedfmt.Summary) { s.HeaderHash[0] ^= 1 }},
		{"another count", func(s *sealedfmt.Summary) { s.Count++ }},
		{"another epoch", func(s *sealedfmt.Summary) { s.Epoch[0] ^= 1 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			f.runItems(t, f.service)
			now := f.now()
			summary := f.summaryOf(sealedFinishWant{
				status: sealedfmt.StatusCompleted, completed: 2,
				usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
				finalizedAt: now, endedAt: now,
			})
			c.change(&summary)
			putUnseen(f.store, f.summaryAt, mustSummary(t, summary, f.sign))
			var once atomic.Bool
			f.hooks.setBeforePut(func(name string) error {
				if name == f.summaryAt && once.CompareAndSwap(false, true) {
					return errFinishStop
				}
				return nil
			})
			signatures := f.signatures()
			if err := f.work(t, f.service); !errors.Is(err, errFinishStop) {
				t.Fatalf("the worker did not stop at its summary: %v", err)
			}
			f.hooks.clearHooks()
			if signed := f.signatures() - signatures; signed != 1 {
				t.Fatalf("%d signatures, want only the worker's own summary", signed)
			}
		})
	}
}

// A summary of the job that lands just before the worker's create-only
// write of its own, canonical but with counts that are not the ones its
// signature was made over, is not the job's summary: the worker finishes
// nothing and deletes nothing from it, and the next turn writes the
// worker's summary over it at its generation.
func TestSealedFinishRefusesACompetingSummaryWithAStaleSignature(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	f.runItems(t, f.service)
	now := f.now()
	want := sealedFinishWant{
		status: sealedfmt.StatusCompleted, completed: 2,
		usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
		finalizedAt: now, endedAt: now,
	}
	var planted []byte
	var plantedAt int64
	var once atomic.Bool
	f.hooks.setBeforePut(func(name string) error {
		if name != f.summaryAt || !once.CompareAndSwap(false, true) {
			return nil
		}
		parsed, err := sealedfmt.ParseSummary(mustSummary(t, f.summaryOf(want), f.sign))
		if err != nil {
			t.Error(err)
			return nil
		}
		parsed.Completed, parsed.Failed = parsed.Completed-1, parsed.Failed+1
		if planted, err = parsed.Encode(); err != nil {
			t.Error(err)
			return nil
		}
		plantedAt = putUnseen(f.store, f.summaryAt, planted)
		return nil
	})
	clearStoreActivity(f.store)
	err := f.work(t, f.service)
	f.hooks.clearHooks()
	if t.Failed() {
		t.FailNow()
	}
	if !errors.Is(err, errSealedSummaryOther) {
		t.Fatalf("the worker: %v, want the stored summary refused", err)
	}
	if data, at := f.data(t, f.summaryAt); at != plantedAt || !bytes.Equal(data, planted) {
		t.Fatal("the object at the summary's name changed")
	}
	if _, _, deletes := f.writes(); len(deletes) != 0 || f.has(terminalJobName(f.id)) {
		t.Fatalf("the competing summary finished the job: deletions %q", deletes)
	}
	for _, name := range append([]string{inputObjectName(f.id), f.name}, f.answerAt...) {
		if !f.has(name) {
			t.Fatalf("%s was deleted", name)
		}
	}

	clearStoreActivity(f.store)
	if err := f.work(t, f.service); err != nil {
		t.Fatalf("the next turn: %v", err)
	}
	puts, conditions, _ := f.writes()
	index := slices.Index(puts, f.summaryAt)
	if index < 0 || conditions[index] != plantedAt {
		t.Fatalf("the summary was written at %v, want at the generation %d", conditions, plantedAt)
	}
	f.requireFinished(t, want)
	f.requireOneFinalLine(t, sealedfmt.StatusCompleted, 2, 0)
}

// Before the hard end a job with an index that has no answer waits, and the
// finisher returns at the first gap in the listing of the answers, before
// it reads any of them: it writes nothing but the release of its lease, and
// signs nothing, but to tell that a summary at the summary's name, of the
// job, is not signed by the epoch.
func TestSealedFinishDefersBeforeTheHardEnd(t *testing.T) {
	requireDeferred := func(t *testing.T, f *sealedFinishFixture) {
		t.Helper()
		puts, _, deletes := f.writes()
		for _, name := range puts {
			if name != f.name {
				t.Fatalf("%s was written", name)
			}
		}
		if len(deletes) != 0 {
			t.Fatalf("%q were deleted", deletes)
		}
		for _, name := range storeGets(f.store) {
			if slices.Contains(f.answerAt, name) {
				t.Fatalf("%s was read", name)
			}
		}
		if record := f.record(t); record.LeaseUntil != 0 || record.NextAttemptAt != f.end()+sealedFinishGraceSeconds {
			t.Fatalf("the lease was not given back until 45 seconds after the hard end: %+v", record)
		}
	}

	t.Run("an index without an answer", func(t *testing.T) {
		f := newSealedFinishFixture(t, 3)
		f.storeAnswer(t, f.service, 0)
		f.storeAnswer(t, f.service, 1)
		f.passTo(t, f.deadline()+60)
		clearStoreActivity(f.store)
		signatures := f.signatures()
		if err := f.work(t, f.service); err != nil {
			t.Fatalf("the worker: %v", err)
		}
		requireDeferred(t, f)
		if f.signatures() != signatures {
			t.Fatal("something was signed")
		}
	})

	t.Run("a summary of the job that the epoch did not sign", func(t *testing.T) {
		f := newSealedFinishFixture(t, 3)
		f.storeAnswer(t, f.service, 0)
		_, other, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		planted := mustSummary(t, f.summaryOf(sealedFinishWant{status: sealedfmt.StatusExpired, completed: 1, failed: 2}),
			func(message []byte) ([]byte, error) { return ed25519.Sign(other, message), nil })
		generation := putUnseen(f.store, f.summaryAt, planted)
		f.passTo(t, f.deadline()+60)
		clearStoreActivity(f.store)
		signatures := f.signatures()
		if err := f.work(t, f.service); err != nil {
			t.Fatalf("the worker: %v", err)
		}
		requireDeferred(t, f)
		if signed := f.signatures() - signatures; signed != 1 {
			t.Fatalf("%d signatures, want the one that tells the summary is not the epoch's", signed)
		}
		if data, at := f.data(t, f.summaryAt); at != generation || !bytes.Equal(data, planted) {
			t.Fatal("the object at the summary's name changed")
		}
	})
}

// A finish that stopped after the job was marked expired is taken up by a
// worker's own loop (runAvailable), with the create off, once the lease of
// the worker that stopped has ended: that lease, written 45 seconds past
// the hard end, still runs for two minutes, so the loop comes to the job
// 166 seconds past the hard end. This is recovery after a lease ends, not
// the recovery of a job that no worker holds. The claim finds the mark and
// takes the job to finishSealedFound, which writes the error answer and the
// summary and cleans up, running nothing. No line of failure is written.
func TestSealedFinishStoppedAfterTheExpiredMarkIsTakenUpByAWorkersLoop(t *testing.T) {
	f := newSealedFinishFixture(t, 1)
	f.stopAfterTheExpiredMark(t)
	w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
	f.passTo(t, f.now()+int64((2*time.Minute+time.Second)/time.Second), w)
	f.clearLogs()
	if err := w.runAvailable(t.Context()); err != nil {
		t.Fatalf("the worker's loop: %v", err)
	}
	for _, prefix := range []string{"batch.sealed_run_failed ", "batch.process_failed ", "batch.claim_failed "} {
		if lines := f.linesWith(prefix); len(lines) != 0 {
			t.Fatalf("the worker wrote %q", lines)
		}
	}
	f.requireFinished(t, sealedFinishWant{status: sealedfmt.StatusExpired, failed: 1, finalizedAt: f.now(), endedAt: f.end()})
	f.requireOneFinalLine(t, sealedfmt.StatusExpired, 0, 1)
	if calls := f.executor.snapshotCalls(); len(calls) != 0 {
		t.Fatalf("%d items ran", len(calls))
	}
}
