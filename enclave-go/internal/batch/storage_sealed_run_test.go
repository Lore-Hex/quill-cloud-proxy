package batch

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

type sealedExecCall struct {
	lookupHash     string
	endpoint       string
	body           []byte
	idempotencyKey string
	sealedBatchID  string
	sealedIndex    int64
	sealedOK       bool
}

type sealedRunExecutor struct {
	mu    sync.Mutex
	calls []sealedExecCall
	fn    func(context.Context, string, string, []byte, string) (int, string, []byte, error)
}

func (e *sealedRunExecutor) Execute(
	ctx context.Context,
	apiKeyLookupHash string,
	endpoint string,
	body []byte,
	idempotencyKey string,
) (int, string, []byte, error) {
	batchID, index, ok := trustedrouter.SealedItem(ctx)
	e.mu.Lock()
	e.calls = append(e.calls, sealedExecCall{
		lookupHash:     apiKeyLookupHash,
		endpoint:       endpoint,
		body:           append([]byte(nil), body...),
		idempotencyKey: idempotencyKey,
		sealedBatchID:  batchID,
		sealedIndex:    index,
		sealedOK:       ok,
	})
	fn := e.fn
	e.mu.Unlock()
	if fn != nil {
		return fn(ctx, apiKeyLookupHash, endpoint, body, idempotencyKey)
	}
	return http.StatusOK, "req-sealed", []byte(`{"id":"chatcmpl-sealed","usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1500}}`), nil
}

func (e *sealedRunExecutor) snapshotCalls() []sealedExecCall {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]sealedExecCall(nil), e.calls...)
}

type failingNativeAuthorizer struct{ t *testing.T }

func (a failingNativeAuthorizer) Authorize(context.Context, string, string, []byte, string) (NativeAuthorization, error) {
	a.t.Errorf("sealed run called NativeAuthorizer.Authorize")
	return NativeAuthorization{}, errors.New("unexpected native authorize")
}

func (a failingNativeAuthorizer) Settle(context.Context, NativeAuthorization, NativeUsage) (Usage, error) {
	a.t.Errorf("sealed run called NativeAuthorizer.Settle")
	return Usage{}, errors.New("unexpected native settle")
}

func (a failingNativeAuthorizer) Refund(context.Context, NativeAuthorization, int, string, time.Duration) (NativeRefund, error) {
	a.t.Errorf("sealed run called NativeAuthorizer.Refund")
	return NativeRefund{}, errors.New("unexpected native refund")
}

type failingNativeProvider struct{ t *testing.T }

func (p failingNativeProvider) Name() string { return "parasail" }

func (p failingNativeProvider) Supports(string) bool {
	p.t.Errorf("sealed run called NativeProvider.Supports")
	return false
}

func (p failingNativeProvider) Submit(context.Context, string, string, string, []NativeProviderRequest, bool) (NativeProviderJob, error) {
	p.t.Errorf("sealed run called NativeProvider.Submit")
	return NativeProviderJob{}, errors.New("unexpected native submit")
}

func (p failingNativeProvider) Recover(context.Context, string) (NativeProviderJob, error) {
	p.t.Errorf("sealed run called NativeProvider.Recover")
	return NativeProviderJob{}, errors.New("unexpected native recover")
}

func (p failingNativeProvider) Poll(context.Context, NativeProviderJob) (NativeProviderPoll, error) {
	p.t.Errorf("sealed run called NativeProvider.Poll")
	return NativeProviderPoll{}, errors.New("unexpected native poll")
}

func (p failingNativeProvider) Results(context.Context, NativeProviderJob, func(NativeProviderResult) error) error {
	p.t.Errorf("sealed run called NativeProvider.Results")
	return errors.New("unexpected native results")
}

func (p failingNativeProvider) Cancel(context.Context, NativeProviderJob) error {
	p.t.Errorf("sealed run called NativeProvider.Cancel")
	return errors.New("unexpected native cancel")
}

func (p failingNativeProvider) Cleanup(context.Context, NativeProviderJob) error {
	p.t.Errorf("sealed run called NativeProvider.Cleanup")
	return errors.New("unexpected native cleanup")
}

type duplicateListStore struct {
	*fakeTimedStore
	dupPrefix string
}

func (s *duplicateListStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	objects, next, err := s.fakeTimedStore.List(ctx, prefix, limit, pageToken)
	if err != nil {
		return nil, "", err
	}
	if prefix == s.dupPrefix && len(objects) > 0 {
		objects = append(objects, objects[0])
	}
	return objects, next, nil
}

// sealedRunFixture is a schema 2 sealed managed job fixture with a real HPKE
// result key pair and a real Ed25519 signing key behind fakeSealedKeyring.
type sealedRunFixture struct {
	service      *Service
	store        *fakeTimedStore
	clocks       *fakeClocks
	keys         *fakeKeyring
	sealed       *fakeSealedKeyring
	executor     *sealedRunExecutor
	resultSuite  string
	resultKey    hpke.PrivateKey
	id           string
	name         string
	manifestName string
	managed      job
	held         *heldJob
	logMu        sync.Mutex
	logs         []string
}

func defaultSealedRunRequests() []Request {
	return []Request{
		{CustomID: "item-0", Body: json.RawMessage(`{"messages":[{"role":"user","content":"zero"}]}`)},
		{CustomID: "item-1", Body: json.RawMessage(`{"messages":[{"role":"user","content":"one"}]}`)},
		{CustomID: "item-2", Body: json.RawMessage(`{"messages":[{"role":"user","content":"two"}]}`)},
	}
}

func newSealedRunFixture(t *testing.T) *sealedRunFixture {
	t.Helper()
	return newSealedRunFixtureWith(t, defaultSealedRunRequests(), 4)
}

func newSealedRunFixtureWith(t *testing.T, requests []Request, concurrency int) *sealedRunFixture {
	t.Helper()
	resultKey, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	clocks := newFakeClocks()
	f := &sealedRunFixture{
		store:        newFakeTimedStore(),
		clocks:       clocks,
		keys:         newFakeKeyring(heldTestEpoch),
		sealed:       newFakeSealedKeyring(t, clocks.clocks().Custody().Unix()),
		executor:     &sealedRunExecutor{},
		resultSuite:  sealedfmt.SuiteX25519,
		resultKey:    resultKey,
		id:           heldTestID,
		name:         activeJobName(heldTestID),
		manifestName: manifestObjectName(heldTestID),
	}
	f.service, err = New(Options{
		Store:                 f.store,
		Protector:             noCloudProtector{t},
		Keys:                  allowKeys{"owner": true, "other": true},
		Executor:              f.executor,
		NativeAuthorizer:      failingNativeAuthorizer{t},
		NativeProviders:       []NativeProvider{failingNativeProvider{t}},
		NativeSubmitProviders: []string{"parasail"},
		WorkerID:              "batch_worker_sealed_1",
		Concurrency:           concurrency,
		LeaseDuration:         2 * time.Minute,
		Now:                   f.clocks.clocks().Custody,
		Logf:                  f.logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.service.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	if err := f.service.ConfigureHeldStorage(HeldRuntime{
		Keys:   f.keys,
		Sealed: f.sealed,
		Signer: f.sealed,
		Clocks: f.clocks.clocks(),
	}); err != nil {
		t.Fatal(err)
	}
	f.service.storage.marks.writeAll(t.Context())

	owner := trustedrouter.LookupHash("owner")
	createdAt := f.clocks.clocks().Custody().Unix()
	var headerHash [sealedfmt.HashSize]byte
	headerHash[0] = 0x55
	headerHash[31] = 0xaa

	req := CreateRequest{
		Endpoint: "/v1/chat/completions",
		Model:    "openai/gpt-4o-mini",
		Requests: requests,
	}
	m := sealedfmt.Manifest{
		BatchID:       f.id,
		Kind:          format3.KindManaged,
		Sealed:        true,
		Owner:         owner,
		Endpoint:      req.Endpoint,
		Model:         req.Model,
		Count:         int64(len(requests)),
		CreatedAt:     createdAt,
		DeadlineBound: createdAt + sealedManagedDeadlineSeconds,
		Epoch:         heldTestEpoch,
		EndBound:      createdAt + sealedManagedEndSeconds,
		Seal: &sealedfmt.ManifestSeal{
			HeaderHash:  headerHash,
			ResultSuite: f.resultSuite,
			ResultKey:   resultKey.PublicKey().Bytes(),
		},
	}

	writer := &heldProtector{keys: &permittedKeys{keyring: f.keys, permissions: f.service.storage.marks.permissions}}
	manifestBytes, h, err := writer.sealSealedManifest(m, f.manifestName)
	if err != nil {
		t.Fatal(err)
	}
	f.held = h
	f.putRaw(t, f.manifestName, manifestBytes)

	inputPlain, err := json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: requests})
	if err != nil {
		t.Fatal(err)
	}
	inputSealed, err := writer.seal(h, inputObjectName(f.id), inputPlain)
	if err != nil {
		t.Fatal(err)
	}
	f.putRaw(t, inputObjectName(f.id), inputSealed)

	f.managed = newJob(f.id, owner, req, time.Unix(createdAt, 0))
	f.managed.Sealed = true
	f.managed.EndBound = endBound(m.EndBound)
	recordPlain, err := json.Marshal(f.managed)
	if err != nil {
		t.Fatal(err)
	}
	recordEnv, err := writer.sealRecord(h, f.name, recordPlain)
	if err != nil {
		t.Fatal(err)
	}
	f.putRaw(t, f.name, recordEnv)
	return f
}

func (f *sealedRunFixture) putRaw(t *testing.T, name string, data []byte) {
	t.Helper()
	cond := PutCondition{Generation: 0}
	if obj, err := f.store.Get(t.Context(), name); err == nil {
		cond.Generation = obj.Generation
	}
	if _, err := f.store.Put(t.Context(), name, data, cond); err != nil {
		t.Fatal(err)
	}
}

func (f *sealedRunFixture) logf(format string, args ...any) {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
}

func (f *sealedRunFixture) logLines() []string {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	return append([]string(nil), f.logs...)
}

func (f *sealedRunFixture) clearLogs() {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	f.logs = nil
}

// openWorkerOp opens the stored sealed job record and gives the operation a
// fresh clearance, as loadJob does for a worker (openRecord, then
// bindOperation's worker half), without the claim's lease, which a test
// writes itself.
func (f *sealedRunFixture) openWorkerOp(t *testing.T, svc *Service) (job, *storageOperation, int64) {
	t.Helper()
	stored, err := f.store.Get(t.Context(), f.name)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := svc.loadSealedJob(t.Context(), stored)
	if err != nil {
		t.Fatalf("loadSealedJob: %v", err)
	}
	op := loaded.storage
	op.clear = svc.looks.clearance(op.job.batchID)
	if err := op.clear.look(t.Context()); err != nil {
		t.Fatalf("clearance look: %v", err)
	}
	if err := op.check(); err != nil {
		t.Fatalf("op.check: %v", err)
	}
	return loaded, op, stored.Generation
}

// claimForRun writes a fresh lease onto the active record and returns the
// claimed job, bound worker operation, and updated generation.
func (f *sealedRunFixture) claimForRun(t *testing.T, svc *Service) (job, *storageOperation, int64) {
	t.Helper()
	loaded, op, gen := f.openWorkerOp(t, svc)
	loaded.Status = StatusInProgress
	svc.setLease(&loaded, svc.sampleLease())
	encoded, err := json.Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := svc.putObject(storageContext(t.Context(), op), f.name, encoded, PutCondition{Generation: gen})
	if err != nil {
		t.Fatalf("claim write: %v", err)
	}
	return loaded, op, updated.Generation
}

// storedItemState opens the stored state of index as the worker that takes
// the job next does, under an operation of its own: the run's operation ended
// with the run's lease.
func (f *sealedRunFixture) storedItemState(t *testing.T, index int) itemState {
	t.Helper()
	_, op, _ := f.openWorkerOp(t, f.service)
	state, repair, err := f.service.loadOneSealedItemState(t.Context(), op, f.id, index)
	if err != nil {
		t.Fatalf("the stored state of item %d does not open: %v", index, err)
	}
	if repair != nil {
		t.Fatalf("item %d has no stored state", index)
	}
	return state
}

func (f *sealedRunFixture) newSecondService(t *testing.T, exec Executor, concurrency int) *Service {
	t.Helper()
	svc, err := New(Options{
		Store:                 f.store,
		Protector:             noCloudProtector{t},
		Keys:                  allowKeys{"owner": true, "other": true},
		Executor:              exec,
		NativeAuthorizer:      failingNativeAuthorizer{t},
		NativeProviders:       []NativeProvider{failingNativeProvider{t}},
		NativeSubmitProviders: []string{"parasail"},
		WorkerID:              "batch_worker_sealed_2",
		Concurrency:           concurrency,
		LeaseDuration:         2 * time.Minute,
		Now:                   f.clocks.clocks().Custody,
		Logf:                  f.logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	if err := svc.ConfigureHeldStorage(HeldRuntime{
		Keys:   f.keys,
		Sealed: f.sealed,
		Signer: f.sealed,
		Clocks: f.clocks.clocks(),
	}); err != nil {
		t.Fatal(err)
	}
	svc.storage.marks.writeAll(t.Context())
	return svc
}

// TestSealedAnswerPlaintextAndState: plaintext equals json.Marshal
// of Result for a response and for every error object executeItem builds; an
// oversize result turns into response_too_large with a charged failed state.
func TestSealedAnswerPlaintextAndState(t *testing.T) {
	f := newSealedRunFixture(t)
	owner := trustedrouter.LookupHash("owner")

	cases := []struct {
		name      string
		exec      func(context.Context, string, string, []byte, string) (int, string, []byte, error)
		wantFail  bool
		wantUsage Usage
	}{
		{
			name: "success response",
			exec: func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
				return http.StatusOK, "req-ok", []byte(`{"id":"cmpl-1","choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":12,"completion_tokens":8,"cost_microdollars":3000}}`), nil
			},
			wantFail: false,
			wantUsage: Usage{
				PromptTokens:     12,
				CompletionTokens: 8,
				TotalTokens:      20,
				Cost:             0.003,
				CostMicrodollars: 3000,
			},
		},
		{
			name: "transport error",
			exec: func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
				return 0, "", nil, errors.New("dial timeout")
			},
			wantFail: true,
		},
		{
			name: "http error with json error body",
			exec: func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
				return http.StatusBadRequest, "req-400", []byte(`{"error":{"message":"bad model","type":"invalid_request_error","code":"model_not_found"}}`), nil
			},
			wantFail: true,
		},
		{
			name: "http error with plain body",
			exec: func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
				return http.StatusBadGateway, "req-502", []byte(`upstream unavailable`), nil
			},
			wantFail: true,
		},
		{
			name: "invalid upstream json",
			exec: func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
				return http.StatusOK, "req-badjson", []byte(`{not-json`), nil
			},
			wantFail: true,
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.executor.fn = tc.exec
			req := Request{CustomID: fmt.Sprintf("cid-%d", i), Body: json.RawMessage(`{"messages":[]}`)}
			res := f.service.executeItem(t.Context(), f.managed, owner, i, req)

			wantPlain, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			gotPlain, state, err := sealedAnswerPlaintextAndState(res)
			if err != nil {
				t.Fatalf("sealedAnswerPlaintextAndState: %v", err)
			}
			if !bytes.Equal(gotPlain, wantPlain) {
				t.Fatalf("plaintext = %s, want %s", gotPlain, wantPlain)
			}
			if !state.finished || state.failed != tc.wantFail || state.usage != tc.wantUsage {
				t.Fatalf("state = %+v, want finished=true failed=%v usage=%+v", state, tc.wantFail, tc.wantUsage)
			}
		})
	}

	t.Run("oversize result becomes charged response_too_large failure", func(t *testing.T) {
		usage := Usage{
			PromptTokens:     100,
			CompletionTokens: 50,
			TotalTokens:      150,
			Cost:             0.0042,
			CostMicrodollars: 4200,
		}
		oversizeResult := Result{
			ID:       resultID(f.id, "big-item"),
			CustomID: "big-item",
			Response: &ResultResponse{
				StatusCode: http.StatusOK,
				RequestID:  "req-big",
				Body:       map[string]any{"data": strings.Repeat("a", sealedfmt.MaxAnswerPlaintextBytes)},
			},
			Usage: usage,
		}
		raw, err := json.Marshal(oversizeResult)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) <= sealedfmt.MaxAnswerPlaintextBytes {
			t.Fatalf("test fixture result not oversize: %d <= %d", len(raw), sealedfmt.MaxAnswerPlaintextBytes)
		}

		plaintext, state, err := sealedAnswerPlaintextAndState(oversizeResult)
		if err != nil {
			t.Fatalf("sealedAnswerPlaintextAndState: %v", err)
		}
		if len(plaintext) > sealedfmt.MaxAnswerPlaintextBytes {
			t.Fatalf("oversize fallback still exceeds limit: %d", len(plaintext))
		}
		var decoded Result
		if err := json.Unmarshal(plaintext, &decoded); err != nil {
			t.Fatalf("unmarshal fallback plaintext: %v", err)
		}
		wantErr := map[string]any{
			"message": "the response is too large to seal",
			"type":    "server_error",
			"code":    "response_too_large",
		}
		if decoded.ID != oversizeResult.ID || decoded.CustomID != oversizeResult.CustomID ||
			decoded.Response != nil || !reflect.DeepEqual(decoded.Error, wantErr) {
			t.Fatalf("decoded fallback = %+v, want ID=%q CustomID=%q Response=nil Error=%+v",
				decoded, oversizeResult.ID, oversizeResult.CustomID, wantErr)
		}
		if !state.finished || !state.failed || state.usage != usage {
			t.Fatalf("oversize state = %+v, want finished=true failed=true usage=%+v", state, usage)
		}
		agg := aggregateUsageStates([]itemState{state})
		if agg.PromptTokens != 100 || agg.CompletionTokens != 50 || agg.CostMicrodollars != 4200 {
			t.Fatalf("aggregateUsageStates = %+v, want charged failure counted", agg)
		}

		// Pin that itemStateCheckpoint never holds custom_id or API keys.
		stateJSON, err := marshalItemStateCheckpoint(state)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(stateJSON, []byte("big-item")) || bytes.Contains(stateJSON, []byte("custom_id")) {
			t.Fatalf("item state leaked custom_id: %s", stateJSON)
		}
	})
}

// TestHeldProtectorItemState: binding to job, index, owner, and the
// separate state object's name, and refusal once permission ends.
func TestHeldProtectorItemState(t *testing.T) {
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	p := f.service.storage.protector

	state := itemState{
		finished: true,
		failed:   false,
		usage: Usage{
			PromptTokens:     25,
			CompletionTokens: 15,
			TotalTokens:      40,
			Cost:             0.002,
			CostMicrodollars: 2000,
		},
	}
	plain, err := marshalItemStateCheckpoint(state)
	if err != nil {
		t.Fatal(err)
	}

	// The held files build the state object's name themselves: it is the
	// name itemStateName gives, for every index a job can have, and there is
	// none outside them.
	for _, index := range []int{0, 1, 9, 10, 4096, sealedfmt.MaxRequests - 1} {
		gotName, err := heldItemStateName(f.id, index)
		if err != nil || gotName != itemStateName(f.id, index) {
			t.Fatalf("heldItemStateName(%d) = (%q, %v), want %q", index, gotName, err, itemStateName(f.id, index))
		}
	}
	for _, index := range []int{-1, sealedfmt.MaxRequests} {
		if gotName, err := heldItemStateName(f.id, index); err == nil {
			t.Fatalf("heldItemStateName(%d) = %q, want an error", index, gotName)
		}
	}

	artifact, err := p.sealItemState(op.job, 1, plain)
	if err != nil {
		t.Fatalf("sealItemState: %v", err)
	}
	opened, err := p.openItemState(op.job, 1, artifact)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("openItemState = (%q, %v), want %q", opened, err, plain)
	}

	// Same encoded bytes stand at the separate state object's name.
	encoded, err := artifact.Encode()
	if err != nil {
		t.Fatal(err)
	}
	viaOpen, err := p.open(t.Context(), op.job, itemStateName(f.id, 1), encoded)
	if err != nil || !bytes.Equal(viaOpen, plain) {
		t.Fatalf("open at itemStateName = (%q, %v), want %q", viaOpen, err, plain)
	}

	// Refused under another index.
	if _, err := p.openItemState(op.job, 0, artifact); !errors.Is(err, errHeldArtifact) {
		t.Errorf("openItemState wrong index = %v, want errHeldArtifact", err)
	}
	if _, err := p.openItemState(op.job, 2, artifact); !errors.Is(err, errHeldArtifact) {
		t.Errorf("openItemState wrong index 2 = %v, want errHeldArtifact", err)
	}

	// Refused under another job.
	otherJob := *op.job
	otherJob.batchID = heldOtherID
	if _, err := p.openItemState(&otherJob, 1, artifact); !errors.Is(err, errHeldArtifact) {
		t.Errorf("openItemState wrong job = %v, want errHeldArtifact", err)
	}

	// Refused under another owner.
	otherOwner, _ := op.job.forCaller(heldOtherOwner)
	if _, err := p.openItemState(otherOwner, 1, artifact); !errors.Is(err, errHeldArtifact) {
		t.Errorf("openItemState wrong owner = %v, want errHeldArtifact", err)
	}

	// Refused under any other object name.
	for _, wrongName := range []string{
		itemResultName(f.id, 1),
		itemStateName(f.id, 0),
		inputObjectName(f.id),
	} {
		if _, err := p.open(t.Context(), op.job, wrongName, encoded); !errors.Is(err, errHeldArtifact) {
			t.Errorf("open under %q = %v, want errHeldArtifact", wrongName, err)
		}
	}

	// Permission ended: seals and opens nothing, without touching the keyring.
	f.clocks.advanceRunning(heldPermissionFor)
	_, wrapsBefore, unwrapsBefore, _ := f.keys.counts()
	if _, err := p.sealItemState(op.job, 1, plain); !errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("sealItemState after permission ended = %v, want errHeldKeyUnavailable", err)
	}
	if _, err := p.openItemState(op.job, 1, artifact); !errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("openItemState after permission ended = %v, want errHeldKeyUnavailable", err)
	}
	_, wrapsAfter, unwrapsAfter, _ := f.keys.counts()
	if wrapsAfter != wrapsBefore || unwrapsAfter != unwrapsBefore {
		t.Errorf("keyring called after permission ended: wraps %d->%d unwraps %d->%d",
			wrapsBefore, wrapsAfter, unwrapsBefore, unwrapsAfter)
	}
}

// TestStoreSealedAnswer: sealing, signing, verification, decryption,
// cross-index/cross-batch/keyring resistance, taken-name handling, and refusal
// after the hard end.
func TestStoreSealedAnswer(t *testing.T) {
	t.Run("seals signs verifies opens and keyring cannot open", func(t *testing.T) {
		f := newSealedRunFixture(t)
		_, op, _ := f.openWorkerOp(t, f.service)

		res := Result{
			ID:       resultID(f.id, "item-1"),
			CustomID: "item-1",
			Response: &ResultResponse{
				StatusCode: http.StatusOK,
				RequestID:  "req-1",
				Body:       map[string]any{"answer": "secret-payload"},
			},
			Usage: Usage{PromptTokens: 11, CompletionTokens: 7, TotalTokens: 18, Cost: 0.001, CostMicrodollars: 1000},
		}
		wantPlain, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}

		state, err := f.service.storeSealedAnswer(t.Context(), op, 1, res)
		if err != nil {
			t.Fatalf("storeSealedAnswer: %v", err)
		}
		if !state.finished || state.failed || state.usage != res.Usage {
			t.Fatalf("returned state = %+v, want finished success with %+v", state, res.Usage)
		}

		answerName, err := sealedfmt.AnswerName(f.id, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		storedAns, err := f.store.Get(t.Context(), answerName)
		if err != nil {
			t.Fatalf("get stored answer: %v", err)
		}
		ans, stateArtifact, err := sealedfmt.ParseStoredAnswer(storedAns.Data)
		if err != nil {
			t.Fatalf("ParseStoredAnswer: %v", err)
		}
		if ans.Index != 1 || ans.Run != "" {
			t.Fatalf("parsed answer = index %d run %q, want 1 \"\"", ans.Index, ans.Run)
		}

		// Separate state object carries the exact same artifact bytes.
		storedState, err := f.store.Get(t.Context(), itemStateName(f.id, 1))
		if err != nil {
			t.Fatalf("get separate state: %v", err)
		}
		wantStateBytes, err := stateArtifact.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(storedState.Data, wantStateBytes) {
			t.Fatalf("separate state bytes differ from answer state member")
		}

		// Signature verifies with the double's public key and opens with the
		// customer's private result key.
		if err := sealedfmt.VerifyAnswer(f.sealed.signingPublicKey(), ans, f.id, op.job.seal.HeaderHash, op.job.manifest.Count, ""); err != nil {
			t.Fatalf("VerifyAnswer: %v", err)
		}
		opened, err := sealedfmt.OpenAnswer(f.resultSuite, f.resultKey, ans, f.id, op.job.seal.HeaderHash, op.job.manifest.Count, "")
		if err != nil {
			t.Fatalf("OpenAnswer: %v", err)
		}
		if !bytes.Equal(opened, wantPlain) {
			t.Fatalf("opened answer = %s, want %s", opened, wantPlain)
		}

		// Does not verify or open under another index or another batch.
		otherIdx := ans
		otherIdx.Index = 2
		if err := sealedfmt.VerifyAnswer(f.sealed.signingPublicKey(), otherIdx, f.id, op.job.seal.HeaderHash, op.job.manifest.Count, ""); err == nil {
			t.Error("VerifyAnswer accepted another index")
		}
		if _, err := sealedfmt.OpenAnswer(f.resultSuite, f.resultKey, otherIdx, f.id, op.job.seal.HeaderHash, op.job.manifest.Count, ""); err == nil {
			t.Error("OpenAnswer opened under another index")
		}
		if err := sealedfmt.VerifyAnswer(f.sealed.signingPublicKey(), ans, heldOtherID, op.job.seal.HeaderHash, op.job.manifest.Count, ""); err == nil {
			t.Error("VerifyAnswer accepted another batch")
		}
		if _, err := sealedfmt.OpenAnswer(f.resultSuite, f.resultKey, ans, heldOtherID, op.job.seal.HeaderHash, op.job.manifest.Count, ""); err == nil {
			t.Error("OpenAnswer opened under another batch")
		}

		// No operation of either keyring double opens the stored answer.
		until, ok := f.service.storage.sealed.keys.until(heldTestEpoch)
		if !ok || !until.lasts() {
			t.Fatal("the keyring checks need a live permission")
		}
		if _, err := f.keys.UnwrapDEK(heldTestEpoch, until, ans.Enc, nil); err == nil {
			t.Error("HeldKeyring.UnwrapDEK opened answer enc")
		}
		if _, err := f.keys.UnwrapDEK(heldTestEpoch, until, ans.Ciphertext, nil); err == nil {
			t.Error("HeldKeyring.UnwrapDEK opened answer ciphertext")
		}
		if _, err := f.service.storage.protector.open(t.Context(), op.job, answerName, storedAns.Data); !errors.Is(err, errHeldArtifact) {
			t.Errorf("heldProtector.open on stored answer = %v, want errHeldArtifact", err)
		}
		if info, err := sealedfmt.AnswerInfo(f.id, op.job.seal.HeaderHash, 1, op.job.manifest.Count, ""); err == nil {
			if opener, err := f.sealed.OpenCreate(heldTestEpoch, until, f.sealed.sealingKeyID(), ans.Enc, info); err == nil {
				if _, err := opener(until, nil, ans.Ciphertext); err == nil {
					t.Error("SealedKeyring.OpenCreate opened answer ciphertext")
				}
			}
		}
	})

	t.Run("taken name counts stored state and drops own result", func(t *testing.T) {
		f := newSealedRunFixture(t)
		_, op, _ := f.openWorkerOp(t, f.service)
		op.setHardEnd(op.job.endBound, f.clocks.clocks().Custody)

		incumbent := Result{
			ID:       resultID(f.id, "item-0"),
			CustomID: "item-0",
			Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "incumbent", Body: map[string]any{"v": 1}},
			Usage:    Usage{PromptTokens: 7, CompletionTokens: 3, TotalTokens: 10, Cost: 0.0005, CostMicrodollars: 500},
		}
		if _, err := f.service.storeSealedAnswer(t.Context(), op, 0, incumbent); err != nil {
			t.Fatalf("store incumbent: %v", err)
		}
		ansName, err := sealedfmt.AnswerName(f.id, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		before, err := f.store.Get(t.Context(), ansName)
		if err != nil {
			t.Fatal(err)
		}

		// Before hard end: second write sees taken name, returns incumbent state,
		// leaves stored answer untouched, writes no batch.hard_end line.
		f.clearLogs()
		late := Result{
			ID:       resultID(f.id, "item-0"),
			CustomID: "item-0",
			Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "late", Body: map[string]any{"v": 2}},
			Usage:    Usage{PromptTokens: 99, CompletionTokens: 88, TotalTokens: 187, Cost: 0.99, CostMicrodollars: 990000},
		}
		gotState, err := f.service.storeSealedAnswer(t.Context(), op, 0, late)
		if err != nil {
			t.Fatalf("second storeSealedAnswer: %v", err)
		}
		if !gotState.finished || gotState.failed || gotState.usage != incumbent.Usage {
			t.Fatalf("taken-name state = %+v, want incumbent %+v", gotState, incumbent.Usage)
		}
		after, err := f.store.Get(t.Context(), ansName)
		if err != nil || after.Generation != before.Generation || !bytes.Equal(after.Data, before.Data) {
			t.Fatal("taken answer was modified")
		}
		for _, line := range f.logLines() {
			if strings.HasPrefix(line, "batch.hard_end ") {
				t.Errorf("unexpected hard_end log before hard end: %s", line)
			}
		}

		// If the hard end passes by the time the taken-name refusal arrives,
		// the stored state still counts and batch.hard_end is written once.
		advanceTo := time.Unix(op.job.endBound, 0).Sub(f.clocks.clocks().Custody()) - time.Second
		f.clocks.advance(advanceTo)
		f.store.advance(advanceTo)
		f.service.storage.marks.writeAll(t.Context())
		if err := op.clear.look(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.clearLogs()
		f.store.beforePut = func(name string) error {
			if name == ansName {
				f.clocks.advanceCustody(time.Second)
			}
			return nil
		}
		gotState, err = f.service.storeSealedAnswer(t.Context(), op, 0, late)
		f.store.beforePut = nil
		if err != nil {
			t.Fatalf("taken-name at hard end: %v", err)
		}
		if gotState.usage != incumbent.Usage {
			t.Fatalf("taken-name state at hard end = %+v, want incumbent %+v", gotState, incumbent.Usage)
		}
		wantLine := fmt.Sprintf("batch.hard_end id=%q kind=managed index=0 what=answer_dropped level=error", f.id)
		if lines := f.logLines(); len(lines) != 1 || lines[0] != wantLine {
			t.Fatalf("logs = %q, want [%q]", lines, wantLine)
		}
	})

	t.Run("after hard end write is refused refusal kept line written once", func(t *testing.T) {
		f := newSealedRunFixture(t)
		_, op, _ := f.openWorkerOp(t, f.service)
		op.setHardEnd(op.job.endBound, f.clocks.clocks().Custody)

		// Move right up to 10s before hard end and refresh marks & clearance
		// so only the hard end triggers when we cross endBound.
		step := time.Unix(op.job.endBound, 0).Sub(f.clocks.clocks().Custody()) - 10*time.Second
		f.clocks.advance(step)
		f.store.advance(step)
		f.service.storage.marks.writeAll(t.Context())
		if err := op.clear.look(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.clocks.advanceCustody(10 * time.Second)
		f.clearLogs()

		res := Result{
			ID:       resultID(f.id, "item-2"),
			CustomID: "item-2",
			Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-2", Body: map[string]any{"ok": true}},
		}
		if _, err := f.service.storeSealedAnswer(t.Context(), op, 2, res); !errors.Is(err, errHardEnd) {
			t.Fatalf("storeSealedAnswer after hard end = %v, want errHardEnd", err)
		}
		ansName, err := sealedfmt.AnswerName(f.id, 2, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Get(t.Context(), ansName); !errors.Is(err, ErrNotFound) {
			t.Fatalf("answer stored after hard end: %v", err)
		}
		if _, err := f.store.Get(t.Context(), itemStateName(f.id, 2)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("state stored after hard end: %v", err)
		}
		wantLine := fmt.Sprintf("batch.hard_end id=%q kind=managed index=2 what=answer_dropped level=error", f.id)
		if lines := f.logLines(); len(lines) != 1 || lines[0] != wantLine {
			t.Fatalf("logs = %q, want [%q]", lines, wantLine)
		}
		// Refusal is kept on the operation.
		if err := op.check(); !errors.Is(err, errHardEnd) {
			t.Fatalf("kept op.check = %v, want errHardEnd", err)
		}
	})

	t.Run("hard end crossed between seal and putObject refuses write and logs once", func(t *testing.T) {
		f := newSealedRunFixture(t)
		_, op, _ := f.openWorkerOp(t, f.service)
		op.setHardEnd(op.job.endBound, f.clocks.clocks().Custody)

		// Advance to 1s before hard end with fresh marks & clearance.
		step := time.Unix(op.job.endBound, 0).Sub(f.clocks.clocks().Custody()) - time.Second
		f.clocks.advance(step)
		f.store.advance(step)
		f.service.storage.marks.writeAll(t.Context())
		if err := op.clear.look(t.Context()); err != nil {
			t.Fatal(err)
		}
		// Advance custody by 1s inside WrapDEK (during sealItemState, right
		// after SealAnswer returned) so putObject's op.check refuses with errHardEnd.
		f.keys.onWrap = func() {
			f.keys.onWrap = nil
			f.clocks.advanceCustody(time.Second)
		}
		f.clearLogs()
		res := Result{
			ID:       resultID(f.id, "item-1"),
			CustomID: "item-1",
			Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-1", Body: map[string]any{"ok": true}},
		}
		if _, err := f.service.storeSealedAnswer(t.Context(), op, 1, res); !errors.Is(err, errHardEnd) {
			t.Fatalf("storeSealedAnswer = %v, want errHardEnd", err)
		}
		ansName, err := sealedfmt.AnswerName(f.id, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Get(t.Context(), ansName); !errors.Is(err, ErrNotFound) {
			t.Fatalf("answer written past hard end: %v", err)
		}
		wantLine := fmt.Sprintf("batch.hard_end id=%q kind=managed index=1 what=answer_dropped level=error", f.id)
		if lines := f.logLines(); len(lines) != 1 || lines[0] != wantLine {
			t.Fatalf("logs = %q, want [%q]", lines, wantLine)
		}
		if err := op.check(); !errors.Is(err, errHardEnd) {
			t.Fatalf("kept refusal = %v, want errHardEnd", err)
		}
	})

	t.Run("permission ended refuses write and stores nothing", func(t *testing.T) {
		f := newSealedRunFixture(t)
		_, op, _ := f.openWorkerOp(t, f.service)
		f.clocks.advanceRunning(heldPermissionFor)
		f.clearLogs()

		res := Result{
			ID:       resultID(f.id, "item-0"),
			CustomID: "item-0",
			Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-0", Body: map[string]any{"ok": true}},
		}
		if _, err := f.service.storeSealedAnswer(t.Context(), op, 0, res); !errors.Is(err, errHeldKeyUnavailable) {
			t.Fatalf("storeSealedAnswer without permission = %v, want errHeldKeyUnavailable", err)
		}
		ansName, err := sealedfmt.AnswerName(f.id, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Get(t.Context(), ansName); !errors.Is(err, ErrNotFound) {
			t.Fatalf("answer stored without permission: %v", err)
		}
		if len(f.logLines()) != 0 {
			t.Fatalf("unexpected logs on permission refusal: %q", f.logLines())
		}
	})
}

// TestSealedSignerConcurrentAndPermission: eight concurrent
// signatures under -race and refusal after permission ends.
func TestSealedSignerConcurrentAndPermission(t *testing.T) {
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	signer := f.service.sealedSigner(op)

	const workers = 8
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			<-start
			msg := fmt.Appendf(nil, "concurrent-message-%d", n)
			sig, err := signer(msg)
			if err != nil {
				errs <- fmt.Errorf("worker %d sign: %w", n, err)
				return
			}
			if len(sig) != ed25519.SignatureSize || !ed25519.Verify(f.sealed.signingPublicKey(), msg, sig) {
				errs <- fmt.Errorf("worker %d signature did not verify", n)
				return
			}
			errs <- nil
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	_, _, _, sigsBefore := f.sealed.counts()
	if sigsBefore != workers {
		t.Fatalf("signatures = %d, want %d", sigsBefore, workers)
	}

	// Permission ends: signature is refused without calling the keyring.
	f.clocks.advanceRunning(heldPermissionFor)
	if _, err := signer([]byte("after-permission")); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("sign after permission ended = %v, want errHeldKeyUnavailable", err)
	}
	_, _, _, sigsAfter := f.sealed.counts()
	if sigsAfter != sigsBefore {
		t.Fatalf("keyring signed after permission ended: %d -> %d", sigsBefore, sigsAfter)
	}
}

// TestHardEndOperationCheck: one second before hard end a write
// passes, at and after hard end it is refused and kept, and an operation
// without a hard end is unchanged.
func TestHardEndOperationCheck(t *testing.T) {
	f := newSealedRunFixture(t)

	// Move clocks to 1 second before endBound with fresh permission & clearance.
	step := time.Unix(f.held.endBound, 0).Sub(f.clocks.clocks().Custody()) - time.Second
	f.clocks.advance(step)
	f.store.advance(step)
	f.service.storage.marks.writeAll(t.Context())

	_, opBefore, _ := f.openWorkerOp(t, f.service)
	opBefore.setHardEnd(opBefore.job.endBound, f.clocks.clocks().Custody)

	name1 := artifactPrefix + f.id + "/probe-before"
	if _, err := f.service.putObject(storageContext(t.Context(), opBefore), name1, []byte("ok"), PutCondition{Generation: 0}); err != nil {
		t.Fatalf("write 1s before hard end failed: %v", err)
	}

	// At hard end: refused and kept.
	f.clocks.advanceCustody(time.Second)
	nameAt := artifactPrefix + f.id + "/probe-at"
	if _, err := f.service.putObject(storageContext(t.Context(), opBefore), nameAt, []byte("no"), PutCondition{Generation: 0}); !errors.Is(err, errHardEnd) {
		t.Fatalf("write at hard end = %v, want errHardEnd", err)
	}
	if _, err := f.store.Get(t.Context(), nameAt); !errors.Is(err, ErrNotFound) {
		t.Fatal("write at hard end landed in store")
	}

	// After hard end: fresh operation with hard end is also refused.
	f.clocks.advanceCustody(time.Second)
	_, opAfter, _ := f.openWorkerOp(t, f.service)
	opAfter.setHardEnd(opAfter.job.endBound, f.clocks.clocks().Custody)
	nameAfter := artifactPrefix + f.id + "/probe-after"
	if _, err := f.service.putObject(storageContext(t.Context(), opAfter), nameAfter, []byte("no"), PutCondition{Generation: 0}); !errors.Is(err, errHardEnd) {
		t.Fatalf("write after hard end = %v, want errHardEnd", err)
	}
	if _, err := f.store.Get(t.Context(), nameAfter); !errors.Is(err, ErrNotFound) {
		t.Fatal("write after hard end landed in store")
	}

	// Operation without a hard end behaves unchanged even well past endBound.
	_, opNoBound, _ := f.openWorkerOp(t, f.service)
	nameUnbounded := artifactPrefix + f.id + "/probe-unbounded"
	if _, err := f.service.putObject(storageContext(t.Context(), opNoBound), nameUnbounded, []byte("ok"), PutCondition{Generation: 0}); err != nil {
		t.Fatalf("write on operation without hard end failed: %v", err)
	}

	// rememberError keeps errHardEnd even on an operation before the bound.
	opRemember := &storageOperation{job: f.held, protector: f.service.storage.protector}
	opRemember.rememberError(errHardEnd)
	if err := opRemember.check(); !errors.Is(err, errHardEnd) {
		t.Fatalf("rememberError(errHardEnd) check = %v, want errHardEnd", err)
	}
}

// TestSealedAnswerListingAndStateRebuild: invalid names, out-of-range
// indexes, and duplicates each end the run, while a missing separate state
// object is rebuilt from the stored answer's state member by copy.
func TestSealedAnswerListingAndStateRebuild(t *testing.T) {
	t.Run("unexpected name ends run", func(t *testing.T) {
		for _, badSuffix := range []string{
			"unexpected.txt",
			"00000000.enc",
			"0.json",
			"00000000/1-1.json",
		} {
			t.Run(badSuffix, func(t *testing.T) {
				f := newSealedRunFixture(t)
				f.putRaw(t, sealedAnswerPrefix(f.id)+badSuffix, []byte(`{}`))
				j, op, gen := f.claimForRun(t, f.service)
				f.clearLogs()

				err := f.service.processSealed(t.Context(), j, op, gen)
				if !errors.Is(err, errSealedAnswerUnreadable) {
					t.Fatalf("processSealed = %v, want errSealedAnswerUnreadable", err)
				}
				if len(f.executor.snapshotCalls()) != 0 {
					t.Fatal("executor called despite invalid answer name")
				}
				wantLog := fmt.Sprintf("batch.sealed_run_failed id=%q reason=answer_unreadable", f.id)
				if lines := f.logLines(); len(lines) != 1 || lines[0] != wantLog {
					t.Fatalf("logs = %q, want [%q]", lines, wantLog)
				}
			})
		}
	})

	t.Run("index out of range ends run", func(t *testing.T) {
		f := newSealedRunFixture(t)
		oobName, err := sealedfmt.AnswerName(f.id, 3, "")
		if err != nil {
			t.Fatal(err)
		}
		f.putRaw(t, oobName, []byte(`{}`))
		j, op, gen := f.claimForRun(t, f.service)
		f.clearLogs()

		err = f.service.processSealed(t.Context(), j, op, gen)
		if !errors.Is(err, errSealedAnswerUnreadable) {
			t.Fatalf("processSealed out-of-range = %v, want errSealedAnswerUnreadable", err)
		}
		if len(f.executor.snapshotCalls()) != 0 {
			t.Fatal("executor called despite out-of-range answer index")
		}
	})

	t.Run("duplicate name in listing ends run", func(t *testing.T) {
		f := newSealedRunFixture(t)
		_, op, _ := f.openWorkerOp(t, f.service)
		res := Result{
			ID:       resultID(f.id, "item-0"),
			CustomID: "item-0",
			Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "r0", Body: map[string]any{"ok": true}},
		}
		if _, err := f.service.storeSealedAnswer(t.Context(), op, 0, res); err != nil {
			t.Fatal(err)
		}
		j, runOp, gen := f.claimForRun(t, f.service)
		f.service.store = &duplicateListStore{fakeTimedStore: f.store, dupPrefix: sealedAnswerPrefix(f.id)}
		f.clearLogs()

		err := f.service.processSealed(t.Context(), j, runOp, gen)
		if !errors.Is(err, errSealedAnswerUnreadable) {
			t.Fatalf("processSealed duplicate = %v, want errSealedAnswerUnreadable", err)
		}
		if len(f.executor.snapshotCalls()) != 0 {
			t.Fatal("executor called despite duplicate answer listing")
		}
	})

	t.Run("missing state is rebuilt from answer by copy", func(t *testing.T) {
		f := newSealedRunFixture(t)
		_, op, _ := f.openWorkerOp(t, f.service)
		wantUsage := Usage{PromptTokens: 20, CompletionTokens: 10, TotalTokens: 30, Cost: 0.0025, CostMicrodollars: 2500}
		res := Result{
			ID:       resultID(f.id, "item-0"),
			CustomID: "item-0",
			Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "r0", Body: map[string]any{"ok": true}},
			Usage:    wantUsage,
		}
		if _, err := f.service.storeSealedAnswer(t.Context(), op, 0, res); err != nil {
			t.Fatal(err)
		}
		ansName, err := sealedfmt.AnswerName(f.id, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		storedAns, err := f.store.Get(t.Context(), ansName)
		if err != nil {
			t.Fatal(err)
		}
		_, ansStateArtifact, err := sealedfmt.ParseStoredAnswer(storedAns.Data)
		if err != nil {
			t.Fatal(err)
		}
		wantStateBytes, err := ansStateArtifact.Encode()
		if err != nil {
			t.Fatal(err)
		}

		// Delete the separate state object to simulate a crash between writes.
		stateObj, err := f.store.Get(t.Context(), itemStateName(f.id, 0))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.Delete(t.Context(), itemStateName(f.id, 0), stateObj.Generation); err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Get(t.Context(), itemStateName(f.id, 0)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("state object still present: %v", err)
		}

		_, wrapsBefore, _, _ := f.keys.counts()
		states, pending, err := f.service.loadSealedItemStatesAndPending(t.Context(), op)
		if err != nil {
			t.Fatalf("loadSealedItemStatesAndPending: %v", err)
		}
		_, wrapsAfter, _, _ := f.keys.counts()
		if wrapsAfter != wrapsBefore {
			t.Errorf("rebuilding state wrapped a new DEK (%d -> %d); want copy without re-sealing", wrapsBefore, wrapsAfter)
		}
		if !reflect.DeepEqual(pending, []int{1, 2}) {
			t.Fatalf("pending = %v, want [1 2]", pending)
		}
		if !states[0].finished || states[0].failed || states[0].usage != wantUsage {
			t.Fatalf("rebuilt states[0] = %+v, want finished success %+v", states[0], wantUsage)
		}
		rebuilt, err := f.store.Get(t.Context(), itemStateName(f.id, 0))
		if err != nil {
			t.Fatalf("rebuilt state object missing: %v", err)
		}
		if !bytes.Equal(rebuilt.Data, wantStateBytes) {
			t.Fatal("rebuilt state object bytes differ from answer's state member")
		}
	})
}

// TestProcessSealed: a whole run with mark, native silence, record
// rewrites with empty results/error, takeover across two services with one
// call per item, refusal of non-sealed jobs, fixed log words, and deadline.
func TestProcessSealed(t *testing.T) {
	t.Run("whole run marks items stays off native keeps record clean and reaches finalizing", func(t *testing.T) {
		f := newSealedRunFixture(t)
		f.executor.fn = func(ctx context.Context, _ string, _ string, _ []byte, key string) (int, string, []byte, error) {
			if strings.HasSuffix(key, ":2") {
				return http.StatusInternalServerError, "req-2", []byte(`{"error":{"message":"provider error","type":"server_error","code":"upstream_failed"}}`), nil
			}
			return http.StatusOK, "req-" + key, []byte(`{"id":"cmpl","usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1200}}`), nil
		}

		j, op, gen := f.claimForRun(t, f.service)
		clearStoreActivity(f.store)
		f.clearLogs()

		// Inspect every rewrite of the active record to pin empty results and error.
		var recordRewrites atomic.Int32
		var badRewrite atomic.Bool
		f.store.afterPut = func(name string) error {
			if name != f.name {
				return nil
			}
			recordRewrites.Add(1)
			obj, err := f.store.Get(t.Context(), name)
			if err != nil {
				badRewrite.Store(true)
				return nil
			}
			env, ok := format3.ParseEnvelope(obj.Data)
			if !ok || env.Schema != sealedfmt.RecordSchema {
				badRewrite.Store(true)
				return nil
			}
			var raw map[string]any
			if err := json.Unmarshal(env.Record, &raw); err != nil {
				badRewrite.Store(true)
				return nil
			}
			if raw["results"] != nil || raw["error"] != nil {
				badRewrite.Store(true)
			}
			return nil
		}

		if err := f.service.processSealed(t.Context(), j, op, gen); err != nil {
			t.Fatalf("processSealed: %v", err)
		}
		f.store.afterPut = nil

		if recordRewrites.Load() == 0 || badRewrite.Load() {
			t.Fatalf("record rewrites = %d, bad = %v", recordRewrites.Load(), badRewrite.Load())
		}

		// Every item was executed once, carrying SealedItem(ctx) and tr-batch key.
		calls := f.executor.snapshotCalls()
		if len(calls) != 3 {
			t.Fatalf("executor calls = %d, want 3", len(calls))
		}
		seen := make(map[int64]bool, 3)
		for _, call := range calls {
			if !call.sealedOK || call.sealedBatchID != f.id {
				t.Fatalf("call missing sealed mark: %+v", call)
			}
			if seen[call.sealedIndex] {
				t.Fatalf("item %d executed more than once", call.sealedIndex)
			}
			seen[call.sealedIndex] = true
			wantKey := fmt.Sprintf("tr-batch:%s:%d", f.id, call.sealedIndex)
			if call.idempotencyKey != wantKey {
				t.Fatalf("idempotency key = %q, want %q", call.idempotencyKey, wantKey)
			}
		}
		for i := range int64(3) {
			if !seen[i] {
				t.Fatalf("item %d was not executed", i)
			}
		}

		// Every item has a valid signed and sealed answer and a separate state object.
		for i := range 3 {
			ansName, err := sealedfmt.AnswerName(f.id, int64(i), "")
			if err != nil {
				t.Fatal(err)
			}
			stored, err := f.store.Get(t.Context(), ansName)
			if err != nil {
				t.Fatalf("answer %d missing: %v", i, err)
			}
			ans, _, err := sealedfmt.ParseStoredAnswer(stored.Data)
			if err != nil {
				t.Fatalf("parse answer %d: %v", i, err)
			}
			if err := sealedfmt.VerifyAnswer(f.sealed.signingPublicKey(), ans, f.id, op.job.seal.HeaderHash, 3, ""); err != nil {
				t.Fatalf("verify answer %d: %v", i, err)
			}
			plain, err := sealedfmt.OpenAnswer(f.resultSuite, f.resultKey, ans, f.id, op.job.seal.HeaderHash, 3, "")
			if err != nil {
				t.Fatalf("open answer %d: %v", i, err)
			}
			var decoded Result
			if err := json.Unmarshal(plain, &decoded); err != nil {
				t.Fatalf("unmarshal answer %d: %v", i, err)
			}
			wantCustomID := fmt.Sprintf("item-%d", i)
			if decoded.CustomID != wantCustomID || decoded.ID != resultID(f.id, wantCustomID) {
				t.Fatalf("answer %d decoded = %+v", i, decoded)
			}
			if i == 2 {
				if decoded.Response != nil || decoded.Error == nil {
					t.Fatalf("answer 2 should be error answer: %+v", decoded)
				}
			} else if decoded.Response == nil || decoded.Error != nil {
				t.Fatalf("answer %d should be success answer: %+v", i, decoded)
			}
			if _, err := f.store.Get(t.Context(), itemStateName(f.id, i)); err != nil {
				t.Fatalf("separate state %d missing: %v", i, err)
			}
		}

		// Active record is at finalizing with accurate counts, empty results and
		// error; the finished record is not written, which is the finisher's.
		activeStored, err := f.store.Get(t.Context(), f.name)
		if err != nil {
			t.Fatal(err)
		}
		finalLoaded, err := f.service.loadSealedJob(t.Context(), activeStored)
		if err != nil {
			t.Fatalf("reload active record: %v", err)
		}
		if finalLoaded.Status != StatusFinalizing {
			t.Fatalf("status = %q, want %q", finalLoaded.Status, StatusFinalizing)
		}
		wantCounts := RequestCounts{Total: 3, Completed: 2, Failed: 1}
		if finalLoaded.RequestCounts != wantCounts {
			t.Fatalf("counts = %+v, want %+v", finalLoaded.RequestCounts, wantCounts)
		}
		if finalLoaded.Results != nil || finalLoaded.Error != nil {
			t.Fatalf("finalizing record has non-empty results/error: results=%v error=%v", finalLoaded.Results, finalLoaded.Error)
		}
		if _, err := f.store.Get(t.Context(), terminalJobName(f.id)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("processSealed unexpectedly wrote finished record: %v", err)
		}

		// No native name was read or written.
		f.store.mu.Lock()
		gets := append([]string(nil), f.store.gets...)
		puts := append([]string(nil), f.store.puts...)
		f.store.mu.Unlock()
		for _, name := range append(gets, puts...) {
			if strings.Contains(name, "/native/") {
				t.Errorf("sealed run touched native store name %q", name)
			}
		}
		for _, line := range f.logLines() {
			if strings.HasPrefix(line, "batch.sealed_run_failed ") {
				t.Errorf("unexpected failure log: %s", line)
			}
		}
	})

	t.Run("stop after each item and takeover by second service", func(t *testing.T) {
		f := newSealedRunFixtureWith(t, defaultSealedRunRequests(), 1)
		svc2 := f.newSecondService(t, f.executor, 1)

		ans0, err := sealedfmt.AnswerName(f.id, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		ans1, err := sealedfmt.AnswerName(f.id, 1, "")
		if err != nil {
			t.Fatal(err)
		}

		// Run 1 (service 1): stop immediately after item 0's answer is stored.
		run1Ctx, cancel1 := context.WithCancel(t.Context())
		defer cancel1()
		f.store.afterPut = func(name string) error {
			if name == ans0 {
				cancel1()
			}
			return nil
		}
		j1, op1, gen1 := f.claimForRun(t, f.service)
		if err := f.service.processSealed(run1Ctx, j1, op1, gen1); err == nil {
			t.Fatal("run 1 unexpectedly completed")
		}
		f.store.afterPut = nil
		if got := len(f.executor.snapshotCalls()); got != 1 {
			t.Fatalf("calls after run 1 = %d, want 1", got)
		}

		// Run 2 (service 2 taking over): rebuilds state 0, runs item 1, stops
		// immediately after item 1's answer is stored.
		run2Ctx, cancel2 := context.WithCancel(t.Context())
		defer cancel2()
		f.store.afterPut = func(name string) error {
			if name == ans1 {
				cancel2()
			}
			return nil
		}
		j2, op2, gen2 := f.claimForRun(t, svc2)
		if err := svc2.processSealed(run2Ctx, j2, op2, gen2); err == nil {
			t.Fatal("run 2 unexpectedly completed")
		}
		f.store.afterPut = nil
		if got := len(f.executor.snapshotCalls()); got != 2 {
			t.Fatalf("calls after run 2 = %d, want 2", got)
		}

		// Run 3 (service 1 taking over): finishes item 2 and moves to finalizing.
		j3, op3, gen3 := f.claimForRun(t, f.service)
		if err := f.service.processSealed(t.Context(), j3, op3, gen3); err != nil {
			t.Fatalf("run 3 processSealed: %v", err)
		}

		calls := f.executor.snapshotCalls()
		if len(calls) != 3 {
			t.Fatalf("total executor calls across takeover = %d, want 3", len(calls))
		}
		counts := map[int64]int{}
		for _, c := range calls {
			counts[c.sealedIndex]++
		}
		for i := range int64(3) {
			if counts[i] != 1 {
				t.Errorf("item %d executed %d times across takeover, want 1", i, counts[i])
			}
		}
		activeStored, err := f.store.Get(t.Context(), f.name)
		if err != nil {
			t.Fatal(err)
		}
		finalLoaded, err := f.service.loadSealedJob(t.Context(), activeStored)
		if err != nil {
			t.Fatal(err)
		}
		if finalLoaded.Status != StatusFinalizing || finalLoaded.RequestCounts != (RequestCounts{Total: 3, Completed: 3, Failed: 0}) {
			t.Fatalf("final record = status %q counts %+v", finalLoaded.Status, finalLoaded.RequestCounts)
		}
	})

	t.Run("refuses non-sealed or non-managed jobs and does nothing", func(t *testing.T) {
		cases := []struct {
			name  string
			setup func(*testing.T) (*storageFixture, job, *storageOperation, int64)
		}{
			{
				name: "unsealed schema 2 managed",
				setup: func(t *testing.T) (*storageFixture, job, *storageOperation, int64) {
					sf := newSchema2StorageFixture(t, false, false)
					stored, err := sf.store.Get(t.Context(), sf.name)
					if err != nil {
						t.Fatal(err)
					}
					op, _, err := sf.service.openRecord(t.Context(), stored, "")
					if err != nil {
						t.Fatal(err)
					}
					return sf, sf.managed, op, stored.Generation
				},
			},
			{
				name: "schema 1 managed",
				setup: func(t *testing.T) (*storageFixture, job, *storageOperation, int64) {
					sf := newStorageFixture(t, false)
					op, err := sf.load(t)
					if err != nil {
						t.Fatal(err)
					}
					stored, err := sf.store.Get(t.Context(), sf.name)
					if err != nil {
						t.Fatal(err)
					}
					return sf, sf.managed, op, stored.Generation
				},
			},
			{
				name: "sealed schema 2 pool",
				setup: func(t *testing.T) (*storageFixture, job, *storageOperation, int64) {
					sf := newSchema2StorageFixture(t, true, true)
					stored, err := sf.store.Get(t.Context(), sf.name)
					if err != nil {
						t.Fatal(err)
					}
					op, _, err := sf.service.openRecord(t.Context(), stored, "")
					if err != nil {
						t.Fatal(err)
					}
					return sf, job{Batch: Batch{ID: sf.id}}, op, stored.Generation
				},
			},
			{
				name: "nil operation",
				setup: func(t *testing.T) (*storageFixture, job, *storageOperation, int64) {
					sf := newSchema2StorageFixture(t, false, true)
					return sf, sf.managed, nil, 1
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sf, j, op, gen := tc.setup(t)
				sf.service.storage.signer = &permittedSealedSigner{
					signer: newFakeSealedKeyring(t, sf.clocks.clocks().Custody().Unix()),
					keys:   &permittedKeys{keyring: sf.keys, permissions: sf.service.storage.marks.permissions},
				}
				var logs []string
				sf.service.logf = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
				clearStoreActivity(sf.store)

				err := sf.service.processSealed(t.Context(), j, op, gen)
				if !errors.Is(err, errSealedConflict) {
					t.Fatalf("processSealed(%s) = %v, want errSealedConflict", tc.name, err)
				}
				sf.store.mu.Lock()
				activity := len(sf.store.gets) + len(sf.store.puts) + len(sf.store.lists) + len(sf.store.deletes)
				sf.store.mu.Unlock()
				if activity != 0 || len(logs) != 0 {
					t.Fatalf("refused job touched store (%d ops) or logged (%q)", activity, logs)
				}
			})
		}
	})

	t.Run("fixed log words never include error text", func(t *testing.T) {
		t.Run("permission", func(t *testing.T) {
			f := newSealedRunFixture(t)
			j, op, gen := f.claimForRun(t, f.service)
			f.clocks.advanceRunning(heldPermissionFor)
			f.clearLogs()
			err := f.service.processSealed(t.Context(), j, op, gen)
			if !errors.Is(err, errHeldKeyUnavailable) {
				t.Fatalf("err = %v, want errHeldKeyUnavailable", err)
			}
			want := fmt.Sprintf("batch.sealed_run_failed id=%q reason=permission", f.id)
			if lines := f.logLines(); len(lines) != 1 || lines[0] != want {
				t.Fatalf("logs = %q, want [%q]", lines, want)
			}
		})

		t.Run("not_clear", func(t *testing.T) {
			f := newSealedRunFixture(t)
			j, op, gen := f.claimForRun(t, f.service)
			f.clocks.advanceRunning(heldClearFor)
			f.clearLogs()
			err := f.service.processSealed(t.Context(), j, op, gen)
			if !errors.Is(err, errHeldNotClear) {
				t.Fatalf("err = %v, want errHeldNotClear", err)
			}
			want := fmt.Sprintf("batch.sealed_run_failed id=%q reason=not_clear", f.id)
			if lines := f.logLines(); len(lines) != 1 || lines[0] != want {
				t.Fatalf("logs = %q, want [%q]", lines, want)
			}
		})

		t.Run("hard_end", func(t *testing.T) {
			f := newSealedRunFixture(t)
			step := time.Unix(f.held.endBound, 0).Sub(f.clocks.clocks().Custody()) - 10*time.Second
			f.clocks.advance(step)
			f.store.advance(step)
			f.service.storage.marks.writeAll(t.Context())
			j, op, gen := f.claimForRun(t, f.service)
			f.clocks.advanceCustody(10 * time.Second)
			f.clearLogs()
			err := f.service.processSealed(t.Context(), j, op, gen)
			if !errors.Is(err, errHardEnd) {
				t.Fatalf("err = %v, want errHardEnd", err)
			}
			want := fmt.Sprintf("batch.sealed_run_failed id=%q reason=hard_end", f.id)
			if lines := f.logLines(); len(lines) != 1 || lines[0] != want {
				t.Fatalf("logs = %q, want [%q]", lines, want)
			}
		})

		t.Run("input without leaking request bytes", func(t *testing.T) {
			f := newSealedRunFixture(t)
			// Store valid format 3 artifact containing invalid JSON with a secret marker.
			badInput, err := f.service.storage.protector.seal(f.held, inputObjectName(f.id), []byte(`{SECRET_INPUT_MARKER`))
			if err != nil {
				t.Fatal(err)
			}
			f.putRaw(t, inputObjectName(f.id), badInput)
			j, op, gen := f.claimForRun(t, f.service)
			f.clearLogs()
			err = f.service.processSealed(t.Context(), j, op, gen)
			if !errors.Is(err, errSealedInput) {
				t.Fatalf("err = %v, want errSealedInput", err)
			}
			want := fmt.Sprintf("batch.sealed_run_failed id=%q reason=input", f.id)
			lines := f.logLines()
			if len(lines) != 1 || lines[0] != want {
				t.Fatalf("logs = %q, want [%q]", lines, want)
			}
			for _, line := range lines {
				if strings.Contains(line, "SECRET_INPUT_MARKER") {
					t.Fatalf("log leaked input bytes: %s", line)
				}
			}
		})

		t.Run("storage without leaking error text", func(t *testing.T) {
			f := newSealedRunFixture(t)
			j, op, gen := f.claimForRun(t, f.service)
			f.store.beforeGet = func(_ context.Context, name string) error {
				if name == inputObjectName(f.id) {
					return errors.New("SECRET_STORAGE_ERROR_TEXT")
				}
				return nil
			}
			f.clearLogs()
			err := f.service.processSealed(t.Context(), j, op, gen)
			f.store.beforeGet = nil
			if err == nil {
				t.Fatal("expected storage error")
			}
			want := fmt.Sprintf("batch.sealed_run_failed id=%q reason=storage", f.id)
			lines := f.logLines()
			if len(lines) != 1 || lines[0] != want {
				t.Fatalf("logs = %q, want [%q]", lines, want)
			}
			for _, line := range lines {
				if strings.Contains(line, "SECRET_STORAGE_ERROR_TEXT") {
					t.Fatalf("log leaked storage error text: %s", line)
				}
			}
		})
	})

	t.Run("stops at job deadline before hard end", func(t *testing.T) {
		f := newSealedRunFixture(t)
		step := time.Unix(f.managed.ExpiresAt, 0).Sub(f.clocks.clocks().Custody())
		f.clocks.advance(step)
		f.store.advance(step)
		f.service.storage.marks.writeAll(t.Context())
		j, op, gen := f.claimForRun(t, f.service)
		f.clearLogs()

		err := f.service.processSealed(t.Context(), j, op, gen)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("processSealed at deadline = %v, want context.DeadlineExceeded", err)
		}
		if len(f.executor.snapshotCalls()) != 0 {
			t.Fatal("executor called after job deadline")
		}
	})
}

// TestSealedAnswerPlaintextAtTheLargestSize: a result whose JSON is exactly
// the largest answer plaintext is sealed as it is, not replaced.
func TestSealedAnswerPlaintextAtTheLargestSize(t *testing.T) {
	result := Result{
		ID:       resultID(heldTestID, "edge-item"),
		CustomID: "edge-item",
		Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-edge", Body: map[string]any{"data": ""}},
		Usage:    Usage{PromptTokens: 9, CompletionTokens: 4, TotalTokens: 13, Cost: 0.0002, CostMicrodollars: 200},
	}
	empty, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	result.Response.Body = map[string]any{"data": strings.Repeat("a", sealedfmt.MaxAnswerPlaintextBytes-len(empty))}
	want, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if len(want) != sealedfmt.MaxAnswerPlaintextBytes {
		t.Fatalf("fixture result is %d bytes, want exactly %d", len(want), sealedfmt.MaxAnswerPlaintextBytes)
	}
	plaintext, state, err := sealedAnswerPlaintextAndState(result)
	if err != nil {
		t.Fatalf("sealedAnswerPlaintextAndState: %v", err)
	}
	if !bytes.Equal(plaintext, want) {
		t.Fatalf("an answer of exactly %d bytes was replaced (%d bytes)", len(want), len(plaintext))
	}
	if !state.finished || state.failed || state.usage != result.Usage {
		t.Fatalf("state = %+v, want finished success with %+v", state, result.Usage)
	}
}

// TestSealedSignerAsksTheOperationAndKeepsARefusal: the signer of a stopped
// operation signs nothing, and a refusal from the sealed keys stops the
// operation for every later check.
func TestSealedSignerAsksTheOperationAndKeepsARefusal(t *testing.T) {
	t.Run("stopped operation signs nothing", func(t *testing.T) {
		f := newSealedRunFixture(t)
		_, op, _ := f.openWorkerOp(t, f.service)
		op.rememberError(errHardEnd)
		_, _, _, before := f.sealed.counts()
		if _, err := f.service.sealedSigner(op)([]byte("after-stop")); !errors.Is(err, errHardEnd) {
			t.Fatalf("sign on a stopped operation = %v, want errHardEnd", err)
		}
		if _, _, _, after := f.sealed.counts(); after != before {
			t.Fatalf("keyring signed for a stopped operation: %d -> %d", before, after)
		}
	})

	t.Run("refused signature stops the operation", func(t *testing.T) {
		f := newSealedRunFixture(t)
		_, op, _ := f.openWorkerOp(t, f.service)
		f.sealed.mu.Lock()
		f.sealed.notHeld = true
		f.sealed.mu.Unlock()
		if _, err := f.service.sealedSigner(op)([]byte("not-held")); !errors.Is(err, errHeldKeyUnavailable) {
			t.Fatalf("sign with the epoch not held = %v, want errHeldKeyUnavailable", err)
		}
		f.sealed.mu.Lock()
		f.sealed.notHeld = false
		f.sealed.mu.Unlock()
		if err := op.check(); !errors.Is(err, errHeldKeyUnavailable) {
			t.Fatalf("op.check after a refused signature = %v, want the refusal kept", err)
		}
	})
}

// TestSealSealedAnswerAsksTheOperationFirst: a stopped operation is refused
// with its stop before an answer is built, even one whose place the format
// would refuse.
func TestSealSealedAnswerAsksTheOperationFirst(t *testing.T) {
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	op.rememberError(errHardEnd)
	res := Result{
		ID:       resultID(f.id, "item-0"),
		CustomID: "item-0",
		Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-0", Body: map[string]any{"ok": true}},
	}
	if _, _, err := f.service.sealSealedAnswer(op, int(op.job.manifest.Count), res); !errors.Is(err, errHardEnd) {
		t.Fatalf("sealSealedAnswer on a stopped operation = %v, want errHardEnd", err)
	}
}

// TestSealSealedAnswerReportsARefusedSignature: a signature the sealed keys
// refuse while the answer is sealed is reported as their refusal, not as the
// format's signing error, so the run ends with the refusal's reason.
func TestSealSealedAnswerReportsARefusedSignature(t *testing.T) {
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	f.sealed.mu.Lock()
	f.sealed.notHeld = true
	f.sealed.mu.Unlock()
	res := Result{
		ID:       resultID(f.id, "item-1"),
		CustomID: "item-1",
		Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-1", Body: map[string]any{"ok": true}},
	}
	_, _, err := f.service.sealSealedAnswer(op, 1, res)
	if !errors.Is(err, errHeldKeyUnavailable) || errors.Is(err, sealedfmt.ErrSign) {
		t.Fatalf("sealSealedAnswer with the signature refused = %v, want errHeldKeyUnavailable", err)
	}
	if reason := sealedRunFailReason(err); reason != "permission" {
		t.Fatalf("reason = %q, want permission", reason)
	}
}

// TestStoreSealedAnswerKeepsAStateObjectWrittenMeanwhile: when another worker
// rebuilds the separate state object by copy between this worker's two
// writes, the run goes on: the answer is stored and its state counts.
func TestStoreSealedAnswerKeepsAStateObjectWrittenMeanwhile(t *testing.T) {
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	answerName, err := sealedfmt.AnswerName(f.id, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	stateName := itemStateName(f.id, 1)
	var copied []byte
	f.store.afterPut = func(name string) error {
		if name != answerName {
			return nil
		}
		f.store.mu.Lock()
		f.store.afterPut = nil
		f.store.mu.Unlock()
		stored, err := f.store.Get(context.Background(), answerName)
		if err != nil {
			return err
		}
		_, stateArtifact, err := sealedfmt.ParseStoredAnswer(stored.Data)
		if err != nil {
			return err
		}
		if copied, err = stateArtifact.Encode(); err != nil {
			return err
		}
		_, err = f.store.Put(context.Background(), stateName, copied, PutCondition{Generation: 0})
		return err
	}
	res := Result{
		ID:       resultID(f.id, "item-1"),
		CustomID: "item-1",
		Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-1", Body: map[string]any{"ok": true}},
		Usage:    Usage{PromptTokens: 5, CompletionTokens: 2, TotalTokens: 7, Cost: 0.0001, CostMicrodollars: 100},
	}
	state, err := f.service.storeSealedAnswer(t.Context(), op, 1, res)
	if err != nil {
		t.Fatalf("storeSealedAnswer with the state object written meanwhile = %v, want success", err)
	}
	if !state.finished || state.failed || state.usage != res.Usage {
		t.Fatalf("state = %+v, want finished success with %+v", state, res.Usage)
	}
	if copied == nil {
		t.Fatal("the state object was not written meanwhile")
	}
	kept, err := f.store.Get(t.Context(), stateName)
	if err != nil || !bytes.Equal(kept.Data, copied) {
		t.Fatalf("state object = (%d bytes, %v), want the copy kept", len(kept.Data), err)
	}
}

// TestSealedAnswerStateRefusesAMismatchedAnswer: a stored answer that names
// another index or a run fails the job's check 4, and one whose state member
// belongs to another index is an unreadable answer; none counts anything.
func TestSealedAnswerStateRefusesAMismatchedAnswer(t *testing.T) {
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	parsed := map[int]struct {
		answer sealedfmt.Answer
		state  format3.Artifact
	}{}
	for _, index := range []int{1, 2} {
		res := Result{
			ID:       resultID(f.id, fmt.Sprintf("item-%d", index)),
			CustomID: fmt.Sprintf("item-%d", index),
			Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req", Body: map[string]any{"ok": true}},
		}
		if _, err := f.service.storeSealedAnswer(t.Context(), op, index, res); err != nil {
			t.Fatal(err)
		}
		name, err := sealedfmt.AnswerName(f.id, int64(index), "")
		if err != nil {
			t.Fatal(err)
		}
		stored, err := f.store.Get(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		answer, state, err := sealedfmt.ParseStoredAnswer(stored.Data)
		if err != nil {
			t.Fatal(err)
		}
		parsed[index] = struct {
			answer sealedfmt.Answer
			state  format3.Artifact
		}{answer, state}
	}
	if _, _, err := f.service.parseAndOpenSealedAnswerState(op, 1, mustEncodeStoredAnswer(t, parsed[1].answer, parsed[1].state)); err != nil {
		t.Fatalf("control: the stored answer of index 1 = %v, want it read", err)
	}

	otherIndex := parsed[1].answer
	otherIndex.Index = 2
	ofARun := parsed[1].answer
	ofARun.Run = "0-1"
	for _, tc := range []struct {
		name      string
		stored    []byte
		wantCheck int
	}{
		{"another index", mustEncodeStoredAnswer(t, otherIndex, parsed[1].state), 4},
		{"a run", mustEncodeStoredAnswer(t, ofARun, parsed[1].state), 4},
		{"state of another index", mustEncodeStoredAnswer(t, parsed[1].answer, parsed[2].state), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := f.service.parseAndOpenSealedAnswerState(op, 1, tc.stored)
			if tc.wantCheck == 0 {
				if !errors.Is(err, errSealedAnswerUnreadable) {
					t.Fatalf("parseAndOpenSealedAnswerState = %v, want errSealedAnswerUnreadable", err)
				}
				return
			}
			var failed *heldCheckError
			if !errors.As(err, &failed) || failed.check != tc.wantCheck {
				t.Fatalf("parseAndOpenSealedAnswerState = %v, want check %d of the job failed", err, tc.wantCheck)
			}
		})
	}
}

func mustEncodeStoredAnswer(t *testing.T, answer sealedfmt.Answer, state format3.Artifact) []byte {
	t.Helper()
	stored, err := answer.EncodeStored(state)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// repeatedTokenListStore answers every listing of its prefix with no
// objects and the same next page token, and fails a listing that goes on
// past a few pages.
type repeatedTokenListStore struct {
	*fakeTimedStore
	prefix string
	pages  int
}

func (s *repeatedTokenListStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if prefix != s.prefix {
		return s.fakeTimedStore.List(ctx, prefix, limit, pageToken)
	}
	s.pages++
	if s.pages > 3 {
		return nil, "", errors.New("listing went on past a repeated page token")
	}
	return nil, "page-2", nil
}

// listingOperation is an operation, without a lease, on the job id with this
// many requests: what a listing of the job's answers asks of one.
func listingOperation(id string, count int64) *storageOperation {
	op := &storageOperation{job: &heldJob{batchID: id}}
	op.job.manifest.Count = count
	return op
}

// TestListSealedAnswerPresenceRefusals: a count over the largest is refused
// before anything is listed, a name whose index is not spelled as the
// answer's own name is not taken, and a repeated page token ends the listing.
func TestListSealedAnswerPresenceRefusals(t *testing.T) {
	t.Run("index not spelled as the answer's name", func(t *testing.T) {
		f := newSealedRunFixture(t)
		f.putRaw(t, sealedAnswerPrefix(f.id)+"+0000001.json", []byte(`{}`))
		if present, err := f.service.listSealedAnswerPresence(t.Context(), listingOperation(f.id, 3)); !errors.Is(err, errSealedAnswerUnreadable) {
			t.Fatalf("listSealedAnswerPresence = (%v, %v), want errSealedAnswerUnreadable", present, err)
		}
	})

	t.Run("count over the largest", func(t *testing.T) {
		f := newSealedRunFixture(t)
		clearStoreActivity(f.store)
		if _, err := f.service.listSealedAnswerPresence(t.Context(), listingOperation(f.id, sealedfmt.MaxRequests+1)); !errors.Is(err, errSealedAnswerUnreadable) {
			t.Fatalf("listSealedAnswerPresence(MaxRequests+1) = %v, want errSealedAnswerUnreadable", err)
		}
		f.store.mu.Lock()
		lists := len(f.store.lists)
		f.store.mu.Unlock()
		if lists != 0 {
			t.Fatalf("listed %d times for a count over the largest", lists)
		}
	})

	t.Run("repeated page token", func(t *testing.T) {
		f := newSealedRunFixture(t)
		store := &repeatedTokenListStore{fakeTimedStore: f.store, prefix: sealedAnswerPrefix(f.id)}
		f.service.store = store
		if _, err := f.service.listSealedAnswerPresence(t.Context(), listingOperation(f.id, 3)); !errors.Is(err, errSealedAnswerListing) {
			t.Fatalf("listSealedAnswerPresence with a repeated page token = %v, want errSealedAnswerListing", err)
		}
		if store.pages != 2 {
			t.Fatalf("listed %d pages, want 2", store.pages)
		}
	})
}

// TestLoadOneSealedItemStateCases: a stopped operation reads nothing; a
// state object written meanwhile by another worker is kept; a failed read
// is an error and rebuilds nothing; and a state object that does not open
// for its index is an unreadable answer.
func TestLoadOneSealedItemStateCases(t *testing.T) {
	stored := func(t *testing.T) (*sealedRunFixture, *storageOperation, itemState) {
		t.Helper()
		f := newSealedRunFixture(t)
		_, op, _ := f.openWorkerOp(t, f.service)
		for _, index := range []int{1, 2} {
			res := Result{
				ID:       resultID(f.id, fmt.Sprintf("item-%d", index)),
				CustomID: fmt.Sprintf("item-%d", index),
				Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req", Body: map[string]any{"ok": true}},
				Usage:    Usage{PromptTokens: index, CompletionTokens: 1, TotalTokens: index + 1, Cost: 0.0001, CostMicrodollars: 100},
			}
			if _, err := f.service.storeSealedAnswer(t.Context(), op, index, res); err != nil {
				t.Fatal(err)
			}
		}
		want, _, err := f.service.loadOneSealedItemState(t.Context(), op, f.id, 1)
		if err != nil {
			t.Fatalf("control: loadOneSealedItemState = %v", err)
		}
		return f, op, want
	}

	t.Run("stopped operation reads nothing", func(t *testing.T) {
		f := newSealedRunFixture(t)
		_, op, _ := f.openWorkerOp(t, f.service)
		op.rememberError(errHardEnd)
		clearStoreActivity(f.store)
		if _, _, err := f.service.loadOneSealedItemState(t.Context(), op, f.id, 1); !errors.Is(err, errHardEnd) {
			t.Fatalf("loadOneSealedItemState on a stopped operation = %v, want errHardEnd", err)
		}
		f.store.mu.Lock()
		gets := len(f.store.gets)
		f.store.mu.Unlock()
		if gets != 0 {
			t.Fatalf("stopped operation read %d objects", gets)
		}
	})

	t.Run("state object written meanwhile is kept", func(t *testing.T) {
		f, op, want := stored(t)
		stateName := itemStateName(f.id, 1)
		object, err := f.store.Get(t.Context(), stateName)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.Delete(t.Context(), stateName, object.Generation); err != nil {
			t.Fatal(err)
		}
		// The other worker's write lands after this worker read nothing
		// and before its rebuild is written.
		f.store.beforePut = func(name string) error {
			if name != stateName {
				return nil
			}
			f.store.mu.Lock()
			f.store.beforePut = nil
			f.store.mu.Unlock()
			_, err := f.store.Put(context.Background(), stateName, object.Data, PutCondition{Generation: 0})
			return err
		}
		states, err := f.service.loadSealedItemStates(t.Context(), op, []bool{false, true, false})
		if err != nil {
			t.Fatalf("loadSealedItemStates with the state written meanwhile = %v, want success", err)
		}
		if got := states[1]; got != want {
			t.Fatalf("state = %+v, want %+v", got, want)
		}
	})

	t.Run("failed read rebuilds nothing", func(t *testing.T) {
		f, op, _ := stored(t)
		stateName := itemStateName(f.id, 1)
		readErr := errors.New("state read failed")
		f.store.beforeGet = func(_ context.Context, name string) error {
			if name == stateName {
				return readErr
			}
			return nil
		}
		clearStoreActivity(f.store)
		if _, err := f.service.loadSealedItemStates(t.Context(), op, []bool{false, true, false}); !errors.Is(err, readErr) {
			t.Fatalf("loadSealedItemStates after a failed read = %v, want the read's error", err)
		}
		f.store.mu.Lock()
		puts := len(f.store.puts)
		f.store.mu.Unlock()
		if puts != 0 {
			t.Fatalf("a failed read wrote %d objects", puts)
		}
	})

	t.Run("state object of another index", func(t *testing.T) {
		f, op, _ := stored(t)
		other, err := f.store.Get(t.Context(), itemStateName(f.id, 2))
		if err != nil {
			t.Fatal(err)
		}
		f.putRaw(t, itemStateName(f.id, 1), other.Data)
		if _, _, err := f.service.loadOneSealedItemState(t.Context(), op, f.id, 1); !errors.Is(err, errSealedAnswerUnreadable) {
			t.Fatalf("loadOneSealedItemState of another index's state = %v, want errSealedAnswerUnreadable", err)
		}
	})
}

// TestProcessSealedRefusesBeforeRunning: a record of another job, or a
// service without the signer, is refused with errSealedConflict before
// anything is read, run or logged.
func TestProcessSealedRefusesBeforeRunning(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*sealedRunFixture, *job)
	}{
		{"record of another job", func(_ *sealedRunFixture, j *job) { j.ID = heldOtherID }},
		{"service without the signer", func(f *sealedRunFixture, _ *job) { f.service.storage.signer = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedRunFixture(t)
			j, op, gen := f.claimForRun(t, f.service)
			tc.setup(f, &j)
			clearStoreActivity(f.store)
			f.clearLogs()
			if err := f.service.processSealed(t.Context(), j, op, gen); !errors.Is(err, errSealedConflict) {
				t.Fatalf("processSealed = %v, want errSealedConflict", err)
			}
			f.store.mu.Lock()
			activity := len(f.store.gets) + len(f.store.puts) + len(f.store.lists) + len(f.store.deletes)
			f.store.mu.Unlock()
			if activity != 0 || len(f.logLines()) != 0 || len(f.executor.snapshotCalls()) != 0 {
				t.Fatalf("refused run touched the store (%d), logged (%q) or ran items (%d)", activity, f.logLines(), len(f.executor.snapshotCalls()))
			}
		})
	}
}

// TestProcessSealedRefusesAnInputThatDisagrees: an input of another owner,
// of another count, or that does not open under its name is an invalid
// input: no item runs and the run ends with reason=input.
func TestProcessSealedRefusesAnInputThatDisagrees(t *testing.T) {
	requests := defaultSealedRunRequests()
	for _, tc := range []struct {
		name   string
		owner  string
		count  int
		sealAs string
	}{
		{name: "another owner", owner: trustedrouter.LookupHash("other"), count: len(requests)},
		{name: "another count", owner: trustedrouter.LookupHash("owner"), count: len(requests) + 1},
		{name: "does not open under its name", owner: trustedrouter.LookupHash("owner"), count: len(requests), sealAs: "input-under-another-name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedRunFixture(t)
			items := append([]Request(nil), requests...)
			for len(items) < tc.count {
				items = append(items, Request{CustomID: "item-extra", Body: json.RawMessage(`{"messages":[{"role":"user","content":"extra"}]}`)})
			}
			plain, err := json.Marshal(encryptedPayload{APIKeyLookupHash: tc.owner, Requests: items})
			if err != nil {
				t.Fatal(err)
			}
			name := inputObjectName(f.id)
			if tc.sealAs != "" {
				name = artifactPrefix + f.id + "/" + tc.sealAs
			}
			sealed, err := f.service.storage.protector.seal(f.held, name, plain)
			if err != nil {
				t.Fatal(err)
			}
			f.putRaw(t, inputObjectName(f.id), sealed)
			j, op, gen := f.claimForRun(t, f.service)
			f.clearLogs()
			if err := f.service.processSealed(t.Context(), j, op, gen); !errors.Is(err, errSealedInput) {
				t.Fatalf("processSealed = %v, want errSealedInput", err)
			}
			if calls := f.executor.snapshotCalls(); len(calls) != 0 {
				t.Fatalf("ran %d items of an invalid input", len(calls))
			}
			want := fmt.Sprintf("batch.sealed_run_failed id=%q reason=input", f.id)
			if lines := f.logLines(); len(lines) != 1 || lines[0] != want {
				t.Fatalf("logs = %q, want [%q]", lines, want)
			}
		})
	}
}

// TestProcessSealedEndsWithAStopAfterTheLastWrite: an operation stopped after
// the record's last write, as a refused renewal of its heartbeat stops it,
// ends the run with that stop and not as complete.
func TestProcessSealedEndsWithAStopAfterTheLastWrite(t *testing.T) {
	f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
	j, op, gen := f.claimForRun(t, f.service)
	f.store.afterPut = func(name string) error {
		if name == f.name {
			op.rememberError(errHardEnd)
		}
		return nil
	}
	f.clearLogs()
	if err := f.service.processSealed(t.Context(), j, op, gen); !errors.Is(err, errHardEnd) {
		t.Fatalf("processSealed = %v, want errHardEnd", err)
	}
	want := fmt.Sprintf("batch.sealed_run_failed id=%q reason=hard_end", f.id)
	if lines := f.logLines(); len(lines) == 0 || lines[len(lines)-1] != want {
		t.Fatalf("logs = %q, want the last line %q", lines, want)
	}
}

// TestProcessSealedWritesUnderItsOwnOperation: the run writes the job's
// record under the operation it was given, not one the claimed record
// carried.
func TestProcessSealedWritesUnderItsOwnOperation(t *testing.T) {
	f := newSealedRunFixture(t)
	j, op, gen := f.claimForRun(t, f.service)
	_, carried, _ := f.openWorkerOp(t, f.service)
	carried.rememberError(errHeldNotClear)
	j.storage = carried
	f.clearLogs()
	if err := f.service.processSealed(t.Context(), j, op, gen); err != nil {
		t.Fatalf("processSealed = %v, want the run finished under its own operation", err)
	}
	if calls := f.executor.snapshotCalls(); len(calls) != len(defaultSealedRunRequests()) {
		t.Fatalf("ran %d items, want %d", len(calls), len(defaultSealedRunRequests()))
	}
}

// TestHardEndWithoutACustodyClock: an operation whose hard end has no custody
// clock to read counts the hard end as reached.
func TestHardEndWithoutACustodyClock(t *testing.T) {
	f := newSealedRunFixture(t)
	op := &storageOperation{job: f.held, protector: f.service.storage.protector}
	op.setHardEnd(f.held.endBound, nil)
	if err := op.check(); !errors.Is(err, errHardEnd) {
		t.Fatalf("check without a custody clock = %v, want errHardEnd", err)
	}
}

// TestProcessSealedWithAnUnfinishedStateIsNotComplete: a run whose stored
// item states do not all say finished (a state the run itself never writes)
// ends with an error instead of as complete, and runs no item.
func TestProcessSealedWithAnUnfinishedStateIsNotComplete(t *testing.T) {
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	for index := range len(defaultSealedRunRequests()) {
		res := Result{
			ID:       resultID(f.id, fmt.Sprintf("item-%d", index)),
			CustomID: fmt.Sprintf("item-%d", index),
			Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req", Body: map[string]any{"ok": true}},
		}
		if _, err := f.service.storeSealedAnswer(t.Context(), op, index, res); err != nil {
			t.Fatal(err)
		}
	}
	plain, err := marshalItemStateCheckpoint(itemState{})
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := f.service.storage.protector.sealItemState(op.job, 0, plain)
	if err != nil {
		t.Fatal(err)
	}
	unfinished, err := artifact.Encode()
	if err != nil {
		t.Fatal(err)
	}
	f.putRaw(t, itemStateName(f.id, 0), unfinished)

	j, runOp, gen := f.claimForRun(t, f.service)
	if err := f.service.processSealed(t.Context(), j, runOp, gen); err == nil {
		t.Fatal("processSealed with an unfinished item state = nil, want an error")
	}
	if calls := f.executor.snapshotCalls(); len(calls) != 0 {
		t.Fatalf("ran %d items, want none", len(calls))
	}
}

// takenAnswerFixture stores an answer for index 0, then stands one second
// before the hard end with fresh marks and clearance, so that the next write
// of index 0 is refused because that answer took the name.
func takenAnswerFixture(t *testing.T) (*sealedRunFixture, *storageOperation, string, Usage) {
	t.Helper()
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	op.setHardEnd(op.job.endBound, f.clocks.clocks().Custody)
	incumbent := Result{
		ID:       resultID(f.id, "item-0"),
		CustomID: "item-0",
		Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "incumbent", Body: map[string]any{"v": 1}},
		Usage:    Usage{PromptTokens: 7, CompletionTokens: 3, TotalTokens: 10, Cost: 0.0005, CostMicrodollars: 500},
	}
	if _, err := f.service.storeSealedAnswer(t.Context(), op, 0, incumbent); err != nil {
		t.Fatalf("store incumbent: %v", err)
	}
	ansName, err := sealedfmt.AnswerName(f.id, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	step := time.Unix(op.job.endBound, 0).Sub(f.clocks.clocks().Custody()) - time.Second
	f.clocks.advance(step)
	f.store.advance(step)
	f.service.storage.marks.writeAll(t.Context())
	if err := op.clear.look(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.clearLogs()
	return f, op, ansName, incumbent.Usage
}

func lateAnswer(f *sealedRunFixture) Result {
	return Result{
		ID:       resultID(f.id, "item-0"),
		CustomID: "item-0",
		Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "late", Body: map[string]any{"v": 2}},
	}
}

// TestTakenAnswerPastTheHardEndIsLoggedBeforeTheRead: when the hard end
// passes while the run's write of an answer is outstanding and the write is
// refused because another answer took the name, the drop is logged once,
// before the standing answer is read. The read uses the run's context, which
// carries the operation's send check; a store that asks it, as the cloud
// store does, refuses the read, and the line is there all the same.
func TestTakenAnswerPastTheHardEndIsLoggedBeforeTheRead(t *testing.T) {
	for _, tc := range []struct {
		name      string
		checkRead bool
	}{
		{"read refused by the send check", true},
		{"read answered", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, op, ansName, standing := takenAnswerFixture(t)
			f.store.beforePut = func(name string) error {
				if name == ansName {
					f.clocks.advanceCustody(time.Second)
				}
				return nil
			}
			if tc.checkRead {
				f.store.beforeGet = func(ctx context.Context, _ string) error { return storageCheck(ctx) }
			}
			state, err := f.service.storeSealedAnswer(sealedItemContext(t.Context(), op, f.id, 0), op, 0, lateAnswer(f))
			f.store.beforePut = nil
			f.store.beforeGet = nil
			if tc.checkRead {
				if !errors.Is(err, errHardEnd) {
					t.Fatalf("storeSealedAnswer = (%+v, %v), want the read's errHardEnd", state, err)
				}
			} else if err != nil || state.usage != standing {
				t.Fatalf("storeSealedAnswer = (%+v, %v), want the standing answer's state", state, err)
			}
			wantLine := fmt.Sprintf("batch.hard_end id=%q kind=managed index=0 what=answer_dropped level=error", f.id)
			if lines := f.logLines(); len(lines) != 1 || lines[0] != wantLine {
				t.Fatalf("logs = %q, want [%q]", lines, wantLine)
			}
		})
	}
}

// TestTakenAnswerBeforeTheHardEndLogsNoDrop: a write refused because another
// answer took the name before the hard end is not a drop at the hard end, so
// no drop is logged, even when the hard end passes while the standing answer
// is read, whether the send check then refuses the read or it is answered.
func TestTakenAnswerBeforeTheHardEndLogsNoDrop(t *testing.T) {
	for _, tc := range []struct {
		name      string
		checkRead bool
	}{
		{"read refused by the send check", true},
		{"read answered", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, op, ansName, standing := takenAnswerFixture(t)
			f.store.beforeGet = func(ctx context.Context, name string) error {
				if name != ansName {
					return nil
				}
				f.clocks.advanceCustody(time.Second)
				if tc.checkRead {
					return storageCheck(ctx)
				}
				return nil
			}
			state, err := f.service.storeSealedAnswer(sealedItemContext(t.Context(), op, f.id, 0), op, 0, lateAnswer(f))
			f.store.beforeGet = nil
			if tc.checkRead {
				if !errors.Is(err, errHardEnd) {
					t.Fatalf("storeSealedAnswer = (%+v, %v), want the read's errHardEnd", state, err)
				}
			} else if err != nil || state.usage != standing {
				t.Fatalf("storeSealedAnswer = (%+v, %v), want the standing answer's state", state, err)
			}
			if !op.pastHardEnd() {
				t.Fatal("the hard end did not pass during the read")
			}
			for _, line := range f.logLines() {
				if strings.HasPrefix(line, "batch.hard_end ") {
					t.Fatalf("drop logged for a refusal before the hard end: %s", line)
				}
			}
		})
	}
}
