package batch

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// managedSealedSteps are the steps of a sealed managed job, each with all of
// its bytes: every write and delete of the store, with the plaintext of what is
// encrypted there, every request, and every log line.
type managedSealedSteps struct {
	mu    sync.Mutex
	steps []string
}

func (s *managedSealedSteps) add(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.steps = append(s.steps, fmt.Sprintf(format, args...))
}

// managedSealedStore notes what a worker writes and deletes.
type managedSealedStore struct {
	*finishHookStore
	steps *managedSealedSteps
	// open gives the text of an object's bytes.
	open func(name string, data []byte) (string, error)
	// counted is told when a record that counts the first item is stored.
	counted chan struct{}
}

func (s managedSealedStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	text, err := s.open(name, data)
	if err != nil {
		return StoredObject{}, err
	}
	s.steps.add("write: %s: %s", name, text)
	stored, err := s.finishHookStore.Put(ctx, name, data, condition)
	if err == nil && strings.Contains(text, `"request_counts":{"total":2,"completed":1,"failed":0}`) {
		select {
		case s.counted <- struct{}{}:
		default:
		}
	}
	return stored, err
}

func (s managedSealedStore) Delete(ctx context.Context, name string, generation int64) error {
	s.steps.add("delete: %s", name)
	return s.finishHookStore.Delete(ctx, name, generation)
}

// openWritten opens what a worker writes of the job. The two values that are
// new in every run, the header's hash and the signature, have names in a
// summary. An answer is opened with the client's key, and its state with the
// job's.
func (f *sealedFinishFixture) openWritten(name string, data []byte) (string, error) {
	ctx, protector := context.Background(), f.service.storage.protector
	switch {
	case name == f.summaryAt:
		// The parser takes a signature of 64 bytes and no other.
		if _, err := sealedfmt.ParseSummary(data); err != nil {
			return "", err
		}
		signed, _, _ := strings.Cut(string(data), `,"sig":"`)
		return strings.Replace(signed, hex.EncodeToString(f.batch.HeaderHash[:]), "HEADER", 1) + `,"sig":64 bytes}`, nil
	case strings.Contains(name, "/answers/"):
		answer, state, err := sealedfmt.ParseStoredAnswer(data)
		if err != nil {
			return "", err
		}
		plaintext, err := sealedfmt.OpenAnswer(f.resultSuite, f.resultKey, answer, f.id, f.batch.HeaderHash, int64(len(f.answerAt)), "")
		if err != nil {
			return "", err
		}
		kept, err := protector.openItemState(f.held, int(answer.Index), state)
		return fmt.Sprintf("index %d, run %q: %s, state: %s", answer.Index, answer.Run, plaintext, kept), err
	default:
		_, record, err := protector.openJob(ctx, f.id, name, f.manifestName, data, func(context.Context) ([]byte, error) {
			manifest, _ := f.store.object(f.manifestName)
			return manifest.data, nil
		})
		return string(record), err
	}
}

// requireSteps compares the steps, and the log lines behind them, with those
// of the release before sealed Pool jobs had a worker. The job's id is random,
// so it has a name here, as the ids that are made from it have. How long a
// request took is real time, so it has one as well.
func (s *managedSealedSteps) requireSteps(t *testing.T, f *sealedFinishFixture, want string) {
	t.Helper()
	for _, line := range f.logLines() {
		s.add("log: %s", line)
	}
	names := strings.NewReplacer(
		f.id, "JOB", resultID(f.id, "item-0"), "RESULT-0", resultID(f.id, "item-1"), "RESULT-1",
		trustedrouter.LookupHash("owner"), "OWNER", "trustedrouter-batches/v1/", "",
	)
	took := regexp.MustCompile(`elapsed_ms=[0-9]+`)
	s.mu.Lock()
	defer s.mu.Unlock()
	wanted := strings.Split(strings.TrimSpace(want), "\n")
	for i := range max(len(s.steps), len(wanted)) {
		step, before := "nothing", "nothing"
		if i < len(s.steps) {
			step = took.ReplaceAllString(names.Replace(s.steps[i]), "elapsed_ms=TIME")
		}
		if i < len(wanted) {
			before = wanted[i]
		}
		if step != before {
			t.Errorf("step %d is\n%s\nand was\n%s", i+1, step, before)
		}
	}
}

// A sealed managed job is what it was before sealed Pool jobs had a worker
// (docs/design/sealed-pool-orders.md, "What has to be shown"): the bytes that
// are stored from its first item to its end, what is sent to a provider and
// the log lines. What its create stores is in
// TestManagedSealedCreateStoresTheSameBytes.
func TestManagedSealedJobIsAsBefore(t *testing.T) {
	begin := func(t *testing.T) (*sealedFinishFixture, *Service, *managedSealedSteps) {
		f, steps, counted := newSealedFinishFixture(t, 2), &managedSealedSteps{}, make(chan struct{}, 1)
		f.executor.fn = func(_ context.Context, owner, endpoint string, body []byte, key string) (int, string, []byte, error) {
			second := strings.HasSuffix(key, ":1")
			if second {
				// The worker writes the count of the first item beside the second
				// request. Here the request comes after it, so that the steps have
				// one order.
				select {
				case <-counted:
				case <-time.After(30 * time.Second):
					t.Error("the first item is not counted")
				}
			}
			steps.add("request: %s for %s as %s: %s", endpoint, owner, key, body)
			if second {
				return http.StatusBadRequest, "req-2", []byte(`{"error":{"message":"no","type":"invalid_request_error","code":"bad_request"}}`), nil
			}
			return http.StatusOK, "req-1", []byte(`{"id":"chatcmpl-1","usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1500}}`), nil
		}
		worker := f.newWorkerOn(t, "batch_worker_sealed_1", managedSealedStore{finishHookStore: f.hooks, steps: steps, open: f.openWritten, counted: counted}, f.keys)
		return f, worker, steps
	}
	t.Run("both requests run", func(t *testing.T) {
		f, worker, steps := begin(t)
		if err := f.work(t, worker); err != nil {
			t.Fatal(err)
		}
		steps.requireSteps(t, f, managedSealedRunSteps)
	})
	t.Run("one is not run until the hard end", func(t *testing.T) {
		f, worker, steps := begin(t)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()+45, worker, f.service)
		f.clearLogs()
		if err := f.work(t, worker); err != nil {
			t.Fatal(err)
		}
		steps.requireSteps(t, f, managedSealedLateSteps)
	})
}

const managedSealedRunSteps = `
write: active/JOB.json: {"id":"JOB","object":"batch","endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini","completion_window":"24h","status":"in_progress","created_at":1800000090,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"owner_lookup_hash":"OWNER","input_object":"artifacts/JOB/input.enc","lease_owner":"batch_worker_sealed_1","lease_until":1800000210,"expires_at":1800086490,"sealed":true,"end_bound":1800090090}
request: /v1/chat/completions for OWNER as tr-batch:JOB:0: {"messages":[{"role":"user","content":"item 0"}],"model":"openai/gpt-4o-mini"}
write: artifacts/JOB/answers/00000000.json: index 0, run "": {"id":"RESULT-0","custom_id":"item-0","response":{"status_code":200,"request_id":"req-1","body":{"id":"chatcmpl-1","usage":{"completion_tokens":5,"cost_microdollars":1500,"prompt_tokens":10}}},"error":null}, state: {"finished":true,"failed":false,"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"cost":0.0015,"is_byok":false},"cost_microdollars":1500}
write: active/JOB.json: {"id":"JOB","object":"batch","endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini","completion_window":"24h","status":"in_progress","created_at":1800000090,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"owner_lookup_hash":"OWNER","input_object":"artifacts/JOB/input.enc","lease_owner":"batch_worker_sealed_1","lease_until":1800000210,"expires_at":1800086490,"sealed":true,"end_bound":1800090090}
request: /v1/chat/completions for OWNER as tr-batch:JOB:1: {"messages":[{"role":"user","content":"item 1"}],"model":"openai/gpt-4o-mini"}
write: artifacts/JOB/answers/00000001.json: index 1, run "": {"id":"RESULT-1","custom_id":"item-1","response":null,"error":{"code":"bad_request","message":"no","type":"invalid_request_error"}}, state: {"finished":true,"failed":true,"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0,"cost":0,"is_byok":false},"cost_microdollars":0}
write: active/JOB.json: {"id":"JOB","object":"batch","endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini","completion_window":"24h","status":"finalizing","created_at":1800000090,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":1},"usage":null,"results":null,"error":null,"owner_lookup_hash":"OWNER","input_object":"artifacts/JOB/input.enc","lease_owner":"batch_worker_sealed_1","lease_until":1800000210,"expires_at":1800086490,"sealed":true,"end_bound":1800090090}
write: final/JOB.json: {"v":1,"batch_id":"JOB","header_hash":"HEADER","epoch":"e102030405060708090a0b0c0d0e0f10","status":"completed","count":2,"completed":1,"failed":1,"created_at":1800000090,"finalized_at":1800000000,"ended_at":1800000000,"usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1500,"is_byok":false},"sig":64 bytes}
write: jobs/JOB.json: {"id":"JOB","object":"batch","endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini","completion_window":"24h","status":"completed","created_at":1800000090,"finalized_at":1800000000,"request_counts":{"total":2,"completed":1,"failed":1},"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"cost":0.0015,"is_byok":false},"results":null,"error":null,"owner_lookup_hash":"OWNER","input_object":"artifacts/JOB/input.enc","expires_at":1800086490,"sealed":true,"end_bound":1800090090,"ended_at":1800000000}
delete: artifacts/JOB/input.enc
delete: active/JOB.json
log: batch.item_end id="JOB" index=0 status=200 attempts=1 outcome="success" elapsed_ms=TIME prompt_tokens=10 completion_tokens=5 cost_microdollars=1500 is_byok=false
log: batch.item_end id="JOB" index=1 status=400 attempts=1 outcome="http_error" elapsed_ms=TIME prompt_tokens=0 completion_tokens=0 cost_microdollars=0 is_byok=false
log: batch.final id="JOB" status=completed completed=1 failed=1
`

const managedSealedLateSteps = `
write: active/JOB.json: {"id":"JOB","object":"batch","endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini","completion_window":"24h","status":"in_progress","created_at":1800000090,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"owner_lookup_hash":"OWNER","input_object":"artifacts/JOB/input.enc","lease_owner":"batch_worker_sealed_1","lease_until":1800090345,"expires_at":1800086490,"sealed":true,"end_bound":1800090090}
write: active/JOB.json: {"id":"JOB","object":"batch","endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini","completion_window":"24h","status":"expired","created_at":1800000090,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"owner_lookup_hash":"OWNER","input_object":"artifacts/JOB/input.enc","lease_owner":"batch_worker_sealed_1","lease_until":1800090345,"expires_at":1800086490,"sealed":true,"end_bound":1800090090}
write: artifacts/JOB/answers/00000001.json: index 1, run "": {"id":"RESULT-1","custom_id":"item-1","response":null,"error":{"code":"batch_item_not_run","message":"The item did not run before the job's hard end."}}, state: {"finished":true,"failed":true,"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0,"cost":0,"is_byok":false},"cost_microdollars":0}
write: final/JOB.json: {"v":1,"batch_id":"JOB","header_hash":"HEADER","epoch":"e102030405060708090a0b0c0d0e0f10","status":"expired","count":2,"completed":1,"failed":1,"created_at":1800000090,"finalized_at":1800090135,"ended_at":1800090090,"usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1500,"is_byok":false},"sig":64 bytes}
write: jobs/JOB.json: {"id":"JOB","object":"batch","endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini","completion_window":"24h","status":"expired","created_at":1800000090,"finalized_at":1800090135,"request_counts":{"total":2,"completed":1,"failed":1},"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"cost":0.0015,"is_byok":false},"results":null,"error":null,"owner_lookup_hash":"OWNER","input_object":"artifacts/JOB/input.enc","expires_at":1800086490,"sealed":true,"end_bound":1800090090,"ended_at":1800090090}
delete: artifacts/JOB/input.enc
delete: active/JOB.json
log: batch.final id="JOB" status=expired completed=1 failed=1
`
