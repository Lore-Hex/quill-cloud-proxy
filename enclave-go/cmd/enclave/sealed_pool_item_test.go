package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/abuse"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/authcache"
	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
)

// An item of a sealed Pool batch, as the batch worker runs it: its mark on the
// context, a grant of its own batch's order, and its own key.
const (
	sealedPoolBatchID = "batch_pool_0123456789abcdef0123456789abcdef"
	sealedPoolOrderID = "pool_0123456789abcdef0123456789abcdef"
	sealedPoolItemKey = "tr-batch:" + sealedPoolBatchID + ":5"

	// poolContentMark is in every text of the test requests, the test answers
	// and the test providers' errors, so a log line that shows any of them
	// has it.
	poolContentMark = "mark7c1d"
)

func sealedPoolGrant() trustedrouter.AuctionGrant {
	grant := validAuctionGrant(false)
	grant.OrderID = sealedPoolOrderID
	return grant
}

func markSealedPoolItem(ctx context.Context) context.Context {
	return trustedrouter.WithSealedItem(ctx, sealedPoolBatchID, 5)
}

type poolItemRequest struct{ name, endpoint, body string }

var poolItemRequests = []poolItemRequest{
	{"chat", "/v1/chat/completions", `{"model":"grade/a","stream":false,"user":"mark7c1d-user","max_tokens":32,` +
		`"messages":[{"role":"system","content":"mark7c1d system"},{"role":"user","content":"mark7c1d prompt"}],` +
		`"tools":[{"type":"function","function":{"name":"mark7c1d_tool","description":"mark7c1d text","parameters":{"type":"object","properties":{"mark7c1d_field":{"type":"string"}}}}}]}`},
	{"responses", "/v1/responses", `{"model":"grade/a","stream":false,"user":"mark7c1d-user","max_output_tokens":32,` +
		`"instructions":"mark7c1d system","input":"mark7c1d prompt"}`},
	{"messages", "/v1/messages", `{"model":"grade/a","stream":false,"metadata":{"user_id":"mark7c1d-user"},"max_tokens":32,` +
		`"system":"mark7c1d system","messages":[{"role":"user","content":"mark7c1d prompt"}]}`},
}

// poolItemRun is what one item's run came to: what ExecuteGranted returned,
// and every log line written meanwhile.
type poolItemRun struct {
	status  int
	body    string
	outcome trustedrouter.AuctionGrantOutcome
	err     error
	logs    string
}

// runPoolItem runs one item under ctx, sealed or as an ordinary Pool item, from
// the executor on, and checks that the control plane was never called.
func runPoolItem(t *testing.T, ctx context.Context, sealed bool, request poolItemRequest, backend llm.Client) poolItemRun {
	t.Helper()
	return runPoolItemUnder(t, ctx, sealed, request, backend, sealedPoolGrant())
}

func runPoolItemUnder(t *testing.T, ctx context.Context, sealed bool, request poolItemRequest, backend llm.Client, grant trustedrouter.AuctionGrant) poolItemRun {
	t.Helper()
	isolateProviderCircuits(t)
	retries := isolateSettlementRetries(t)
	cp := newAuctionControlPlaneSpy(t)
	if sealed {
		ctx = markSealedPoolItem(ctx)
	}
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway(true)}
	var run poolItemRun
	run.logs = captureStderr(t, func() {
		var body []byte
		run.status, _, body, run.outcome, run.err = executor.ExecuteGranted(
			ctx, trustedrouter.LookupHash("buyer-secret-bearer"), request.endpoint, []byte(request.body), sealedPoolItemKey, grant,
		)
		run.body = string(body)
	})
	cp.assertZeroCalls(t)
	if len(retries.jobs) != 0 {
		t.Fatalf("%d billing calls wait to be sent, want none", len(retries.jobs))
	}
	if sealed {
		if used, ok := batchapi.SealedItemSettledUsage(ctx, batchapi.Usage{}); ok {
			t.Fatalf("the item's mark holds a charge: %+v", used)
		}
	}
	if !strings.Contains(run.logs, "enclave.request_end") {
		t.Fatalf("control: the log lines were not captured: %q", run.logs)
	}
	for _, line := range strings.Split(run.logs, "\n") {
		if strings.Contains(line, poolContentMark) {
			t.Errorf("a log line shows content: %s", line)
		}
	}
	return run
}

// tokenCounts is the part of a usage that a run keeps for a sealed item.
func tokenCounts(u trustedrouter.Usage) trustedrouter.Usage {
	return trustedrouter.Usage{
		InputTokens: u.InputTokens, OutputTokens: u.OutputTokens, UsageEstimated: u.UsageEstimated, ReasoningTokens: u.ReasoningTokens,
		CacheReadInputTokens: u.CacheReadInputTokens, CacheCreationInputTokens: u.CacheCreationInputTokens,
		CacheCreation1hInputTokens: u.CacheCreation1hInputTokens, InputExcludesCache: u.InputExcludesCache,
	}
}

var poolAnswerIDs = regexp.MustCompile(`"(id|created|created_at|completed_at|request_id)":("[^"]*"|[0-9.]+)`)

// sameAsOrdinary checks that a sealed item's run came to what the same run
// comes to for an ordinary Pool item: the answer, but for the ids and times
// made for each, the error, and everything the batch worker reads its next
// step from. The run of a sealed item keeps the token counts of the usage
// alone.
func sameAsOrdinary(t *testing.T, sealed, ordinary poolItemRun) {
	t.Helper()
	if sealed.status != ordinary.status || poolAnswerIDs.ReplaceAllString(sealed.body, `"$1":0`) != poolAnswerIDs.ReplaceAllString(ordinary.body, `"$1":0`) {
		t.Errorf("answer = %d %.600s\nan ordinary Pool item's = %d %.600s", sealed.status, sealed.body, ordinary.status, ordinary.body)
	}
	// An error can carry more than its text: that of an answer too large to
	// return has the usage.
	if !reflect.DeepEqual(sealed.err, ordinary.err) {
		t.Errorf("error = %#v, an ordinary Pool item's = %#v", sealed.err, ordinary.err)
	}
	want := ordinary.outcome
	want.Usage = tokenCounts(want.Usage)
	if !reflect.DeepEqual(sealed.outcome, want) {
		t.Errorf("outcome = %+v\nan ordinary Pool item's = %+v", sealed.outcome, want)
	}
}

// poolEvidence is what the batch worker reads an item's next step from
// (executeAuctionGrantedItem).
type poolEvidence struct {
	authorized, settled, failed           bool
	attempts, raw                         int
	answered, providerFailed, interrupted bool
}

func evidenceOf(o trustedrouter.AuctionGrantOutcome) poolEvidence {
	return poolEvidence{o.Authorized, o.Settled, o.Failed, o.ProviderAttempts, o.ProviderRawStatus,
		o.ProviderAnswered, o.ProviderFailed, o.ProviderInterrupted}
}

// itemDeadline is a context whose deadline passes when the test says so. A
// timer could pass on a busy machine before the provider got to the point that
// the test is about; TestSealedPoolItemNineMinutes has the real deadline.
type itemDeadline struct {
	context.Context
	once   sync.Once
	passed chan struct{}
}

func (d *itemDeadline) Done() <-chan struct{} { return d.passed }
func (d *itemDeadline) pass()                 { d.once.Do(func() { close(d.passed) }) }
func (d *itemDeadline) Err() error {
	select {
	case <-d.passed:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// heldPoolLLM is a provider that gets to a point of its answer, says so, and
// then waits for the end of the request.
type heldPoolLLM struct {
	// open says that it sends the status line of a success, and partial that
	// it sends the beginning of an answer as well.
	open, partial bool
	reached       func()
}

func (f *heldPoolLLM) InvokeStreaming(ctx context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	upstreamtrace.MarkAsked(ctx)
	if f.open || f.partial {
		upstreamerror.Open(out)
	}
	if f.partial {
		if err := writePoolAnswerStart(out); err != nil {
			return err
		}
	}
	f.reached()
	<-ctx.Done()
	return ctx.Err()
}

func writePoolAnswerStart(out io.Writer) error {
	_, err := io.WriteString(out,
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_upstream\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"upstream\",\"stop_reason\":null,\"usage\":{\"input_tokens\":19,\"output_tokens\":0}}}\n\n"+
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"mark7c1d answer\"}}\n\n")
	return err
}

func poolProviderStatus(status int) error {
	return &upstreamerror.Error{Status: status, Body: `{"error":{"message":"mark7c1d text","type":"mark7c1d_type","code":"mark7c1d_code","param":"mark7c1d_param"}}`}
}

// TestSealedPoolItemFromTheExecutorToTheOutcome runs an item of a sealed Pool
// batch on each of the three endpoints through each way its run can end, and
// the same item of an ordinary Pool batch beside it. The outcome says what it
// says for the ordinary one, so the batch worker tells the same cases apart: a
// provider that had not answered at all when the time was up, one that had
// begun to, a refusal of the request, an overload, a canceled run, and a
// refusal of the gateway's own before any provider was asked. No run calls the
// control plane, and no log line shows content.
func TestSealedPoolItemFromTheExecutorToTheOutcome(t *testing.T) {
	stubTransientRetrySleep(t)
	answer := auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "mark7c1d answer"}
	steps := func(steps ...auctionStep) func(func()) llm.Client {
		return func(func()) llm.Client {
			return &auctionScriptedLLM{steps: steps, success: auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "mark7c1d answer"}}
		}
	}
	held := func(open, partial bool) func(func()) llm.Client {
		return func(end func()) llm.Client { return &heldPoolLLM{open: open, partial: partial, reached: end} }
	}
	const canceled, deadline = "canceled", "deadline"
	for _, tc := range []struct {
		name string
		// provider makes the stand-in for the provider; end ends the item's
		// context in the way that ended says.
		provider func(end func()) llm.Client
		ended    string
		status   int
		want     poolEvidence
	}{
		{name: "a success", provider: steps(auctionStep{}), status: 200,
			want: poolEvidence{authorized: true, settled: true, attempts: 1, answered: true}},
		{name: "a success at the second try", provider: steps(auctionStep{err: poolProviderStatus(503)}, auctionStep{}), status: 200,
			want: poolEvidence{authorized: true, settled: true, attempts: 2, answered: true}},
		{name: "the provider refuses the request", provider: steps(auctionStep{err: poolProviderStatus(400)}), status: 400,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, raw: 400, providerFailed: true}},
		{name: "the provider refuses the size of the request", provider: steps(auctionStep{err: poolProviderStatus(413)}), status: 413,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, raw: 413, providerFailed: true}},
		{name: "the adapter refuses the request before it sends anything", status: 400,
			provider: steps(auctionStep{err: &adapter.AdapterError{Status: http.StatusBadRequest, Message: "unsupported parameter"}}),
			want:     poolEvidence{authorized: true, failed: true}},
		{name: "the provider is overloaded", provider: steps(auctionStep{err: poolProviderStatus(429)}), status: 429,
			want: poolEvidence{authorized: true, failed: true, attempts: 3, raw: 429, providerFailed: true}},
		{name: "the provider fails", provider: steps(auctionStep{err: poolProviderStatus(503)}), status: 503,
			want: poolEvidence{authorized: true, failed: true, attempts: 3, raw: 503, providerFailed: true}},
		{name: "the provider's account is out of credit", provider: steps(auctionStep{err: poolProviderStatus(402)}), status: 503,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, raw: 402, providerFailed: true}},
		{name: "the provider ends without an answer", provider: steps(auctionStep{open: true, empty: true}), status: 502,
			want: poolEvidence{authorized: true, failed: true, attempts: 3, providerFailed: true}},
		{name: "the provider breaks off its answer", provider: steps(auctionStep{open: true, partial: true, err: errors.New("unexpected EOF")}), status: 502,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, answered: true, providerFailed: true}},
		{name: "canceled before the provider answered", provider: held(false, false), ended: canceled, status: 502,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, interrupted: true}},
		{name: "canceled while the provider answers", provider: held(true, true), ended: canceled, status: 502,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, answered: true, interrupted: true}},
		{name: "the deadline before the provider answered", provider: held(false, false), ended: deadline, status: 502,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, interrupted: true}},
		{name: "the deadline after a status line alone", provider: held(true, false), ended: deadline, status: 502,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, interrupted: true}},
		{name: "the deadline while the provider answers", provider: held(true, true), ended: deadline, status: 502,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, answered: true, interrupted: true}},
	} {
		for _, request := range poolItemRequests {
			t.Run(tc.name+"/"+request.name, func(t *testing.T) {
				run := func(sealed bool) poolItemRun {
					deadlined := &itemDeadline{Context: context.Background(), passed: make(chan struct{})}
					ctx, cancel := context.WithCancel(deadlined)
					defer cancel()
					end := func() {}
					switch tc.ended {
					case canceled:
						end = cancel
					case deadline:
						end = deadlined.pass
					}
					result := runPoolItem(t, ctx, sealed, request, tc.provider(end))
					if want := map[string]error{canceled: context.Canceled, deadline: context.DeadlineExceeded}[tc.ended]; !errors.Is(ctx.Err(), want) {
						t.Fatalf("control: the item's context ended with %v, want %v", ctx.Err(), want)
					}
					return result
				}
				sealed := run(true)
				if sealed.err != nil || sealed.status != tc.status {
					t.Errorf("ExecuteGranted = (%d, %v), want status %d: %.400s", sealed.status, sealed.err, tc.status, sealed.body)
				}
				if got := evidenceOf(sealed.outcome); got != tc.want {
					t.Errorf("outcome = %+v, want %+v", got, tc.want)
				}
				if sealed.outcome.DuplicateTerminals != 0 {
					t.Errorf("the item ended %d times more", sealed.outcome.DuplicateTerminals)
				}
				var used trustedrouter.Usage
				if tc.want.settled {
					// The stand-in reports its prompt as a native messages stream
					// does, without the cached part.
					used = trustedrouter.Usage{InputTokens: answer.inputTokens, OutputTokens: answer.outputTokens, InputExcludesCache: true}
					if !strings.Contains(sealed.body, answer.text) {
						t.Errorf("the answer is missing: %.400s", sealed.body)
					}
				}
				if !reflect.DeepEqual(sealed.outcome.Usage, used) {
					t.Errorf("usage = %+v, want %+v", sealed.outcome.Usage, used)
				}
				sameAsOrdinary(t, sealed, run(false))
			})
		}
	}
}

// pacedPoolLLM answers in the time a test gives it: its first output after
// first, or never, and the end of its answer after whole, or never.
type pacedPoolLLM struct {
	first, whole time.Duration
	endedAfter   time.Duration
}

func (f *pacedPoolLLM) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, anthropicReq *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	started := time.Now()
	defer func() { f.endedAfter = time.Since(started) }()
	upstreamtrace.MarkAsked(ctx)
	wait := func(until time.Duration) error {
		if until == 0 {
			<-ctx.Done()
			return ctx.Err()
		}
		timer := time.NewTimer(until - time.Since(started))
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	if err := wait(f.first); err != nil {
		return err
	}
	if f.whole == 0 {
		if err := writePoolAnswerStart(out); err != nil {
			return err
		}
		return wait(0)
	}
	if err := wait(f.whole); err != nil {
		return err
	}
	return (&auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "mark7c1d answer"}).InvokeStreaming(ctx, req, anthropicReq, out, options...)
}

// TestSealedPoolItemNineMinutes runs items under the nine minutes that the
// batch worker gives an item of a Pool job, on either side of the provider's
// first output, and beside each the same item of an ordinary Pool batch. The
// clock is the test's own, so each end is exact.
func TestSealedPoolItemNineMinutes(t *testing.T) {
	const limit = 9 * time.Minute
	for _, tc := range []struct {
		name        string
		provider    pacedPoolLLM
		firstOutput time.Duration // the gateway's own limit for a first output, if not the usual one
		endedAfter  time.Duration
		passed      bool
		want        poolEvidence
	}{
		{name: "an answer that is ready a second before", provider: pacedPoolLLM{first: time.Minute, whole: limit - time.Second}, firstOutput: 2 * limit, endedAfter: limit - time.Second,
			want: poolEvidence{authorized: true, settled: true, attempts: 1, answered: true}},
		{name: "no output at all", firstOutput: 2 * limit, endedAfter: limit, passed: true,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, interrupted: true}},
		{name: "a first output a second before, and no end", provider: pacedPoolLLM{first: limit - time.Second}, firstOutput: 2 * limit, endedAfter: limit, passed: true,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, answered: true, interrupted: true}},
		{name: "a first output within the usual limit, and no end", provider: pacedPoolLLM{first: 4 * time.Minute}, endedAfter: limit, passed: true,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, answered: true, interrupted: true}},
		{name: "no output within the usual limit for a first one", endedAfter: 5 * time.Minute,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, providerFailed: true}},
	} {
		for _, request := range poolItemRequests {
			t.Run(tc.name+"/"+request.name, func(t *testing.T) {
				oldFinal := finalCandidateFirstByteBudget
				t.Cleanup(func() { finalCandidateFirstByteBudget = oldFinal })
				finalCandidateFirstByteBudget = 5 * time.Minute
				if tc.firstOutput != 0 {
					finalCandidateFirstByteBudget = tc.firstOutput
				}
				run := func(sealed bool) (result poolItemRun) {
					isolateProviderCircuits(t)
					cp := newAuctionControlPlaneSpy(t)
					executor := &batchEnclaveExecutor{registry: auth.New(nil), gateway: cp.gateway(true)}
					result.logs = captureStderr(t, func() {
						synctest.Test(t, func(t *testing.T) {
							provider := tc.provider
							executor.backend = &provider
							ctx, cancel := context.WithTimeout(t.Context(), limit)
							defer cancel()
							if sealed {
								ctx = markSealedPoolItem(ctx)
							}
							var body []byte
							result.status, _, body, result.outcome, result.err = executor.ExecuteGranted(
								ctx, trustedrouter.LookupHash("buyer-secret-bearer"), request.endpoint, []byte(request.body), sealedPoolItemKey, sealedPoolGrant(),
							)
							result.body = string(body)
							if provider.endedAfter != tc.endedAfter {
								t.Errorf("the provider's work ended after %v, want %v", provider.endedAfter, tc.endedAfter)
							}
							if passed := errors.Is(ctx.Err(), context.DeadlineExceeded); passed != tc.passed {
								t.Errorf("the item's deadline passed: %v, want %v", passed, tc.passed)
							}
						})
					})
					cp.assertZeroCalls(t)
					if strings.Contains(result.logs, poolContentMark) {
						t.Errorf("a log line shows content: %s", result.logs)
					}
					return result
				}
				sealed := run(true)
				if got := evidenceOf(sealed.outcome); got != tc.want || sealed.err != nil {
					t.Errorf("outcome = %+v with error %v, want %+v", got, sealed.err, tc.want)
				}
				sameAsOrdinary(t, sealed, run(false))
			})
		}
	}
}

// TestSealedPoolItemAnswerTooLarge: an answer that is too large to return is
// settled, as for an ordinary Pool item. The error is the one a sealed item
// has for it, with the tokens of the run and without a cost, since nothing was
// billed for the item.
func TestSealedPoolItemAnswerTooLarge(t *testing.T) {
	for _, request := range poolItemRequests {
		t.Run(request.name, func(t *testing.T) {
			run := runPoolItem(t, context.Background(), true, request, &chunkedTextLLM{chunk: 1 << 20, total: 64 << 20})
			var tooLarge *batchapi.ResponseTooLargeError
			if !errors.As(run.err, &tooLarge) || run.status != 0 || run.body != "" {
				t.Fatalf("ExecuteGranted = (%d, %d bytes, %v), want an answer too large to return", run.status, len(run.body), run.err)
			}
			if want := (batchapi.Usage{PromptTokens: 12, CompletionTokens: 15, TotalTokens: 27}); tooLarge.Usage != want {
				t.Fatalf("the error's usage = %+v, want %+v", tooLarge.Usage, want)
			}
			if got, want := evidenceOf(run.outcome), (poolEvidence{authorized: true, settled: true, attempts: 1, answered: true}); got != want {
				t.Fatalf("outcome = %+v, want %+v", got, want)
			}
			if used := run.outcome.Usage; used.InputTokens != 12 || used.OutputTokens != 15 {
				t.Fatalf("usage = %+v, want 12 and 15 tokens", used)
			}
			if request.name == "chat" {
				sameAsOrdinary(t, run, runPoolItem(t, context.Background(), false, request, &chunkedTextLLM{chunk: 1 << 20, total: 64 << 20}))
			}
		})
	}
}

// checkedPoolLLM sends each invocation to a local server as the adapters do:
// through sendcheck, on the invocation's context. asksFirst marks the provider
// as asked before anything is sent, and rewords the error of a refused send,
// as some adapters do. repeats sends once more itself when the provider failed,
// as the chutes client does with another instance, and returns the failure when
// that is refused. asksMore sends once more in the middle of the answer.
type checkedPoolLLM struct {
	url       string
	asksFirst bool
	repeats   bool
	asksMore  bool
	calls     atomic.Int64
	sending   atomic.Pointer[checkedSend]
}

// checkedSend is a send that is being made, and how often its check was asked.
type checkedSend struct {
	ctx   context.Context
	asked int
}

// asks counts a question about the send that is being made and returns the
// send's context, or nil if there is none.
func (f *checkedPoolLLM) asks() (context.Context, int) {
	send := f.sending.Load()
	if send == nil {
		return nil, 0
	}
	send.asked++
	return send.ctx, send.asked
}

func (f *checkedPoolLLM) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, anthropicReq *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	f.calls.Add(1)
	f.sending.Store(&checkedSend{ctx: ctx})
	defer f.sending.Store(nil)
	if f.asksFirst {
		upstreamtrace.MarkAsked(ctx)
	}
	if err := f.send(ctx); err != nil {
		var failed *upstreamerror.Error
		if !f.repeats || !errors.As(err, &failed) {
			return err
		}
		if f.send(ctx) != nil {
			sendcheck.NoteOutcome(ctx)
			return err
		}
	}
	if f.asksMore {
		begins := &auctionScriptedLLM{steps: []auctionStep{{partial: true, empty: true}}}
		if err := begins.InvokeStreaming(ctx, req, anthropicReq, out, options...); err != nil {
			return err
		}
		return f.send(ctx)
	}
	return (&auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "mark7c1d answer"}).InvokeStreaming(ctx, req, anthropicReq, out, options...)
}

func (f *checkedPoolLLM) send(ctx context.Context) error {
	send, err := http.NewRequestWithContext(ctx, http.MethodPost, f.url, strings.NewReader("{}"))
	if err != nil {
		return err
	}
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	resp, err := sendcheck.Do(&http.Client{Transport: transport}, send)
	if err != nil {
		if f.asksFirst {
			return errors.New("llm/test: the request was not verified")
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return &upstreamerror.Error{Status: resp.StatusCode, Body: string(body)}
	}
	return nil
}

// TestSealedPoolItemAsksItsCheckBeforeEverySend: the check that the batch
// worker puts on an item's context is asked before the item is sent and before
// it is sent again, at the last moment, when its connection is there. When it
// refuses, the provider receives nothing. The outcome counts no attempt for
// the send that was refused, so it is not reported as the provider's overload,
// and the item stays open. Nor does the provider's circuit count it, for an item
// of a managed batch either. An attempt that was made stays counted.
func TestSealedPoolItemAsksItsCheckBeforeEverySend(t *testing.T) {
	stubTransientRetrySleep(t)
	refusal := errors.New("the claim has ended")
	for _, tc := range []struct {
		name string
		// The check is asked twice for each send: before it, and when its
		// connection is there. refuseAt is the question from which it refuses.
		refuseAt  int64
		statuses  []int // what the provider answers, in turn; the last one again
		asksFirst bool
		repeats   bool
		asksMore  bool
		received  int64
		want      poolEvidence
	}{
		{name: "allowed", refuseAt: 100, statuses: []int{200}, received: 1,
			want: poolEvidence{authorized: true, settled: true, attempts: 1, answered: true}},
		{name: "allowed, and sent again", refuseAt: 100, statuses: []int{503, 200}, received: 2,
			want: poolEvidence{authorized: true, settled: true, attempts: 2, answered: true}},
		{name: "refused before the first send", refuseAt: 1, statuses: []int{200},
			want: poolEvidence{authorized: true, failed: true}},
		{name: "refused when the first connection is there", refuseAt: 2, statuses: []int{200},
			want: poolEvidence{authorized: true, failed: true}},
		{name: "refused before the first send, reworded", refuseAt: 1, statuses: []int{200}, asksFirst: true,
			want: poolEvidence{authorized: true, failed: true}},
		{name: "refused when the first connection is there, reworded", refuseAt: 2, statuses: []int{200}, asksFirst: true,
			want: poolEvidence{authorized: true, failed: true}},
		{name: "refused before it is sent again", refuseAt: 3, statuses: []int{503}, received: 1,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, raw: 503, providerFailed: true}},
		{name: "refused when the second connection is there", refuseAt: 4, statuses: []int{503}, received: 1,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, raw: 503, providerFailed: true}},
		{name: "refused before the adapter sends it again", refuseAt: 3, statuses: []int{503}, repeats: true, received: 1,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, raw: 503, providerFailed: true}},
		{name: "refused after the provider began to answer", refuseAt: 3, statuses: []int{200}, asksMore: true, received: 1,
			want: poolEvidence{authorized: true, failed: true, attempts: 1, answered: true, providerFailed: true}},
	} {
		for _, request := range poolItemRequests {
			t.Run(tc.name+"/"+request.name, func(t *testing.T) {
				var received, asked atomic.Int64
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					n := received.Add(1)
					w.WriteHeader(tc.statuses[min(int(n), len(tc.statuses))-1])
				}))
				defer server.Close()
				ctx := sendcheck.With(context.Background(), func() error {
					if asked.Add(1) >= tc.refuseAt {
						return refusal
					}
					return nil
				})
				provider := &checkedPoolLLM{url: server.URL, asksFirst: tc.asksFirst, repeats: tc.repeats, asksMore: tc.asksMore}
				run := runPoolItem(t, ctx, true, request, provider)
				if got := evidenceOf(run.outcome); got != tc.want {
					t.Errorf("outcome = %+v, want %+v (status %d, %.300s)", got, tc.want, run.status, run.body)
				}
				if received.Load() != tc.received {
					t.Errorf("the provider received %d requests, want %d", received.Load(), tc.received)
				}
				if tc.refuseAt < 100 && (asked.Load() < tc.refuseAt || run.outcome.ErrorType == "adapter_error" || run.outcome.ErrorType == "client_error") {
					t.Errorf("asked %d times, ended as %q: want the refusal, and not one of the request's own", asked.Load(), run.outcome.ErrorType)
				}
			})
		}
	}

	// More of these than open a provider's circuit, and then an item that is
	// allowed: the provider is asked after sends that were held back, whatever
	// their errors looked like, and is closed off after failures of its own.
	for _, tc := range []struct {
		name string
		// check answers a question about a send of the item. The item's sends and
		// the questions about each are counted from 1. ctx is the send's.
		check       func(ctx context.Context, send, question int) error
		firstOutput time.Duration // the gateway's own limit for a first output, if not the usual one
		asksFirst   bool
		repeats     bool
		closed      bool
	}{
		{name: "refused", check: func(context.Context, int, int) error { return refusal }},
		{name: "refused with the words of a timeout when the connection is there", check: func(_ context.Context, _, question int) error {
			if question == 1 {
				return nil
			}
			return context.DeadlineExceeded
		}},
		{name: "refused after the time for a first output", firstOutput: 20 * time.Millisecond, check: func(ctx context.Context, _, _ int) error {
			<-ctx.Done()
			return refusal
		}},
		{name: "allowed after the time for a first output", firstOutput: 20 * time.Millisecond, asksFirst: true, check: func(ctx context.Context, _, _ int) error {
			<-ctx.Done()
			return nil
		}},
		{name: "allowed, and the provider fails", closed: true, check: func(context.Context, int, int) error { return nil }},
		{name: "allowed, and refused before it is sent again", closed: true, check: func(_ context.Context, send, _ int) error {
			if send == 1 {
				return nil
			}
			return refusal
		}},
		{name: "allowed, and refused before the adapter sends it again", repeats: true, closed: true, check: func(_ context.Context, send, question int) error {
			if send == 1 && question <= 2 {
				return nil
			}
			return refusal
		}},
	} {
		for _, batch := range []struct {
			name string
			// start returns what runs one item of the batch.
			start func(*testing.T, llm.Client) func(context.Context) (int, trustedrouter.AuctionGrantOutcome)
		}{
			{"a Pool batch", startSealedPoolItems},
			{"a managed batch", startSealedManagedItems},
		} {
			t.Run("circuit/"+tc.name+"/"+batch.name, func(t *testing.T) {
				var received, answer atomic.Int64
				answer.Store(http.StatusServiceUnavailable)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					received.Add(1)
					w.WriteHeader(int(answer.Load()))
				}))
				defer server.Close()
				oldFinal := finalCandidateFirstByteBudget
				defer func() { finalCandidateFirstByteBudget = oldFinal }()
				if tc.firstOutput != 0 {
					finalCandidateFirstByteBudget = tc.firstOutput
				}
				circuits := isolateProviderCircuits(t)
				provider := &checkedPoolLLM{url: server.URL, asksFirst: tc.asksFirst, repeats: tc.repeats}
				run := batch.start(t, provider)
				for range circuits.threshold + 1 {
					before := provider.calls.Load()
					status, outcome := run(sendcheck.With(context.Background(), func() error {
						// The control plane is asked for a managed item. That is allowed.
						ctx, question := provider.asks()
						if ctx == nil {
							return nil
						}
						return tc.check(ctx, int(provider.calls.Load()-before), question)
					}))
					if status == http.StatusOK {
						t.Fatal("control: the item got an answer")
					}
					if !tc.closed && (received.Load() != 0 || outcome.ProviderAttempts != 0 || outcome.ProviderFailed || outcome.ProviderInterrupted) {
						t.Fatalf("a send that was held back reached the provider or the outcome: received %d, %+v", received.Load(), outcome)
					}
				}
				finalCandidateFirstByteBudget = oldFinal
				answer.Store(http.StatusOK)
				calls := provider.calls.Load()
				status, _ := run(sendcheck.With(context.Background(), func() error { return nil }))
				if closed := provider.calls.Load() == calls; closed != tc.closed || (status == http.StatusOK) == tc.closed {
					t.Fatalf("the next item: status %d, provider closed off %v, want %v", status, closed, tc.closed)
				}
			})
		}
	}
}

// brokenPoolLLM asks the item's check and ends each request that it allows with
// err, after the time that it takes or at the end of its context, if head is set
// after the provider's 2xx head. If next is set, the client then asks for another
// request in the same call, and returns how the first one ended all the same.
// Without err the provider answers.
type brokenPoolLLM struct {
	auctionFakeLLM
	head  bool
	err   error
	takes time.Duration
	next  func(context.Context)
}

func (f *brokenPoolLLM) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, anthropicReq *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	if err := sendcheck.Check(ctx); err != nil {
		return err
	}
	upstreamtrace.MarkAsked(ctx)
	if f.err == nil {
		return f.auctionFakeLLM.InvokeStreaming(ctx, req, anthropicReq, out, options...)
	}
	err := f.err
	select {
	case <-time.After(f.takes):
	case <-ctx.Done():
		err = ctx.Err()
	}
	if f.head {
		upstreamerror.Answered(out)
	}
	if f.next != nil {
		f.next(ctx)
		sendcheck.NoteOutcome(ctx)
	}
	return err
}

// TestCircuitTakesTheLastRequestThatWasSent: the provider's circuit gets how the
// last request ended that was sent: its error, whether the provider had answered
// it, and whether it used up the time for a first output. A repeat that the
// check refused changes nothing about these. When the pause after that request
// was canceled, the circuit gets the cancellation, which is what the item gets.
// A client can ask for its next request in the same call. When the time for a
// first output ends while the check is asked for that, it was not the provider
// that used it up. After more items like that than open a circuit, one that is
// allowed shows whether they counted.
func TestCircuitTakesTheLastRequestThatWasSent(t *testing.T) {
	const firstOutput, almost = 10 * time.Second, 9900 * time.Millisecond
	status := func(code int) error { return &upstreamerror.Error{Status: code} }
	refused := func() error { return errors.New("the claim has ended") }
	tooLong := func() error {
		time.Sleep(firstOutput + time.Second)
		return refused()
	}
	slowly := func() error {
		time.Sleep(firstOutput - almost + 20*time.Millisecond)
		return refused()
	}
	// The tinfoil client waits for the answer about its next request, also when
	// its time is over. The chutes client leaves at the end of its time.
	waits := func(ctx context.Context) { _ = sendcheck.Check(ctx) }
	leaves := func(ctx context.Context) {
		answered := make(chan struct{})
		go func() {
			defer close(answered)
			_ = sendcheck.Check(ctx)
		}()
		select {
		case <-answered:
		case <-ctx.Done():
		}
	}
	type sequence struct {
		name   string
		head   bool                  // whether the provider's 2xx head came first
		err    error                 // how the request ended
		takes  time.Duration         // and when
		next   func(context.Context) // how the client asks for the next one in the same call
		repeat func() error          // what the check says about the next one
		pauses []error               // how the pauses before each repeat ended, if not in peace
		closed bool
	}
	theseWords := errors.New("connection reset, time-to-first-byte exceeded")
	sequences := []sequence{
		{name: "it broke off", err: io.ErrUnexpectedEOF, repeat: refused, closed: true},
		{name: "it broke off after the provider had answered", head: true, err: io.ErrUnexpectedEOF, repeat: refused},
		{name: "it failed, and the repeat used up the time", err: &upstreamerror.Error{Status: http.StatusServiceUnavailable}, repeat: tooLong, closed: true},
		// The circuit asks whether the time was used up when an error has these
		// words. It was, but by the question about the repeat.
		{name: "it failed with these words, and the repeat used up the time", err: theseWords, repeat: tooLong},
		{name: "it failed, and the pause was canceled", err: &upstreamerror.Error{Status: http.StatusServiceUnavailable}, pauses: []error{context.Canceled}},
		// The words of the refusal are why there is a second pause.
		{name: "it failed, and the pause after a refused repeat was canceled", err: &upstreamerror.Error{Status: http.StatusServiceUnavailable},
			repeat: func() error { return errors.New("connection reset") }, pauses: []error{nil, context.Canceled}, closed: true},
		{name: "it hung until the time was over", err: status(429), takes: time.Minute, closed: true},
		{name: "it hung until the time was over, and the next was refused then", err: status(429), takes: time.Minute, next: waits, repeat: refused, closed: true},
		{name: "it failed with these words just in time, and the client left while the check was asked for the next", err: theseWords, takes: almost, next: leaves, repeat: slowly},
	}
	for _, code := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		for _, then := range []sequence{
			{name: "the next was refused", next: leaves, repeat: refused},
			{name: "the client left while the check was asked for the next", next: leaves, repeat: slowly},
			{name: "the client waited for a refusal that came too late", next: waits, repeat: slowly},
		} {
			then.name = fmt.Sprintf("%d just in time, and %s", code, then.name)
			then.err, then.takes, then.closed = status(code), almost, code == http.StatusServiceUnavailable
			sequences = append(sequences, then)
		}
	}
	for _, tc := range sequences {
		t.Run(tc.name, func(t *testing.T) {
			circuits := isolateProviderCircuits(t)
			original := sleepBeforeTransientRetry
			t.Cleanup(func() { sleepBeforeTransientRetry = original })
			var pauses []error
			sleepBeforeTransientRetry = func(context.Context, time.Duration) (err error) {
				if len(pauses) > 0 {
					err, pauses = pauses[0], pauses[1:]
				}
				return err
			}
			oldFinal := finalCandidateFirstByteBudget
			t.Cleanup(func() { finalCandidateFirstByteBudget = oldFinal })
			finalCandidateFirstByteBudget = firstOutput
			provider := &brokenPoolLLM{auctionFakeLLM: auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "mark7c1d answer"}, head: tc.head, err: tc.err, takes: tc.takes, next: tc.next}
			run := startSealedPoolItems(t, provider)
			synctest.Test(t, func(t *testing.T) {
				for i := range circuits.threshold + 1 {
					asked := 0
					pauses = tc.pauses
					status, outcome := run(sendcheck.With(t.Context(), func() error {
						if asked++; asked == 1 {
							return nil
						}
						return tc.repeat()
					}))
					if status == http.StatusOK || i < circuits.threshold && outcome.ProviderAttempts != 1 {
						t.Fatalf("control: item %d ended with status %d after %d requests, want one that failed", i+1, status, outcome.ProviderAttempts)
					}
				}
				provider.err = nil
				if status, _ := run(sendcheck.With(t.Context(), func() error { return nil })); (status == http.StatusOK) == tc.closed {
					t.Errorf("the next item ended with status %d, want the provider closed off %v", status, tc.closed)
				}
				time.Sleep(firstOutput) // the questions that a client left open end first
			})
		})
	}
}

// startSealedPoolItems returns what runs an item of a sealed Pool batch, one
// after the other, on one gateway.
func startSealedPoolItems(t *testing.T, provider llm.Client) func(context.Context) (int, trustedrouter.AuctionGrantOutcome) {
	cp := newAuctionControlPlaneSpy(t)
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
	return func(ctx context.Context) (int, trustedrouter.AuctionGrantOutcome) {
		status, _, _, outcome, err := executor.ExecuteGranted(markSealedPoolItem(ctx), trustedrouter.LookupHash("buyer-secret-bearer"),
			poolItemRequests[0].endpoint, []byte(poolItemRequests[0].body), sealedPoolItemKey, sealedPoolGrant())
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		cp.assertZeroCalls(t)
		return status, outcome
	}
}

// startSealedManagedItems is startSealedPoolItems for a sealed managed batch,
// whose items have no outcome of their own.
func startSealedManagedItems(t *testing.T, provider llm.Client) func(context.Context) (int, trustedrouter.AuctionGrantOutcome) {
	cp := newSealedRecordingControlPlane(t, "", "", false)
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway()}
	return func(ctx context.Context) (int, trustedrouter.AuctionGrantOutcome) {
		status, _, _, err := executor.Execute(trustedrouter.WithSealedItem(ctx, "batch_managed", 0), trustedrouter.LookupHash("sealed-managed-bearer"), "/v1/chat/completions",
			[]byte(`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"provider":{"min_privacy":"open"}}`), "tr-batch:batch_managed:0")
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		return status, trustedrouter.AuctionGrantOutcome{}
	}
}

// TestSealedPoolItemUnderAWrongPairing: the batch worker chooses an item's key
// and its grant. When the two do not fit the item, nothing is sent, and the
// run says that the refusal was not one of the request itself, so that the
// item stays open instead of getting an error for its answer.
func TestSealedPoolItemUnderAWrongPairing(t *testing.T) {
	for _, tc := range []struct {
		name string
		mark func(context.Context) context.Context
		key  string
		// grant changes the grant of the item's own order.
		grant func(*trustedrouter.AuctionGrant)
	}{
		{name: "the key of another item", key: "tr-batch:" + sealedPoolBatchID + ":6"},
		{name: "the mark of another item", mark: func(ctx context.Context) context.Context {
			return trustedrouter.WithSealedItem(ctx, sealedPoolBatchID, 6)
		}},
		{name: "a grant of another order", grant: func(g *trustedrouter.AuctionGrant) { g.OrderID = "pool_" + strings.Repeat("e", 32) }},
		{name: "an open grant", grant: func(g *trustedrouter.AuctionGrant) { g.Open = true }},
		{name: "a provider without a confidential route for the model",
			grant: func(g *trustedrouter.AuctionGrant) {
				g.Provider, g.EndpointID = "openai", "deepseek/deepseek-v3.2@openai/prepaid"
			}},
	} {
		for _, request := range poolItemRequests {
			t.Run(tc.name+"/"+request.name, func(t *testing.T) {
				isolateProviderCircuits(t)
				cp := newAuctionControlPlaneSpy(t)
				provider := &auctionFakeLLM{}
				executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
				ctx, key, grant := markSealedPoolItem(context.Background()), sealedPoolItemKey, sealedPoolGrant()
				if tc.mark != nil {
					ctx = tc.mark(context.Background())
				}
				if tc.key != "" {
					key = tc.key
				}
				if tc.grant != nil {
					tc.grant(&grant)
				}
				var status int
				var outcome trustedrouter.AuctionGrantOutcome
				logs := captureStderr(t, func() {
					var err error
					if status, _, _, outcome, err = executor.ExecuteGranted(ctx, trustedrouter.LookupHash("buyer-secret-bearer"),
						request.endpoint, []byte(request.body), key, grant); err != nil {
						t.Errorf("ExecuteGranted: %v", err)
					}
				})
				if calls, _, _, _ := provider.snapshot(); calls != 0 || status < 400 {
					t.Fatalf("status = %d after %d provider calls, want a refusal and none", status, calls)
				}
				if outcome.Authorized || !outcome.Failed || outcome.ProviderAttempts != 0 || outcome.ErrorType != "sealed_route_unavailable" {
					t.Fatalf("outcome = %+v, want a refusal of the pairing on the run", outcome)
				}
				if strings.Contains(logs, poolContentMark) {
					t.Fatalf("a log line shows content: %s", logs)
				}
				cp.assertZeroCalls(t)
			})
		}
	}
}

// helperPoolLLM stands in for a provider that is reached through a separate
// process where the batch worker's check cannot be asked. Its client refuses a
// request that carries one and reports that to the job, as privatemode's does.
type helperPoolLLM struct{ calls atomic.Int64 }

func (f *helperPoolLLM) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, anthropicReq *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	f.calls.Add(1)
	if err := sendcheck.RefuseHelper(ctx); err != nil {
		return err
	}
	return (&auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "mark7c1d answer"}).InvokeStreaming(ctx, req, anthropicReq, out, options...)
}

// TestSealedPoolItemUnderAPortionOfMaple: maple's client asks the batch
// worker's check for its process, so an item of a sealed Pool batch runs there
// as at any other confidential provider.
func TestSealedPoolItemUnderAPortionOfMaple(t *testing.T) {
	grant := sealedPoolGrant()
	grant.Provider, grant.Model, grant.UpstreamModel = "maple", "deepseek/deepseek-v4.1-flash-1214", "deepseek-v4-1-flash-1214"
	grant.EndpointID = grant.Model + "@maple/prepaid"
	for _, request := range poolItemRequests {
		t.Run(request.name, func(t *testing.T) {
			client := &auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "mark7c1d answer"}
			run := runPoolItemUnder(t, sendcheck.With(context.Background(), func() error { return nil }), true, request, client, grant)
			if calls, options, _, _ := client.snapshot(); run.err != nil || run.status != http.StatusOK || !run.outcome.Settled || calls != 1 ||
				len(options) != 1 || options[0].Provider != "maple" || options[0].UpstreamModel != grant.UpstreamModel {
				t.Fatalf("ExecuteGranted = %d, %+v, %v after %d calls with %+v; want an answer of maple's", run.status, run.outcome, run.err, calls, options)
			}
		})
	}
}

// TestSealedPoolItemUnderAPortionOfAHelperProvider: the client of a provider
// that is reached through a separate process where the check cannot be asked is
// not even called for an item of a sealed Pool batch, since the refusal that it
// reports stops the whole job. The run notes a refusal that is not the
// request's own, so the batch worker gives the portion back and leaves the item
// open. An ordinary Pool item runs there.
func TestSealedPoolItemUnderAPortionOfAHelperProvider(t *testing.T) {
	for _, provider := range []struct{ name, model, upstream string }{
		{"privatemode", "z-ai/glm-5.3", "glm-5.3"},
	} {
		grant := sealedPoolGrant()
		grant.Provider, grant.Model, grant.UpstreamModel = provider.name, provider.model, provider.upstream
		grant.EndpointID = provider.model + "@" + provider.name + "/prepaid"
		for _, request := range poolItemRequests {
			t.Run(provider.name+"/"+request.name, func(t *testing.T) {
				stops := 0
				ctx := sendcheck.OnRefusal(sendcheck.With(context.Background(), func() error { return nil }), func(error) { stops++ })
				client := &helperPoolLLM{}
				run := runPoolItemUnder(t, ctx, true, request, client, grant)
				if got, want := evidenceOf(run.outcome), (poolEvidence{failed: true}); got != want || run.outcome.ErrorType != "sealed_route_unavailable" || run.err != nil {
					t.Errorf("outcome = %+v, %q, %v, want a refusal by the gateway alone", got, run.outcome.ErrorType, run.err)
				}
				if client.calls.Load() != 0 || stops != 0 {
					t.Errorf("the provider's client was called %d times, and stopped the job %d times", client.calls.Load(), stops)
				}

				run = runPoolItemUnder(t, context.Background(), false, request, client, grant)
				if run.status != http.StatusOK || !run.outcome.Settled || client.calls.Load() != 1 {
					t.Errorf("an ordinary Pool item: %d after %d calls, %+v", run.status, client.calls.Load(), run.outcome)
				}
			})
		}
	}
}

// TestSealedPoolItemThatASealedItemCannotAskFor: a request for something that
// no sealed item has is refused before a provider is asked, as for an item of
// a sealed managed batch. The run holds nothing, which the batch worker reads as a
// refusal of the request itself, and the refusal is the item's answer. A body
// that is not a JSON object is an error, whose text does not quote the body.
func TestSealedPoolItemThatASealedItemCannotAskFor(t *testing.T) {
	for _, tc := range []struct{ name, endpoint, body string }{
		{"a streamed chat answer", "/v1/chat/completions", `{"model":"grade/a","stream":true,"messages":[{"role":"user","content":"mark7c1d"}]}`},
		{"a streamed response", "/v1/responses", `{"model":"grade/a","stream":true,"input":"mark7c1d"}`},
		{"a streamed message", "/v1/messages", `{"model":"grade/a","stream":true,"max_tokens":8,"messages":[{"role":"user","content":"mark7c1d"}]}`},
		{"web search", "/v1/responses", `{"model":"grade/a","input":"mark7c1d","tools":[{"type":"web_search"}]}`},
		{"de-identification", "/v1/chat/completions", `{"model":"grade/a","deidentify":true,"messages":[{"role":"user","content":"mark7c1d"}]}`},
		{"a body that does not parse", "/v1/chat/completions", `{"model":"grade/a","messages":"mark7c1d"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &auctionFakeLLM{}
			run := runPoolItem(t, context.Background(), true, poolItemRequest{tc.name, tc.endpoint, tc.body}, provider)
			if calls, _, _, _ := provider.snapshot(); calls != 0 || run.err != nil || !slices.Contains([]int{400, 422, 501}, run.status) {
				t.Fatalf("ExecuteGranted = (%d, %v) after %d provider calls, want a refusal of the request", run.status, run.err, calls)
			}
			if !reflect.DeepEqual(run.outcome, trustedrouter.AuctionGrantOutcome{}) {
				t.Fatalf("outcome = %+v, want nothing noted", run.outcome)
			}
		})
	}
	for _, body := range []string{`mark7c1d`, `"mark7c1d"`, `["mark7c1d"]`, `{"model":mark7c1d}`, `{"mark7c1d":1}mark7c1d`, `null`, ``} {
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: &auctionFakeLLM{}, gateway: newAuctionControlPlaneSpy(t).gateway(true)}
		status, _, _, outcome, err := executor.ExecuteGranted(markSealedPoolItem(context.Background()), trustedrouter.LookupHash("buyer-secret-bearer"),
			"/v1/chat/completions", []byte(body), sealedPoolItemKey, sealedPoolGrant())
		if err == nil || status != 0 || !reflect.DeepEqual(outcome, trustedrouter.AuctionGrantOutcome{}) {
			t.Fatalf("a body %q: (%d, %+v, %v), want an error alone", body, status, outcome, err)
		}
		if !strings.HasPrefix(err.Error(), "pool grant: request body must be a") || strings.ContainsAny(err.Error(), "'`\"") || strings.Contains(err.Error(), poolContentMark) {
			t.Fatalf("the error quotes the body: %v", err)
		}
	}
}

// TestSealedPoolItemHasTheLogLinesOfASealedItem: a log line that names
// something of the request for an ordinary Pool item has its fixed words for an
// item of a sealed Pool batch, as for one of a sealed managed batch.
func TestSealedPoolItemHasTheLogLinesOfASealedItem(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, body string
		status               int
		// line begins the log line, and shown is what an ordinary Pool item's
		// line goes on with.
		line, shown string
	}{
		{"a chat parameter that is refused", "/v1/chat/completions", `{"model":"grade/a","messages":[{"role":"user","content":"hi"}],"synthetic_param":"synthetic_value"}`,
			400, "enclave.request_contract_rejected", ` parameter="`},
		{"a responses parameter that is refused", "/v1/responses", `{"model":"grade/a","input":"hi","text":{"format":{"type":"json_schema","name":"synthetic_name"}}}`,
			400, "enclave.request_contract_rejected", ` parameter="`},
		{"an answer that is not the JSON that was asked for", "/v1/responses", `{"model":"grade/a","input":"answer in json","text":{"format":{"type":"json_object"}}}`,
			502, "enclave.responses_structured_output_failed", ` context="`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lineOf := func(sealed bool) string {
				run := runPoolItem(t, context.Background(), sealed, poolItemRequest{tc.name, tc.endpoint, tc.body}, &auctionFakeLLM{text: "not json"})
				if run.err != nil || run.status != tc.status {
					t.Fatalf("ExecuteGranted = (%d, %v) %s, want %d", run.status, run.err, run.body, tc.status)
				}
				for _, line := range strings.Split(run.logs, "\n") {
					if strings.HasPrefix(line, tc.line) {
						return line
					}
				}
				t.Fatalf("no line %s: %s", tc.line, run.logs)
				return ""
			}
			if line := lineOf(true); !strings.HasSuffix(line, " sealed=true") || strings.Contains(line, tc.shown) || strings.Contains(line, "synthetic") {
				t.Errorf("the line of a sealed item: %s", line)
			}
			if line := lineOf(false); !strings.Contains(line, tc.shown) || strings.Contains(line, "sealed=") {
				t.Errorf("control: the line of an ordinary Pool item: %s", line)
			}
		})
	}
}

// TestSealedPoolItemRunsAfterItsKeyWasRefused: a registered order goes on when
// the key that placed it is disabled. A gateway that remembers a refusal of
// that key runs the item, the first one of its order too; a sealed managed
// item, whose authorization needs the key, is still refused there.
func TestSealedPoolItemRunsAfterItsKeyWasRefused(t *testing.T) {
	lookup := trustedrouter.LookupHash("buyer-secret-bearer")
	refused := &trustedrouter.ControlPlaneError{StatusCode: http.StatusUnauthorized, Type: "invalid_api_key", Message: "Invalid API key"}
	for _, request := range poolItemRequests {
		t.Run(request.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newAuctionControlPlaneSpy(t)
			gateway := cp.gateway(true)
			protector := abuse.NewProtector(authcache.New(time.Minute, 16), nil)
			gateway.SetCredentialGuard(protector)
			protector.AfterCredentialCheck(context.Background(), lookup, refused)
			if protector.BeforeCredentialCheck(context.Background(), lookup) == nil {
				t.Fatal("control: the gateway does not remember the refusal")
			}
			provider := &auctionFakeLLM{text: "mark7c1d answer"}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: gateway}
			status, _, body, outcome, err := executor.ExecuteGranted(markSealedPoolItem(context.Background()), lookup,
				request.endpoint, []byte(request.body), sealedPoolItemKey, sealedPoolGrant())
			if err != nil || status != http.StatusOK || !outcome.Settled {
				t.Fatalf("ExecuteGranted = (%d, %v) %s, want the item run", status, err, body)
			}
			managed := trustedrouter.WithSealedItem(context.Background(), "batch_managed", 0)
			if status, _, body, err := executor.Execute(managed, lookup, request.endpoint, []byte(request.body), "tr-batch:batch_managed:0"); err != nil || status != http.StatusUnauthorized {
				t.Fatalf("a sealed managed item = (%d, %v) %s, want 401", status, err, body)
			}
			if calls, _, _, _ := provider.snapshot(); calls != 1 {
				t.Fatalf("provider calls = %d, want the one item's", calls)
			}
			cp.assertZeroCalls(t)
		})
	}
}
