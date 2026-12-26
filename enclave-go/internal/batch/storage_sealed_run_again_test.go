package batch

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type controlPlaneTransport func(*http.Request) (*http.Response, error)

func (f controlPlaneTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// controlPlaneRequest has the members of an authorization, a settlement or a
// refund that these tests look at.
type controlPlaneRequest struct {
	call  string // the last part of its path
	ID    string `json:"authorization_id"`
	Key   string `json:"idempotency_key"`
	Nonce string `json:"invocation_nonce"`
}

// controlPlaneClient is the gateway's own client of a control plane that
// answers each request with the data that answer gives.
func controlPlaneClient(answer func(controlPlaneRequest) string) *trustedrouter.Client {
	return trustedrouter.New("http://127.0.0.1:18081", "internal", &http.Client{Transport: controlPlaneTransport(func(r *http.Request) (*http.Response, error) {
		sent := controlPlaneRequest{call: strings.TrimPrefix(r.URL.Path, "/internal/gateway/")}
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			return nil, err
		}
		body := `{"data":` + answer(sent) + `}`
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})})
}

// authorizeItem authorizes the chat request of the item with this key.
func authorizeItem(ctx context.Context, gateway *trustedrouter.Client, key string) (*trustedrouter.Authorization, error) {
	return gateway.AuthorizeWithRoute(ctx, "sk-test", &qtypes.OpenAIChatRequest{Model: "openai/gpt-4o-mini", IdempotencyKey: key, Provider: &qtypes.ProviderRouting{MinPrivacy: "open"}}, "chat.completions")
}

// invocationsOfARun runs the job of a fixture of its own until its item 1 is
// authorized and item 0 has its answer, stops that run, and has another
// worker go on with the job. It returns the invocation nonces with which each
// item was authorized, in order, and the digest of the job's manifest.
func invocationsOfARun(t *testing.T) (map[string][]string, [sha256.Size]byte) {
	t.Helper()
	f := newSealedRunFixtureWith(t, defaultSealedRunRequests(), 2)
	var mu sync.Mutex
	nonces := make(map[string][]string)
	gateway := controlPlaneClient(func(sent controlPlaneRequest) string {
		if sent.call != "authorize" {
			t.Errorf("the control plane was asked to %s: a stopped item gave its hold back", sent.call)
		}
		mu.Lock()
		defer mu.Unlock()
		nonces[sent.Key] = append(nonces[sent.Key], sent.Nonce)
		again := len(nonces[sent.Key]) > 1
		return fmt.Sprintf(`{"authorization_id":%q,"invocation_nonce":%q,"idempotent_replay":%v}`, "auth-"+sent.Key, nonces[sent.Key][0], again)
	})

	run, stop := context.WithCancel(t.Context())
	defer stop()
	answered, waiting := make(chan struct{}), make(chan struct{})
	first := true
	f.store.afterPut = func(name string) error {
		if strings.HasSuffix(name, "/answers/00000000.json") {
			close(answered)
		}
		return nil
	}
	f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, key string) (int, string, []byte, error) {
		auth, err := authorizeItem(ctx, gateway, key)
		if err != nil {
			return 0, "", nil, err
		}
		if first && strings.HasSuffix(key, ":1") {
			close(waiting)
			<-ctx.Done()
			if err := gateway.Refund(ctx, auth, http.StatusBadGateway, "provider_error", 1, nil); err != nil {
				t.Errorf("Refund = %v", err)
			}
			return 0, "", nil, fmt.Errorf("batch internal response: %w", ctx.Err())
		}
		return http.StatusOK, "req-" + key, []byte(`{"id":"cmpl","usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1200}}`), nil
	}
	go func() {
		<-answered
		<-waiting
		stop()
	}()
	j, op, gen := f.claimForRun(t, f.service)
	manifest := op.job.manifestHash
	if err := f.service.processSealed(run, j, op, gen); err == nil {
		t.Fatal("the stopped run completed the job")
	}
	first = false
	f.store.afterPut = nil

	next := f.newSecondService(t, f.executor, 2)
	j, op, gen = f.claimForRun(t, next)
	if err := next.processSealed(t.Context(), j, op, gen); err != nil {
		t.Fatalf("the next run: %v", err)
	}
	return nonces, manifest
}

// TestSealedItemsRunAgainAsOneInvocation: an item whose run was stopped keeps
// its hold, and the worker that takes the job over authorizes the item with
// the same invocation nonce, which it derives from the job's manifest and the
// item's index. No two items share one, nor do two jobs of one id.
func TestSealedItemsRunAgainAsOneInvocation(t *testing.T) {
	seen := make(map[string]bool)
	for range 2 {
		nonces, manifest := invocationsOfARun(t)
		if got := len(nonces["tr-batch:"+heldTestID+":1"]); got != 2 {
			t.Fatalf("the item in hand when the run was stopped was authorized %d times, want 2", got)
		}
		for index := range uint64(3) {
			digest := sha256.Sum256(slices.Concat([]byte("trustedrouter sealed batch item invocation v1\x00"), manifest[:], binary.BigEndian.AppendUint64(nil, index)))
			want := hex.EncodeToString(digest[:16])
			got := nonces[fmt.Sprintf("tr-batch:%s:%d", heldTestID, index)]
			if len(got) == 0 || slices.ContainsFunc(got, func(nonce string) bool { return nonce != want }) {
				t.Fatalf("item %d was authorized with the nonces %q, want %q each time", index, got, want)
			}
			if seen[want] {
				t.Fatalf("item %d has the nonce of an item of another job", index)
			}
			seen[want] = true
		}
	}
}

// TestSealedItemsLevelFollowsTheirJobsCreate: the time of a job's create decides
// what its items ask for when their requests name no privacy level, and not the
// time at which they run. A gateway without that rule can have asked for an item
// of a job that was created before 2026-12-27T00:00:00Z, and the control plane
// refuses another request for the same item.
func TestSealedItemsLevelFollowsTheirJobsCreate(t *testing.T) {
	from := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		created time.Time
		level   string
	}{
		{"in the last second before", from.Add(-time.Second), ""},
		{"from then on", from, "confidential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedRunFixtureFrom(t, defaultSealedRunRequests(), 2, tc.created)
			var mu sync.Mutex
			var levels []string
			f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, key string) (int, string, []byte, error) {
				level := ""
				if routing := trustedrouter.SealedItemRouting(ctx, nil); routing != nil {
					level = routing.MinPrivacy
				}
				mu.Lock()
				defer mu.Unlock()
				levels = append(levels, level)
				return http.StatusOK, "req-" + key, []byte(`{"id":"cmpl","usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1200}}`), nil
			}
			f.clocks.advance(time.Minute)
			f.store.advance(time.Minute)
			f.service.storage.marks.writeAll(t.Context())
			j, op, gen := f.claimForRun(t, f.service)
			if err := f.service.processSealed(t.Context(), j, op, gen); err != nil {
				t.Fatalf("processSealed: %v", err)
			}
			if want := slices.Repeat([]string{tc.level}, 3); !slices.Equal(levels, want) {
				t.Fatalf("the items asked for the levels %q, want %q", levels, want)
			}
		})
	}
}

// TestSealedItemsLaterAttemptKeepsTheChargeItHad: two items were charged by
// attempts whose answers were lost. Run again, one of them succeeds and one
// fails at its provider. The state that is stored with each answer holds the
// charge that the control plane names, and so does the job's total. The
// answer that the customer opens shows it in the response of the item that
// succeeded; a failed item's answer has its error and no cost.
func TestSealedItemsLaterAttemptKeepsTheChargeItHad(t *testing.T) {
	f := newSealedRunFixtureWith(t, defaultSealedRunRequests(), 1)
	gateway := controlPlaneClient(func(sent controlPlaneRequest) string {
		id := cmp.Or(sent.ID, sent.Key) // an authorization has its key's name here
		again := !strings.HasSuffix(id, ":0")
		switch {
		case sent.call == "authorize":
			return fmt.Sprintf(`{"authorization_id":%q,"invocation_nonce":%q,"idempotent_replay":%v}`, id, sent.Nonce, again)
		case again:
			return fmt.Sprintf(`{"authorization_id":%q,"settled":true,"already_settled":true,"disposition":"already_finalized","finalization_outcome":"settled","cost_microdollars":31,"input_tokens":12,"output_tokens":4}`, id)
		default:
			return fmt.Sprintf(`{"authorization_id":%q,"settled":true,"disposition":"finalized","finalization_outcome":"settled","cost_microdollars":51}`, id)
		}
	})
	f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, key string) (int, string, []byte, error) {
		auth, err := authorizeItem(ctx, gateway, key)
		if err != nil {
			return 0, "", nil, err
		}
		if strings.HasSuffix(key, ":2") {
			if err := gateway.Refund(ctx, auth, http.StatusBadGateway, "provider_error", 1, nil); err != nil {
				return 0, "", nil, err
			}
			return http.StatusBadGateway, "req-" + key, []byte(`{"error":{"message":"provider error","type":"provider_error","code":"provider_error"}}`), nil
		}
		settled, err := gateway.Settle(ctx, auth, trustedrouter.Usage{InputTokens: 20, OutputTokens: 8, RouteType: "chat.completions"})
		if err != nil {
			return 0, "", nil, err
		}
		return http.StatusOK, "req-" + key, fmt.Appendf(nil, `{"id":"cmpl","usage":{"prompt_tokens":20,"completion_tokens":8,"cost_microdollars":%d}}`, settled.CostMicrodollars), nil
	}
	j, op, gen := f.claimForRun(t, f.service)
	header := op.job.seal.HeaderHash
	if err := f.service.processSealed(t.Context(), j, op, gen); err != nil {
		t.Fatalf("processSealed: %v", err)
	}
	var states []itemState
	for index, want := range []struct {
		cost, input, output int
		failed              bool
	}{{51, 20, 8, false}, {31, 12, 4, false}, {31, 12, 4, true}} {
		state := f.storedItemState(t, index)
		if usage := state.usage; !state.finished || state.failed != want.failed ||
			usage.CostMicrodollars != want.cost || usage.PromptTokens != want.input || usage.CompletionTokens != want.output {
			t.Fatalf("item %d has the state %+v, want a charge of %d for %d tokens and %d, failed: %v", index, state, want.cost, want.input, want.output, want.failed)
		}
		states = append(states, state)

		name, err := sealedfmt.AnswerName(f.id, int64(index), "")
		if err != nil {
			t.Fatal(err)
		}
		stored, err := f.store.Get(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		answer, _, err := sealedfmt.ParseStoredAnswer(stored.Data)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := sealedfmt.OpenAnswer(f.resultSuite, f.resultKey, answer, f.id, header, 3, "")
		if err != nil {
			t.Fatal(err)
		}
		var opened struct {
			Response *struct {
				Body struct {
					Usage struct {
						Cost int `json:"cost_microdollars"`
					} `json:"usage"`
				} `json:"body"`
			} `json:"response"`
			Error json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal(plain, &opened); err != nil {
			t.Fatal(err)
		}
		if want.failed {
			if opened.Response != nil || strings.Contains(string(plain), "cost") || !strings.Contains(string(opened.Error), "provider error") {
				t.Fatalf("the failed item's answer is %s", plain)
			}
		} else if opened.Response == nil || opened.Response.Body.Usage.Cost != want.cost {
			t.Fatalf("item %d's answer is %s, want it to show a cost of %d", index, plain, want.cost)
		}
	}
	if total := aggregateUsageStates(states).CostMicrodollars; total != 51+31+31 {
		t.Fatalf("the job's total is %d, want every charge in it", total)
	}
}

// TestSealedItemsHoldWhenItsTimeIsOver: an item that its own deadline ends
// gives its hold back. One that is still in hand at its job's hard end does
// not: the job may send nothing from then on.
func TestSealedItemsHoldWhenItsTimeIsOver(t *testing.T) {
	for _, atHardEnd := range []bool{false, true} {
		t.Run(fmt.Sprintf("the job's hard end: %v", atHardEnd), func(t *testing.T) {
			f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
			var calls []string
			gateway := controlPlaneClient(func(sent controlPlaneRequest) string {
				calls = append(calls, sent.call)
				if sent.call == "authorize" {
					return fmt.Sprintf(`{"authorization_id":"auth","invocation_nonce":%q}`, sent.Nonce)
				}
				return `{"authorization_id":"auth","settled":true,"disposition":"finalized","finalization_outcome":"refunded","cost_microdollars":0}`
			})
			// An item begins an hour before the hard end at the latest.
			moveCustodyTo(t, f, nil, time.Unix(f.held.endBound, 0).Add(-time.Hour))
			if !atHardEnd {
				f.service.sealedItemDeadline = func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
					return context.WithTimeout(ctx, 20*time.Millisecond)
				}
			}
			var refunded error
			f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, key string) (int, string, []byte, error) {
				auth, err := authorizeItem(ctx, gateway, key)
				if err != nil {
					return 0, "", nil, err
				}
				if atHardEnd {
					f.clocks.advanceCustody(time.Hour)
					f.service.storage.marks.writeAll(context.WithoutCancel(ctx))
				} else {
					<-ctx.Done()
				}
				refunded = gateway.Refund(ctx, auth, http.StatusBadGateway, "provider_error", 1, nil)
				return 0, "", nil, errors.New("batch internal response: no answer")
			}
			j, op, gen := f.claimForRun(t, f.service)
			serviceClockLeavesAnHour(f, j)
			err := f.service.processSealed(t.Context(), j, op, gen)
			if atHardEnd {
				if !errors.Is(err, errHardEnd) || !errors.Is(refunded, errHardEnd) || !slices.Equal(calls, []string{"authorize"}) {
					t.Fatalf("the run ended with %v and the refund with %v, and the control plane was asked to %v", err, refunded, calls)
				}
				return
			}
			if err != nil || refunded != nil || !slices.Equal(calls, []string{"authorize", "refund"}) {
				t.Fatalf("the run ended with %v and the refund with %v, and the control plane was asked to %v", err, refunded, calls)
			}
		})
	}
}
