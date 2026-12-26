package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// TestSealedItemStateKeepsItsSettlementsBillingDetails: the state stored for
// a sealed item keeps what the item's settlement charged, as the
// provider-native path keeps what its settlement charged: the generation,
// provider and region with the tokens and the cost. The response itself
// reports the tokens and cost only.
func TestSealedItemStateKeepsItsSettlementsBillingDetails(t *testing.T) {
	f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
	client := settlingClient(`{"data":{"settled":true,"generation_id":"gen-sealed-1","cost_microdollars":567,"provider":"provider-a","region":"region-a"}}`)
	f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
		if err := settleSealedItem(ctx, client, "chat.completions", trustedrouter.Usage{InputTokens: 12, OutputTokens: 4, RequestID: "req-sealed-1"}); err != nil {
			t.Errorf("the item's settlement: %v", err)
			return 0, "", nil, err
		}
		return http.StatusOK, "req-sealed-1", []byte(`{"id":"chatcmpl-1","usage":{"prompt_tokens":12,"completion_tokens":4,"cost_microdollars":567}}`), nil
	}
	j, op, gen := f.claimForRun(t, f.service)
	if err := f.service.processSealed(t.Context(), j, op, gen); err != nil {
		t.Fatalf("processSealed = %v, want the job finished", err)
	}
	state := f.storedItemState(t, 0)
	want := Usage{
		PromptTokens: 12, CompletionTokens: 4, TotalTokens: 16, Cost: 0.000567, CostMicrodollars: 567,
		GenerationID: "gen-sealed-1", Provider: "provider-a", Region: "region-a",
	}
	if !state.finished || state.failed || state.usage != want {
		t.Fatalf("stored state = %+v, want a finished item with usage %+v", state, want)
	}
}

// TestSealedRunKeepsTheChargeOfAResponseTooLargeToReturn: an item whose
// request was settled and whose response was too large to return is
// answered response_too_large, and its state keeps what the settlement
// charged. The ordinary path's answer for the same failure is as before.
func TestSealedRunKeepsTheChargeOfAResponseTooLargeToReturn(t *testing.T) {
	charged := Usage{
		PromptTokens: 12, CompletionTokens: 4, TotalTokens: 16, Cost: 0.000567, CostMicrodollars: 567,
		GenerationID: "gen-large-1", Provider: "provider-a", Region: "region-a",
	}
	tooLarge := func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
		return 0, "", nil, &ResponseTooLargeError{Usage: charged}
	}

	t.Run("sealed run", func(t *testing.T) {
		f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
		f.executor.fn = tooLarge
		j, op, gen := f.claimForRun(t, f.service)
		if err := f.service.processSealed(t.Context(), j, op, gen); err != nil {
			t.Fatalf("processSealed = %v, want the job finished", err)
		}
		name, err := sealedfmt.AnswerName(f.id, 0, "")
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
		plain, err := sealedfmt.OpenAnswer(f.resultSuite, f.resultKey, answer, f.id, op.job.seal.HeaderHash, op.job.manifest.Count, "")
		if err != nil {
			t.Fatal(err)
		}
		var decoded Result
		if err := json.Unmarshal(plain, &decoded); err != nil {
			t.Fatal(err)
		}
		wantErr := map[string]any{"message": "the response is too large to seal", "type": "server_error", "code": "response_too_large"}
		if decoded.Response != nil || !reflect.DeepEqual(decoded.Error, wantErr) {
			t.Fatalf("answer = %+v, want the response_too_large error", decoded)
		}
		state := f.storedItemState(t, 0)
		if !state.finished || !state.failed || state.usage != charged {
			t.Fatalf("stored state = %+v, want a failed item charged %+v", state, charged)
		}
	})

	t.Run("ordinary path", func(t *testing.T) {
		f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
		f.executor.fn = tooLarge
		result := f.service.executeItem(t.Context(), f.managed, "owner", 0, defaultSealedRunRequests()[0])
		wantErr := map[string]any{"message": "batch internal response too large", "type": "server_error", "code": "batch_request_failed"}
		if result.Response != nil || !reflect.DeepEqual(result.Error, wantErr) || result.Usage != (Usage{}) {
			t.Fatalf("ordinary result = %+v, want batch_request_failed with no usage", result)
		}
	})
}

// settlingClient is a gateway client whose control plane authorizes every
// request and answers every settlement with answer.
func settlingClient(answer string) *trustedrouter.Client {
	return trustedrouter.New("http://127.0.0.1:1", "internal-secret", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			return jsonResponse(http.StatusOK, `{"data":{"authorization_id":"authz-sealed-1"}}`), nil
		case "/internal/gateway/settle":
			return jsonResponse(http.StatusOK, answer), nil
		}
		return jsonResponse(http.StatusInternalServerError, `{"error":{"message":"unexpected call"}}`), nil
	})})
}

// settleSealedItem authorizes the request of the sealed item that ctx carries
// under the item's own key, as the gateway does, and settles it with usage.
func settleSealedItem(ctx context.Context, client *trustedrouter.Client, route string, usage trustedrouter.Usage) error {
	id, index, ok := trustedrouter.SealedItem(ctx)
	if !ok {
		return errors.New("the request carries no sealed item")
	}
	key := fmt.Sprintf("tr-batch:%s:%d", id, index)
	// The control plane here names no provider at all.
	anyProvider := &qtypes.ProviderRouting{MinPrivacy: "open"}
	var authorization *trustedrouter.Authorization
	var err error
	if route == "embeddings" {
		authorization, err = client.AuthorizeEmbeddingsWithRouteSync(ctx, "owner", &qtypes.EmbeddingRequest{Model: "openai/text-embedding-3-small", IdempotencyKey: key, Provider: anyProvider}, usage.InputTokens, route)
	} else {
		authorization, err = client.AuthorizeWithRoute(ctx, "owner", &qtypes.OpenAIChatRequest{Model: "openai/gpt-4o-mini", IdempotencyKey: key, Provider: anyProvider}, route)
	}
	if err != nil {
		return err
	}
	_, err = client.Settle(ctx, authorization, usage)
	return err
}

// TestSealedRunKeepsTheChargeOfAFailedItem: an item whose request was settled
// and then failed keeps what its settlement charged, and stays failed with
// its own error: the settlement of an item is read for every answer. The
// gateway settles twelve tokens for 567 microdollars and then answers 500,
// as it does for an embedding it settled and could not encode.
func TestSealedRunKeepsTheChargeOfAFailedItem(t *testing.T) {
	f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
	client := settlingClient(`{"data":{"settled":true,"generation_id":"gen-sealed-1","cost_microdollars":567,"provider":"provider-a","region":"region-a"}}`)
	f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
		if err := settleSealedItem(ctx, client, "embeddings", trustedrouter.Usage{InputTokens: 12, RequestID: "req-sealed-1"}); err != nil {
			t.Errorf("the item's settlement: %v", err)
			return 0, "", nil, err
		}
		return http.StatusInternalServerError, "req-sealed-1", []byte(`{"error":{"message":"embeddings encoding error","type":"server_error"}}`), nil
	}
	j, op, gen := f.claimForRun(t, f.service)
	if err := f.service.processSealed(t.Context(), j, op, gen); err != nil {
		t.Fatalf("processSealed = %v, want the job finished", err)
	}
	state := f.storedItemState(t, 0)
	want := Usage{
		PromptTokens: 12, TotalTokens: 12, Cost: 0.000567, CostMicrodollars: 567,
		GenerationID: "gen-sealed-1", Provider: "provider-a", Region: "region-a",
	}
	if !state.finished || !state.failed || state.usage != want {
		t.Fatalf("stored state = %+v, want a failed item that keeps its charge %+v", state, want)
	}
	decoded := openSealedRunAnswer(t, f, op, 0)
	wantErr := map[string]any{"message": "embeddings encoding error", "type": "server_error"}
	if decoded.Response != nil || !reflect.DeepEqual(decoded.Error, wantErr) {
		t.Fatalf("answer = %+v, want the gateway's own error", decoded)
	}
}

// TestSealedRunKeepsAKnownCostOverAnUnknownOne: a settlement whose answer
// carries no cost leaves the cost unknown, and an unknown cost is not zero:
// the item keeps the cost its response reports, with the settlement's
// tokens. A settlement whose answer carries a cost, zero included, is the
// cost the item keeps.
func TestSealedRunKeepsAKnownCostOverAnUnknownOne(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		want         int
	}{
		{"no cost in the settlement's answer", `{"data":{"finalization_outcome":"pending"}}`, 31},
		{"a zero cost in the settlement's answer", `{"data":{"settled":true,"cost_microdollars":0}}`, 0},
		{"a cost in the settlement's answer", `{"data":{"settled":true,"cost_microdollars":29}}`, 29},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
			client := settlingClient(tc.answer)
			f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
				if err := settleSealedItem(ctx, client, "chat.completions", trustedrouter.Usage{InputTokens: 12, OutputTokens: 4, RequestID: "req-sealed-1"}); err != nil {
					t.Errorf("the item's settlement: %v", err)
					return 0, "", nil, err
				}
				return http.StatusOK, "req-sealed-1", []byte(`{"id":"chatcmpl-1","usage":{"prompt_tokens":12,"completion_tokens":4,"cost_microdollars":31}}`), nil
			}
			j, op, gen := f.claimForRun(t, f.service)
			if err := f.service.processSealed(t.Context(), j, op, gen); err != nil {
				t.Fatalf("processSealed = %v, want the job finished", err)
			}
			state := f.storedItemState(t, 0)
			want := Usage{PromptTokens: 12, CompletionTokens: 4, TotalTokens: 16, CostMicrodollars: tc.want, Cost: float64(tc.want) / 1_000_000}
			if !state.finished || state.failed || state.usage != want {
				t.Fatalf("stored state = %+v, want a finished item that keeps the known cost, usage %+v", state, want)
			}
		})
	}
}

// openSealedRunAnswer opens the stored answer of index as its client does.
func openSealedRunAnswer(t *testing.T, f *sealedRunFixture, op *storageOperation, index int) Result {
	t.Helper()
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
	plain, err := sealedfmt.OpenAnswer(f.resultSuite, f.resultKey, answer, f.id, op.job.seal.HeaderHash, op.job.manifest.Count, "")
	if err != nil {
		t.Fatal(err)
	}
	var decoded Result
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

// TestSealedUsageKeepsWhatTheSettlementDoesNotKnow: a sealed item's usage is
// its settlement's, over what its response reports, and what the settlement
// does not know stays as reported: a cost it does not know (an explicit zero
// is known) and a billing mode it does not name. The token counts are the
// settlement's.
func TestSealedUsageKeepsWhatTheSettlementDoesNotKnow(t *testing.T) {
	reported := Usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15, CostMicrodollars: 31, Cost: 0.000031, IsBYOK: true}
	for _, tc := range []struct {
		name    string
		settled trustedrouter.SealedSettlement
		want    Usage
	}{
		{"a settlement without a cost or a billing mode",
			trustedrouter.SealedSettlement{InputTokens: 12, OutputTokens: 4, GenerationID: "gen-1"},
			Usage{PromptTokens: 12, CompletionTokens: 4, TotalTokens: 16, CostMicrodollars: 31, Cost: 0.000031, IsBYOK: true, GenerationID: "gen-1"}},
		{"a settlement of an explicit zero in credits",
			trustedrouter.SealedSettlement{InputTokens: 12, OutputTokens: 4, CostKnown: true, UsageType: "Credits"},
			Usage{PromptTokens: 12, CompletionTokens: 4, TotalTokens: 16}},
		{"a settlement with its own key",
			trustedrouter.SealedSettlement{InputTokens: 12, OutputTokens: 4, CostMicrodollars: 5, CostKnown: true, UsageType: "BYOK"},
			Usage{PromptTokens: 12, CompletionTokens: 4, TotalTokens: 16, CostMicrodollars: 5, Cost: 0.000005, IsBYOK: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := usageFromSealedSettlement(tc.settled, reported); got != tc.want {
				t.Fatalf("usage = %+v, want %+v", got, tc.want)
			}
		})
	}
}
