package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
)

// TestSealedItemClosedRouteIsAnsweredBeforeTheKeysLenienceIsAsked: a sealed
// item whose body asks for web search and also holds a parameter that a
// lenient key may drop is refused with 400 sealed_route_unavailable before
// the control plane is asked anything, the key's lenience included, with the
// lenience cache cold and the key lenient. The same body without web search
// is answered, after one question about the key's lenience: the parameter is
// one only a lenient key may send, on each endpoint. So is a body that does
// not parse even for a lenient key, whichever question about the key's
// lenience it would raise: one holding a value no key may send as well (the
// parse refuses it), and one with a repeated member and a tool choice that
// the endpoint's later checks refuse.
func TestSealedItemClosedRouteIsAnsweredBeforeTheKeysLenienceIsAsked(t *testing.T) {
	const itemKey = "tr-batch:batch_lenient:1"
	lookupHash := trustedrouter.LookupHash("sealed-lenient-bearer")
	// Each body holds a parameter that only a lenient key may send (a
	// Responses body ignores an empty one, so its value is not empty).
	cases := []struct {
		name, endpoint, body, open string
	}{
		{"chat", "/v1/chat/completions",
			`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search"}],"safety_settings":[]}`,
			`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"safety_settings":[],"provider":{"min_privacy":"open"}}`},
		{"responses", "/v1/responses",
			`{"model":"test/model","stream":false,"input":"hi","tools":[{"type":"web_search"}],"safety_settings":[{"category":"any"}]}`,
			`{"model":"test/model","stream":false,"input":"hi","safety_settings":[{"category":"any"}],"provider":{"min_privacy":"open"}}`},
		// Serial selection under another spelling of its name, and as the
		// one model of a list without fallbacks: the decision reads the names
		// as the handler normalizes them. (The second has the chat body's
		// parameter, which the chat case's open route shows needs lenience.)
		{"chat, serial selection by another name", "/v1/chat/completions",
			`{"model":"nyte/polyphemus-1.0","stream":false,"messages":[{"role":"user","content":"hi"}],"safety_settings":[]}`,
			`{"model":"nyte/model","stream":false,"messages":[{"role":"user","content":"hi"}],"safety_settings":[],"provider":{"min_privacy":"open"}}`},
		{"chat, serial selection as the only model", "/v1/chat/completions",
			`{"models":["trustedrouter/polyphemus-1.0"],"allow_fallbacks":false,"stream":false,"messages":[{"role":"user","content":"hi"}],"safety_settings":[]}`,
			""},
		// Bodies that do not parse even for a lenient key.
		{"chat, with a value no key may send", "/v1/chat/completions",
			`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search"}],"safety_settings":[],"temperature":"bad"}`,
			""},
		{"responses, with a value no key may send", "/v1/responses",
			`{"model":"test/model","stream":false,"input":"hi","tools":[{"type":"web_search"}],"safety_settings":[{"category":"any"}],"temperature":"bad"}`,
			""},
		{"chat, with a repeated member and a tool choice the later checks refuse", "/v1/chat/completions",
			`{"model":"test/model","model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search"}],"tool_choice":{"type":"allowed_tools"}}`,
			""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			plane := &lenientControlPlane{keyLenient: true}
			control := plane.serve(t)
			provider := &auctionFakeLLM{text: "unexpected"}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: trustedrouter.New(control.URL, "internal-test", control.Client())}
			marked := trustedrouter.WithSealedItem(context.Background(), "batch_lenient", 1)

			status, _, body, err := executor.Execute(marked, lookupHash, tc.endpoint, []byte(tc.body), itemKey)
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			var decoded struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if status != http.StatusBadRequest || json.Unmarshal(body, &decoded) != nil || decoded.Error.Code != "sealed_route_unavailable" {
				t.Fatalf("status = %d body = %s, want 400 sealed_route_unavailable", status, body)
			}
			if got := plane.validate.Load(); got != 0 {
				t.Fatalf("key validations = %d, want none before the refusal", got)
			}
			if plane.authorize.Load() != 0 || plane.settle.Load() != 0 {
				t.Fatalf("control-plane calls: authorize %d, settle %d; want none", plane.authorize.Load(), plane.settle.Load())
			}
			if calls, _, _, _ := provider.snapshot(); calls != 0 {
				t.Fatalf("provider calls = %d, want 0", calls)
			}
		})
	}

	for _, tc := range cases {
		if tc.open == "" {
			continue
		}
		t.Run(tc.name+", an open route still asks the key", func(t *testing.T) {
			isolateProviderCircuits(t)
			plane := &lenientControlPlane{keyLenient: true}
			control := plane.serve(t)
			provider := &auctionFakeLLM{text: "fine"}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: trustedrouter.New(control.URL, "internal-test", control.Client())}
			marked := trustedrouter.WithSealedItem(context.Background(), "batch_lenient", 1)
			status, _, body, err := executor.Execute(marked, lookupHash, tc.endpoint, []byte(tc.open), itemKey)
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if status != http.StatusOK {
				t.Fatalf("status = %d body = %s, want 200 with the parameter dropped", status, body)
			}
			if got := plane.validate.Load(); got != 1 {
				t.Fatalf("key validations = %d, want 1", got)
			}
		})
	}
}

// chunkedTextLLM answers with total bytes of text, in deltas of chunk bytes.
type chunkedTextLLM struct {
	sealedFakeLLM
	chunk, total int
}

func (f *chunkedTextLLM) InvokeStreaming(ctx context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	upstreamtrace.MarkAsked(ctx)
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if _, err := fmt.Fprintf(out, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_chunked\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"upstream\",\"stop_reason\":null,\"usage\":{\"input_tokens\":12,\"output_tokens\":0}}}\n\n"); err != nil {
		return err
	}
	delta := []byte(fmt.Sprintf("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":%q}}\n\n", strings.Repeat("x", f.chunk)))
	for written := 0; written < f.total; written += f.chunk {
		if _, err := out.Write(delta); err != nil {
			return err
		}
	}
	_, err := io.WriteString(out, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":15}}\n\n"+
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	return err
}

// TestSealedItemResponseTooLargeToReturnKeepsItsCharge: a sealed item whose
// answer is too large to return was still settled; the executor's error
// carries what the settlement charged, so the item's answer keeps it. An
// answer that fits is returned as it is.
func TestSealedItemResponseTooLargeToReturnKeepsItsCharge(t *testing.T) {
	const itemKey = "tr-batch:batch_large:4"
	lookupHash := trustedrouter.LookupHash("sealed-large-bearer")
	charged := batchapi.Usage{
		PromptTokens: 12, CompletionTokens: 15, TotalTokens: 27,
		CostMicrodollars: 9, Cost: 0.000009,
		GenerationID: "gen_sealed_1", Provider: "test", Region: "us-central1",
	}
	run := func(t *testing.T, chunk, total int) (*sealedRecordingControlPlane, context.Context, int, []byte, error) {
		t.Helper()
		isolateProviderCircuits(t)
		cp := newSealedRecordingControlPlane(t, "test", "test/model", false)
		backend := &chunkedTextLLM{chunk: chunk, total: total}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway()}
		marked := trustedrouter.WithSealedItem(context.Background(), "batch_large", 4)
		status, _, body, err := executor.Execute(marked, lookupHash, "/v1/chat/completions",
			[]byte(`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"provider":{"min_privacy":"open"}}`), itemKey)
		return cp, marked, status, body, err
	}
	settlements := func(cp *sealedRecordingControlPlane) int {
		count := 0
		for _, call := range cp.snapshot() {
			if call.path == "/internal/gateway/settle" {
				count++
			}
		}
		return count
	}

	t.Run("1 MiB is returned", func(t *testing.T) {
		cp, marked, status, body, err := run(t, 1<<20, 1<<20)
		if err != nil || status != http.StatusOK {
			t.Fatalf("Execute = (%d, %v), want 200", status, err)
		}
		if len(body) <= 1<<20 {
			t.Fatalf("body = %d bytes, want the whole answer", len(body))
		}
		if got := settlements(cp); got != 1 {
			t.Fatalf("settlements = %d, want 1", got)
		}
		if got, ok := batchapi.SealedItemSettledUsage(marked, batchapi.Usage{}); !ok || got != charged {
			t.Fatalf("settled usage = (%+v, %v), want %+v", got, ok, charged)
		}
	})

	t.Run("64 MiB keeps its charge", func(t *testing.T) {
		cp, _, status, body, err := run(t, 1<<20, 64<<20)
		var tooLarge *batchapi.ResponseTooLargeError
		if !errors.As(err, &tooLarge) {
			t.Fatalf("Execute = (%d, %d bytes, %v), want a response too large to return", status, len(body), err)
		}
		if tooLarge.Usage != charged {
			t.Fatalf("usage = %+v, want what the settlement charged, %+v", tooLarge.Usage, charged)
		}
		if got := settlements(cp); got != 1 {
			t.Fatalf("settlements = %d, want 1", got)
		}
	})
}

// TestSealedItemSettlementFailureLogsNoControlPlaneText: when a sealed item's
// settlement is refused, no log line carries text the control plane wrote;
// the failure is logged as a class with its numeric status. The same refusal
// for a request that is not a sealed item is logged as before, text
// included, which shows that the capture sees it.
func TestSealedItemSettlementFailureLogsNoControlPlaneText(t *testing.T) {
	const (
		marker  = "marker_settle_refusal_5b1e"
		itemKey = "tr-batch:batch_refused:6"
	)
	lookupHash := trustedrouter.LookupHash("sealed-refused-bearer")
	cases := []struct{ name, endpoint, body string }{
		{"chat", "/v1/chat/completions", `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"provider":{"min_privacy":"open"}}`},
		{"responses", "/v1/responses", `{"model":"test/model","stream":false,"input":"hello","max_output_tokens":32,"provider":{"min_privacy":"open"}}`},
		{"messages", "/v1/messages", `{"model":"test/model","stream":false,"max_tokens":32,"messages":[{"role":"user","content":"hello"}],"provider":{"min_privacy":"open"}}`},
		{"embeddings", "/v1/embeddings", `{"model":"test/model","input":"hello world","provider":{"min_privacy":"open"}}`},
	}
	serve := func(t *testing.T, ctx context.Context, endpoint, body string) string {
		t.Helper()
		isolateProviderCircuits(t)
		isolateSettlementRetries(t)
		cp := newSealedRecordingControlPlane(t, "test", "test/model", false)
		cp.refuseSettlements("the settlement was refused: " + marker)
		backend := &sealedFakeLLM{auctionFakeLLM: auctionFakeLLM{inputTokens: 12, outputTokens: 15, text: "ok"}}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway()}
		return captureStderr(t, func() {
			if _, _, _, err := executor.Execute(ctx, lookupHash, endpoint, []byte(body), itemKey); err != nil {
				t.Errorf("Execute: %v", err)
			}
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := serve(t, trustedrouter.WithSealedItem(context.Background(), "batch_refused", 6), tc.endpoint, tc.body)
			var failures []string
			for _, line := range strings.Split(logs, "\n") {
				if strings.Contains(line, marker) {
					t.Errorf("a log line carries the control plane's text: %s", line)
				}
				if strings.Contains(line, "settle_failed") {
					failures = append(failures, line)
				}
			}
			if len(failures) == 0 {
				t.Fatalf("no settlement failure was logged: %s", logs)
			}
			for _, line := range failures {
				if !strings.Contains(line, "err=control_plane_400") {
					t.Errorf("settlement failure = %s, want err=control_plane_400", line)
				}
			}
		})
	}

	t.Run("a request that is not a sealed item", func(t *testing.T) {
		logs := serve(t, context.Background(), cases[0].endpoint, cases[0].body)
		if !strings.Contains(logs, marker) {
			t.Fatalf("logs = %s, want the refusal's text as before", logs)
		}
	})
}
