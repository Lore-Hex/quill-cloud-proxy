package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/maple"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

const mapleTestStream = "data: {\"choices\":[{\"delta\":{\"content\":\"PONG\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":4,\"total_tokens\":104,\"prompt_tokens_details\":{\"cached_tokens\":80}}}\n\ndata: [DONE]\n\n"

func TestMapleToolStop(t *testing.T) {
	for _, model := range []string{maple.ErgoModel, maple.InklingUncensoredModel, maple.Flash1214UncensoredModel} {
		t.Run(model, func(t *testing.T) { checkMapleToolStop(t, model) })
	}
}

func checkMapleToolStop(t *testing.T, model string) {
	t.Helper()
	const first = `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"record","arguments":""}}]}}]}`
	const last = `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"value\":7}"}}]},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":8,"total_tokens":20}}`
	const done = "\n\ndata: [DONE]\n\n"
	wire := first + "\n\n" + last + done
	for _, tc := range []struct {
		name, model, stream, want string
	}{
		{"named", model, wire, "tool_use"},
		{"auto", model, strings.Replace(wire, `"finish_reason":"stop"`, `"finish_reason":"tool_calls"`, 1), "tool_use"},
		{"text", model, mapleTestStream, "end_turn"},
		{"truncated", model, strings.Replace(wire, `"stop"`, `"length"`, 1), "max_tokens"},
		{"invalid-args", model, strings.Replace(wire, `:7}`, `:}`, 1), ""},
		{"lost-eof", model, strings.TrimSuffix(wire, done), ""},
		{"missing-usage", model, strings.Replace(wire, `"usage":`, `"unused":`, 1), ""},
		{"no-call-id", model, strings.Replace(wire, `"id":"call_a"`, `"id":""`, 1), ""},
		{"other-model", maple.Model, wire, "end_turn"},
		{"stock-1214", maple.Flash1214Model, wire, "end_turn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &qtypes.OpenAIChatRequest{Tools: []any{map[string]any{"type": "function", "function": map[string]any{"name": "record"}}},
				ToolChoice: map[string]any{"type": "function", "function": map[string]any{"name": "record"}}}
			if tc.name == "auto" {
				req.ToolChoice = "auto"
			}
			var out bytes.Buffer
			err := invokeMapleWith(t.Context(), "test", req, &qtypes.AnthropicMessagesRequest{}, &out,
				InvokeOptions{Provider: "maple", UpstreamModel: tc.model, ProviderCacheScope: "test-workspace"},
				func(_ context.Context, _, _ string, body []byte) (int, io.ReadCloser, error) {
					var request map[string]any
					if json.Unmarshal(body, &request) != nil || request["model"] != tc.model || request["tools"] == nil || request["tool_choice"] == nil {
						t.Fatal("tool declaration or choice missing from encrypted request")
					}
					return 200, io.NopCloser(strings.NewReader(tc.stream)), nil
				})
			if tc.want == "" {
				if err == nil || strings.Contains(out.String(), "message_stop") {
					t.Fatal("invalid stream finalized")
				}
				return
			}
			if err != nil || !strings.Contains(out.String(), `"stop_reason":"`+tc.want+`"`) {
				t.Fatalf("wrong stop: %v %s", err, out.String())
			}
		})
	}
}

func TestMapleEncryptedAdapterPreservesUsage(t *testing.T) {
	for _, native := range []string{maple.Model, maple.ErgoModel, maple.InklingUncensoredModel, maple.Flash1214Model, maple.Flash1214UncensoredModel} {
		t.Run(native, func(t *testing.T) { checkMapleEncryptedUsage(t, native) })
	}
}

func checkMapleEncryptedUsage(t *testing.T, native string) {
	t.Helper()
	var out bytes.Buffer
	err := invokeMapleWith(t.Context(), "synthetic-key", &qtypes.OpenAIChatRequest{Model: "maple/" + native},
		&qtypes.AnthropicMessagesRequest{MaxTokens: 32, Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "PONG"}}}, &out,
		InvokeOptions{Provider: "maple", UpstreamModel: native, ProviderCacheScope: "authorized-workspace"},
		func(_ context.Context, key, scope string, body []byte) (int, io.ReadCloser, error) {
			if key != "synthetic-key" || scope != "authorized-workspace" {
				t.Fatal("lost managed identity")
			}
			var wire map[string]any
			if json.Unmarshal(body, &wire) != nil || wire["model"] != native || wire["stream"] != true {
				t.Fatalf("unexpected wire: %s", body)
			}
			return 200, io.NopCloser(strings.NewReader(mapleTestStream)), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	// TR's internal stream carries total input plus its cached subset; the
	// settlement layer, not this translator, subtracts the cached subset.
	for _, want := range []string{"PONG", "\"cache_read_input_tokens\":80", "\"input_tokens\":100", "\"output_tokens\":4", "message_stop"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %s in %s", want, out.String())
		}
	}
}

func TestMapleRefusesUnpinnedAndBYOKBeforeSend(t *testing.T) {
	for _, option := range []InvokeOptions{
		{Provider: "maple", UpstreamModel: maple.ErgoModel, ProviderAPIKey: "byok"},
		{Provider: "maple", UpstreamModel: maple.Flash1214Model, ProviderAPIKey: "byok"},
		{Provider: "maple", UpstreamModel: maple.Flash1214UncensoredModel, ProviderAPIKey: "byok"},
		{Provider: "maple", UpstreamModel: "benthecarman/deepseek-v4.1-flash-1214-uncensored"},
		{Provider: "maple", UpstreamModel: "deepseek/deepseek-v4.1-flash-1214"},
		{Provider: "maple", UpstreamModel: maple.InklingUncensoredModel, ProviderAPIKey: "byok"},
		{Provider: "maple", UpstreamModel: "inkling-2-small"},
		{Provider: "maple", UpstreamModel: "amazon/ergo"},
		{Provider: "maple", UpstreamModel: maple.Model, ProviderAPIKey: "byok"},
		{Provider: "maple", UpstreamModel: "deepseek-v4-1-flash"},
		{Provider: "maple", UpstreamModel: "auto"},
		{Provider: "maple", UpstreamModel: "auto-quick"},
		{Provider: "maple", UpstreamModel: "kimi-k3.1-pro"},
		{Provider: "maple", UpstreamModel: "tinfoil/" + maple.Model},
		{Provider: "maple", UpstreamModel: "dealign/" + maple.Model},
		{Provider: "maple", UpstreamModel: "https://api.dealign.ai/v1/chat/completions"},
		{Provider: "openai", UpstreamModel: maple.Model},
	} {
		err := invokeMapleWith(t.Context(), "key", &qtypes.OpenAIChatRequest{}, &qtypes.AnthropicMessagesRequest{}, io.Discard, option,
			func(context.Context, string, string, []byte) (int, io.ReadCloser, error) {
				t.Fatal("unauthorized send")
				return 0, nil, nil
			})
		if err == nil {
			t.Fatal("invalid route accepted")
		}
	}
}

func TestMapleNeverConvertsTruncationOrErrorsToSuccess(t *testing.T) {
	for _, stream := range []string{
		strings.ReplaceAll(mapleTestStream, "data: [DONE]\n\n", ""),
		"data: [DONE]\n\n",
		"data: not-json\n\ndata: [DONE]\n\n",
		"data: {\"error\":{\"message\":\"private upstream data\"}}\n\n",
	} {
		var out bytes.Buffer
		err := invokeMapleWith(t.Context(), "key", &qtypes.OpenAIChatRequest{}, &qtypes.AnthropicMessagesRequest{}, &out,
			InvokeOptions{Provider: "maple", UpstreamModel: maple.Model},
			func(context.Context, string, string, []byte) (int, io.ReadCloser, error) {
				return 200, io.NopCloser(strings.NewReader(stream)), nil
			})
		if err == nil || strings.Contains(err.Error(), "private") || strings.Contains(out.String(), "message_stop") {
			t.Fatalf("err=%v out=%s", err, out.String())
		}
	}
}

func TestMapleFailureIsNotReplayed(t *testing.T) {
	calls := 0
	err := invokeMapleWith(t.Context(), "key", &qtypes.OpenAIChatRequest{}, &qtypes.AnthropicMessagesRequest{}, io.Discard,
		InvokeOptions{Provider: "maple", UpstreamModel: maple.Model},
		func(context.Context, string, string, []byte) (int, io.ReadCloser, error) {
			calls++
			return 0, nil, errors.New("private diagnostic")
		})
	if err == nil || strings.Contains(err.Error(), "private") || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func TestMapleStartFailuresKeepTheirFixedReason(t *testing.T) {
	invoke := func(failure error) error {
		return invokeMapleWith(t.Context(), "key", &qtypes.OpenAIChatRequest{}, &qtypes.AnthropicMessagesRequest{}, io.Discard,
			InvokeOptions{Provider: "maple", UpstreamModel: maple.Model},
			func(context.Context, string, string, []byte) (int, io.ReadCloser, error) { return 0, nil, failure })
	}
	const generic = "llm/maple: encrypted request verification failed"
	for _, failure := range []error{maple.ErrAttestationRejected, maple.ErrInvalidAdapterStatus,
		maple.ErrCapacityExhausted, maple.ErrResponseStartTimeout, fmt.Errorf("private: %w", maple.ErrRequestFailed)} {
		err := invoke(failure)
		// The label rides along for errorClass...
		if maple.StartFailure(err) == nil || maple.StartFailure(err) != maple.StartFailure(failure) {
			t.Errorf("start failure %v became %v", failure, err)
		}
		// The wrapper holds the package's own value, never the caller's error.
		if errors.Unwrap(err) != maple.StartFailure(failure) {
			t.Errorf("start failure %v unwraps to %v", failure, errors.Unwrap(err))
		}
		// ...but the text every caller and orchestration client sees is unchanged.
		if err.Error() != generic {
			t.Errorf("start failure %v changed the visible text to %q", failure, err.Error())
		}
	}
	for _, other := range []error{context.Canceled, errors.New("maple: front enclave attestation rejected")} {
		if err := invoke(other); err == nil || err.Error() != generic || maple.StartFailure(err) != nil {
			t.Errorf("start error %v became %v", other, err)
		}
	}
}

// TestMapleErrorStatusKeepsOnlyItsKnownCode: Maple's 403s differ only by
// error code. The code (when internal/maple allowlisted it) reaches the
// diagnostic that logs and route health read; the message stays fixed.
func TestMapleErrorStatusKeepsOnlyItsKnownCode(t *testing.T) {
	for _, tc := range []struct {
		body, diagnostic string
	}{
		{"usage_limit_reached", "http=403;code=usage_limit_reached;funding"},
		{"model_not_available_on_plan", "http=403;code=model_not_available_on_plan"},
		{"", "http=403"},
		{"private upstream text", "http=403"},
	} {
		err := invokeMapleWith(t.Context(), "key", &qtypes.OpenAIChatRequest{}, &qtypes.AnthropicMessagesRequest{}, io.Discard,
			InvokeOptions{Provider: "maple", UpstreamModel: maple.Model},
			func(context.Context, string, string, []byte) (int, io.ReadCloser, error) {
				return 403, io.NopCloser(strings.NewReader(tc.body)), nil
			})
		if got := upstreamerror.Diagnostic(err); got != tc.diagnostic {
			t.Errorf("body %q: diagnostic %q, want %q", tc.body, got, tc.diagnostic)
		}
		if detail := upstreamerror.Parse(err); detail.Status != 403 || detail.Message != mapleUpstreamFailedMessage {
			t.Errorf("body %q: detail %+v", tc.body, detail)
		}
		if strings.Contains(err.Error(), "private") {
			t.Errorf("unallowlisted text leaked: %v", err)
		}
	}
}
