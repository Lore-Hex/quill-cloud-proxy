package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

func TestPreHeaderFailureRefundIsCorrelatedAndRecoverable(t *testing.T) {
	for _, refundFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "accepted", true: "queued"}[refundFails], func(t *testing.T) {
			t.Setenv("QUILL_USAGE_HEARTBEAT", "on")
			t.Setenv("QUILL_TERMINATE_AT_CAP", "off")
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4)}
			original := settlementRetries
			settlementRetries = q
			t.Cleanup(func() { settlementRetries = original })
			const trace = "rlog_00112233445566778899aabbccddeeff"
			var refunds int
			gateway := stageDStreamingGateway(t, func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == trustedrouter.HeartbeatPath {
					return nil, context.DeadlineExceeded
				}
				if r.URL.Path != "/internal/gateway/refund" {
					t.Fatalf("unexpected billing path %s", r.URL.Path)
				}
				refunds++
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if body["gateway_request_id"] != trace || body["error_type"] != "heartbeat_unavailable" {
					t.Fatalf("refund = %#v", body)
				}
				if body["selected_endpoint"] != "anthropic/test" || body["selected_model"] != "model" {
					t.Fatalf("refund lost selected route: %#v", body)
				}
				if refundFails {
					return nil, context.DeadlineExceeded
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"data":{"disposition":"finalized","finalization_outcome":"refunded","cost_microdollars":0}}`)), Request: r}, nil
			})
			provider := &scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
				upstreamerror.Open(out)
				_, err := io.WriteString(out, providerStreamTestResponse)
				return err
			}}
			var out synchronizedBuffer
			auth := stageDStreamingAuthorization()
			auth.EndpointID, auth.Model = "initial/endpoint", "initial/model"
			serveStreaming(t.Context(), &out, provider, &types.OpenAIChatRequest{Model: "model", Stream: true}, &types.AnthropicMessagesRequest{}, []llm.InvokeOptions{{Model: "model", EndpointID: "anthropic/test"}}, gateway, auth, nil, time.Now(), nil, "chat.completions", trace, "model")
			if !strings.Contains(out.String(), "503 Service Unavailable") || strings.Contains(out.String(), "200 OK") || refunds != 1 {
				t.Fatalf("refunds=%d wire=%s", refunds, out.String())
			}
			if refundFails {
				select {
				case job := <-q.jobs:
					if job.kind != "refund" || job.requestLogID != trace || job.frozen == nil || job.frozenErr != nil {
						t.Fatalf("invalid durable refund: kind=%s freeze_error=%v", job.kind, job.frozenErr)
					}
				default:
					t.Fatal("failed refund not queued")
				}
			} else if len(q.jobs) != 0 {
				t.Fatal("accepted refund retried")
			}
		})
	}
}

func TestStreamHeaderWriteFailureRefundsBeforeAnyOutput(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	var refunds int
	gateway := stageDStreamingGateway(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/internal/gateway/refund" {
			t.Fatalf("unexpected billing path %s", r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body["error_type"] != "client_write_failed" || body["error_status"] != float64(499) {
			t.Fatalf("refund = %#v", body)
		}
		refunds++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"data":{"disposition":"finalized","finalization_outcome":"refunded","cost_microdollars":0}}`)), Request: r}, nil
	})
	provider := &scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		upstreamerror.Open(out)
		_, err := io.WriteString(out, providerStreamTestResponse)
		return err
	}}
	serveStreaming(t.Context(), failingWriter{err: io.ErrClosedPipe}, provider, &types.OpenAIChatRequest{Model: "model", Stream: true}, &types.AnthropicMessagesRequest{}, []llm.InvokeOptions{{Model: "model", EndpointID: "anthropic/test"}}, gateway, stageDStreamingAuthorization(), nil, time.Now(), nil, "chat.completions", "rlog_00112233445566778899aabbccddeeff", "model")
	if refunds != 1 {
		t.Fatalf("refund count = %d, want 1", refunds)
	}
}

func TestStreamRefundKeepsEarlierTerminalWinner(t *testing.T) {
	gateway := stageDStreamingGateway(t, func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"data":{"disposition":"reaped_snapshot","finalization_outcome":"reaped_snapshot","already_settled":true,"cost_microdollars":256625}}`)), Request: r}, nil
	})
	result := refundFailedStream(t.Context(), gateway, stageDStreamingAuthorization(), "rlog_00112233445566778899aabbccddeeff", 503, "heartbeat_unavailable", 1, nil)
	if !result.HasCost() || result.CostMicrodollars != 256625 || !result.AlreadySettled {
		t.Fatalf("terminal winner changed: %#v", result)
	}
}

// hangUpAfterHeadWriter is a client that reads the response head and leaves.
type hangUpAfterHeadWriter struct{ sawHead bool }

func (w *hangUpAfterHeadWriter) Write(p []byte) (int, error) {
	if w.sawHead {
		return 0, io.ErrClosedPipe
	}
	w.sawHead = strings.Contains(string(p), "\r\n\r\n")
	return len(p), nil
}

// 2026-12-25: a client that hung up mid-stream was recorded as a 502
// provider_error, so apps that cancel often made a healthy provider look as if
// it failed 6-12% of its requests.
func TestStreamHangUpAfterHeadIsNotAProviderFailure(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	failing := &scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		upstreamerror.Open(out)
		return errors.New("upstream returned status 502")
	}}
	for _, route := range []string{"chat.completions", "responses", "messages", "fusion"} {
		for _, tc := range []struct {
			name       string
			client     io.Writer
			provider   llm.Client
			wantStatus float64
			wantType   string
		}{
			{"client hangs up", &hangUpAfterHeadWriter{}, &fakeStreamingLLM{}, 499, "client_write_failed"},
			{"provider fails", &synchronizedBuffer{}, failing, 502, "provider_error"},
		} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				isolateSettlementRetries(t)
				ledger := &holdLedger{}
				ctx := trustedrouter.WithRequestLogID(t.Context(), holdTestRequestLogID)
				switch route {
				case "messages":
					serveMessages(ctx, tc.client, tc.provider, []byte(messagesStreamBody), ledger.gateway(t), nil, "test-key", "", holdTestRequestLogID, requestAttributionHeaders{})
				case "fusion":
					req := &types.OpenAIChatRequest{Model: trustedRouterSynthModel, MaxTokens: intPtrMainTest(4096), Stream: true, Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hi"}}}
					config := fusionConfig{AnalysisModels: []string{"model/a", "model/b"}, SelectionStrategy: defaultFusionSelectionStrategy}
					_ = serveFusionFinalStreaming(ctx, tc.client, tc.provider, req, config, []string{"model/final"}, "analysis", nil, fusionCallResult{}, ledger.gateway(t), nil, "test-key", "idem-fusion", "rlog_fusion", nil)
				default:
					serveStreaming(ctx, tc.client, tc.provider, &types.OpenAIChatRequest{Model: "model", Stream: true}, &types.AnthropicMessagesRequest{}, []llm.InvokeOptions{{Model: "model", EndpointID: "anthropic/test"}}, ledger.gateway(t), stageDStreamingAuthorization(), nil, time.Now(), nil, route, holdTestRequestLogID, "model")
				}
				if len(ledger.refunds) != 1 {
					t.Fatalf("refunds = %#v, want one", ledger.refunds)
				}
				if got := ledger.refunds[0]; got["error_status"] != tc.wantStatus || got["error_type"] != tc.wantType {
					t.Fatalf("refund = %v %v, want %v %s", got["error_status"], got["error_type"], tc.wantStatus, tc.wantType)
				}
			})
		}
	}
}
