package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// A local token can be much longer than four bytes. Exercise the actual stream
// adapters and both limits: the synchronous price check and the token heartbeat.
func TestStageDLocalWorkerCounts(t *testing.T) {
	for _, tc := range []struct {
		name, model, route, wantStop       string
		pieces, width, capMicro, wantMeter int
	}{
		{"heartbeat", trustedrouter.WalnutModel, "chat.completions", "", 345, 6, 6, 345},
		{"long pieces", trustedrouter.PeanutModel, "responses", "", 53, 49, 6, 53},
		{"short pieces", trustedrouter.PeanutModel, "chat.completions", "", 509, 1, 6, 509},
		{"split delta", trustedrouter.WalnutModel, "responses", "", 1, 700, 6, 1},
		{"real cost limit", trustedrouter.WalnutModel, "responses", "cap_reached", 345, 1, 3, 249},
		{"remote cannot claim local counts", "model", "chat.completions", "cap_reached", 345, 6, 6, 517},
	} {
		t.Run(tc.name, onTestClock(func(t *testing.T) {
			auth := stageDStreamingAuthorization()
			auth.RouteType = tc.route
			local := trustedrouter.LocalEndpoint(tc.model) != ""
			if local {
				auth.Provider, auth.UsageType = "trustedrouter", "Credits"
				auth.Model, auth.UpstreamModel = tc.model, trustedrouter.LocalNative(tc.model)
				auth.EndpointID = trustedrouter.LocalEndpoint(tc.model)
			}
			auth.CapMicro = int64(tc.capMicro)
			if local {
				opts, err := invokeOptionsForAuthorization(t.Context(), nil, auth)
				if err != nil || len(opts) != 1 || !opts[0].LocalStreamMeter {
					t.Fatalf("local dispatch missing token metering: %v", err)
				}
			}
			auth.CandidatePrices[0].EndpointID = auth.EndpointID
			auth.CandidatePrices[0].Rates = trustedrouter.PriceRates{InputMicroPerMillion: 10000, OutputMicroPerMillion: 10000}
			var beats []int
			gateway := stageDStreamingGateway(t, func(r *http.Request) (*http.Response, error) {
				var q trustedrouter.HeartbeatRequest
				if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
					return nil, err
				}
				beats = append(beats, q.Usage.OutputTokens)
				if q.Usage.OutputTokens > 512 {
					return replayHTTPResponse(r, 409, string(enclaveStageDFixture(t, "rejection_usage_exceeds_cap.json"))), nil
				}
				return replayHTTPResponse(r, 200, fmt.Sprintf(`{"accepted":true,"seq":%d,"cap_micro":%d}`, q.Seq, auth.CapMicro)), nil
			})
			c := newStageDController(t.Context(), gateway, auth, nil, nil,
				stageDConfig{heartbeatBudget: time.Second, terminateAtCap: true}, time.Now(), auth.EndpointID, 84)
			if err := c.preHeader(); err != nil {
				t.Fatal(err)
			}
			defer c.stopCadence()
			var src, out bytes.Buffer
			for n := 1; n <= tc.pieces; n += 4 {
				count := 4
				if n == 1 {
					count = 1
				}
				fmt.Fprintf(&src, "event: content_block_delta\ndata: "+`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"%s","local_output_tokens":%d}}`+"\n\n",
					strings.Repeat("x", count*tc.width), n)
			}
			fmt.Fprintf(&src, "event: message_delta\ndata: "+`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":78,"output_tokens":%d}}`+"\n\n", tc.pieces+1)
			io.WriteString(&src, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			var terminal adapter.StreamTerminal
			control := &adapter.StreamControl{BeforeSlice: c.beforeSlice, AfterSlice: c.afterSlice,
				ObserveUsage: c.observeUsage, Termination: c.termination, BeforeTerminal: func(s adapter.StreamTerminal) error {
					terminal = s
					return s.Emit()
				}}
			var err error
			if tc.route == "responses" {
				_, err = adapter.TransformResponsesStreamControlled(&src, &out, "resp_test", tc.model, 84, nil, nil, nil, control)
			} else {
				_, err = adapter.TransformStreamCaptureControlled(&src, &out, "test", tc.model, true, nil, nil, control)
			}
			c.stopCadence()
			if err != nil || terminal.TRFinishReason != tc.wantStop || c.meter.outputTokens() != tc.wantMeter {
				t.Fatalf("err=%v stop=%q meter=%d beats=%v", err, terminal.TRFinishReason, c.meter.outputTokens(), beats)
			}
			if bytes.Contains(out.Bytes(), []byte("local_output_tokens")) {
				t.Fatal("private worker metadata escaped")
			}
			if local && tc.pieces >= 256 && tc.wantStop == "" && (len(beats) != 2 || beats[1] != 257) {
				t.Fatalf("expected heartbeat on the first flush past 256 pieces, got %v", beats)
			}
			u := c.terminalUsage(terminal, "test", tc.route, tc.model, &types.OpenAIChatRequest{Model: tc.model}, 0.01)
			if tc.wantStop == "" && (u.OutputTokens != tc.pieces+1 || u.InputTokens != 78 || u.UsageEstimated) {
				t.Fatalf("missing exact final usage including EOS: input=%d output=%d estimated=%t", u.InputTokens, u.OutputTokens, u.UsageEstimated)
			}
			if tc.wantStop != "" && (!u.UsageEstimated || u.OutputTokens != tc.wantMeter) {
				t.Fatal("partial usage did not match delivered tokens")
			}
		}))
	}
}

func TestStageDLocalProgressGuard(t *testing.T) {
	a := &trustedrouter.Authorization{
		Model: trustedrouter.PeanutModel, UpstreamModel: trustedrouter.PeanutNative,
		Provider: "trustedrouter", EndpointID: trustedrouter.PeanutEndpoint, UsageType: "Credits",
		StageD: trustedrouter.StageDEligibility{Eligible: true}, RouteType: "messages",
	}
	if stageDLocalMeter(a, a.EndpointID) {
		t.Fatal("internal worker counts would reach native Messages relay")
	}
	a.RouteType = "chat.completions"
	if stageDLocalMeter(a, trustedrouter.WalnutEndpoint) {
		t.Fatal("mismatched selection accepted")
	}
	c := newStageDController(t.Context(), nil, a, nil, nil, stageDConfig{}, time.Now(), a.EndpointID, 84)
	c.lastAccepted = time.Now()
	c.meter.localOutputTokens = 5
	for _, count := range []int{0, 4, trustedrouter.LocalMaxOutputTokens + 1} {
		if c.beforeSlice(adapter.StreamDelta{Type: "text_delta", Text: "x", LocalOutputTokens: count}) == nil ||
			c.meter.outputTokens() != 5 || c.sliceInFlight {
			t.Fatalf("invalid local count %d admitted", count)
		}
	}
}
