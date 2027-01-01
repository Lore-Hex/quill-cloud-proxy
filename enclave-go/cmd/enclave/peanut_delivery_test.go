//go:build cloud_gcp && linux && amd64 && llm_multi

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

type peanutWire struct {
	*scriptedConn
	visible    chan struct{}
	first      sync.Once
	disconnect bool
}

func (p *peanutWire) Write(b []byte) (int, error) {
	if p.disconnect && bytes.Contains(b, []byte(`"content":"ok"`)) {
		p.first.Do(func() { close(p.visible) })
		return 0, io.ErrClosedPipe
	}
	n, err := p.scriptedConn.Write(b)
	if bytes.Contains(p.writes.Bytes(), []byte(`"content":"ok"`)) {
		p.first.Do(func() { close(p.visible) })
	}
	return n, err
}

// Do not release the payment reply until visible text has crossed the
// client socket. Merely sending headers or an empty role delta cannot pass.
func TestPeanutDeliveryBeforePayment(t *testing.T) {
	for _, model := range []string{trustedrouter.PeanutModel, trustedrouter.WalnutModel} {
		t.Run(model, func(t *testing.T) { testLocalDeliveryBeforePayment(t, model) })
	}
}

func testLocalDeliveryBeforePayment(t *testing.T, model string) {
	endpoint := trustedrouter.LocalEndpoint(model)
	for _, tc := range []struct {
		name                                         string
		payment                                      int
		usage                                        bool
		badGrant, badPayment, disconnect, otherModel bool
	}{
		{name: "funded", payment: 200, usage: true}, {name: "declined", payment: 402, usage: true},
		{name: "unavailable", payment: 503, usage: true}, {name: "without usage", payment: 402},
		{name: "wrong digest", usage: true, badGrant: true},
		{name: "other local grant", usage: true, otherModel: true},
		{name: "unconfirmed hold", payment: 200, usage: true, badPayment: true},
		{name: "disconnect", payment: 200, usage: true, disconnect: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("QUILL_USAGE_HEARTBEAT", "on")
			t.Setenv("TR_REGION", "us-central1")
			t.Setenv("TR_INTERNAL_GATEWAY_TOKEN", "fixture")
			body := fmt.Sprintf(`{"model":%q,"max_tokens":8,"stream":true,"stream_options":{"include_usage":%t},"messages":[{"role":"user","content":"synthetic"}],"provider":{"only":["hixtube"],"allow_fallbacks":false,"usage":"credits","min_privacy":"trusted"}}`, model, tc.usage)
			conn := &peanutWire{scriptedConn: newScriptedConn(fmt.Sprintf("POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer test-peanut\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body), nil), visible: make(chan struct{})}
			conn.disconnect = tc.disconnect
			var offers, payments, settles, refunds atomic.Int32
			var expected atomic.Value
			cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				raw, _ := io.ReadAll(r.Body)
				switch r.URL.Path {
				case spendlease.AuthorizePath:
					var fields map[string]any
					if json.Unmarshal(raw, &fields) != nil || r.Header.Get(spendlease.BootAuthHeader) == "" ||
						fields["model"] != model || fields["idempotency_key_source"] != "gateway" || fields["peanut_open_ms"] == nil {
						t.Error("missing signed local opening")
						w.WriteHeader(400)
						return
					}
					digest := fmt.Sprintf("%x", sha256.Sum256(raw))
					served := model
					if tc.otherModel {
						served = trustedrouter.WalnutModel
						if model == served {
							served = trustedrouter.PeanutModel
						}
					}
					route := map[string]any{"workspace_id": "workspace", "api_key_hash": "key", "region": "us-central1", "invocation_nonce": fields["invocation_nonce"], "model": served, "endpoint_id": trustedrouter.LocalEndpoint(served), "provider": "trustedrouter", "upstream_model": trustedrouter.LocalNative(served), "usage_type": "Credits"}
					if fields["peanut_delivery_v1"] == true {
						offers.Add(1)
						delete(fields, "peanut_delivery_v1")
						want, _ := json.Marshal(fields)
						expected.Store(want)
						if tc.badGrant {
							digest = "different"
						}
						route["request_sha256"] = digest
						route["estimate_micro"] = 1
						_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}, "peanut_delivery_v1": route})
						return
					}
					payments.Add(1)
					got, _ := json.Marshal(fields)
					if expected.Load() == nil || !bytes.Equal(got, expected.Load().([]byte)) {
						t.Error("payment did not match the approved invocation")
					}
					select {
					case <-conn.visible:
					case <-r.Context().Done():
						t.Error("payment was blocking first text")
						return
					}
					if tc.payment != 200 {
						w.WriteHeader(tc.payment)
						_, _ = io.WriteString(w, `{"error":{"message":"declined","type":"declined"}}`)
						return
					}
					route["authorization_id"] = "paid"
					route["credit_reservation_id"] = "held"
					route["stage_d"] = trustedrouter.StageDEligibility{Eligible: true}
					route["cap_micro"] = 1
					if tc.badPayment {
						digest = "not the approved payment"
					}
					route["candidate_prices"] = []trustedrouter.CandidatePrice{{EndpointID: endpoint, PriceHistoryVersion: 1, Rounding: "half_up_per_million", Rates: trustedrouter.PriceRates{InputMicroPerMillion: 10000, OutputMicroPerMillion: 10000}}}
					proof := map[string]any{"authorization_id": "paid", "invocation_nonce": fields["invocation_nonce"], "request_sha256": digest, "selected_endpoint_id": endpoint, "started_at_ms": fields["peanut_open_ms"], "usage": map[string]any{"input_tokens": fields["estimated_input_tokens"]}, "accepted": true, "seq": 1, "expires_at_ms": time.Now().Add(time.Hour).UnixMilli(), "running_micro": 1, "cap_micro": 1}
					_ = json.NewEncoder(w).Encode(map[string]any{"data": route, "peanut_open_v1": proof})
				case "/internal/gateway/settle":
					settles.Add(1)
					if !bytes.Contains(raw, []byte(`"authorization_id":"paid"`)) {
						t.Error("settle without paid identity")
					}
					_, _ = io.WriteString(w, `{"data":{"settled":true,"cost_microdollars":1}}`)
				case "/internal/gateway/refund":
					refunds.Add(1)
					_, _ = io.WriteString(w, `{"data":{"refunded":true}}`)
				case "/internal/gateway/validate":
					_, _ = io.WriteString(w, `{"data":{"workspace_id":"workspace","api_key_hash":"key"}}`)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					w.WriteHeader(400)
				}
			}))
			defer cp.Close()
			t.Setenv("TR_CONTROL_PLANE_BASE_URL", cp.URL)
			client := trustedrouter.NewFromEnv()
			signer, err := receipt.NewSigner()
			if err != nil {
				t.Fatal(err)
			}
			client.ConfigureStageDBoot(signer)
			provider := &peanutPreviewClient{}
			provider.invoke = func(option llm.InvokeOptions, out io.Writer) error {
				if option.Model != model || option.EndpointID != endpoint || option.UpstreamModel != trustedrouter.LocalNative(model) || offers.Load() != 1 {
					t.Error("bad dispatch")
				}
				_, err := io.WriteString(out, strings.Replace(providerStreamTestResponse, "event: message_stop", `event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}

event: message_stop`, 1))
				return err
			}
			serveOne(t.Context(), conn, auth.New(nil), provider, nil, nil, client, nil)
			if tc.disconnect {
				if offers.Load() != 1 || payments.Load() != 1 || settles.Load() != 0 || refunds.Load() != 1 {
					t.Fatalf("disconnect payments=%d settles=%d refunds=%d", payments.Load(), settles.Load(), refunds.Load())
				}
				return
			}
			resp, data := readHTTPResponseBody(t, bufio.NewReader(&conn.writes))
			if tc.badGrant || tc.otherModel {
				if offers.Load() != 1 || resp.StatusCode < 400 || strings.Contains(data, "data: ") || len(provider.endpoints()) != 0 || payments.Load() != 0 || settles.Load() != 0 {
					t.Fatal("invalid delivery grant accepted")
				}
				return
			}
			var wantSettles, wantRefunds int32
			if tc.badPayment {
				wantRefunds = 1
			} else if tc.payment == 200 {
				wantSettles = 1
			}
			if offers.Load() != 1 || payments.Load() != 1 || settles.Load() != wantSettles || refunds.Load() != wantRefunds ||
				len(provider.endpoints()) != 1 || resp.StatusCode != 200 || !strings.Contains(data, "data: [DONE]") {
				t.Fatalf("status=%d offers=%d payments=%d settles=%d refunds=%d attempts=%d", resp.StatusCode, offers.Load(), payments.Load(), settles.Load(), refunds.Load(), len(provider.endpoints()))
			}
			if tc.usage && (!strings.Contains(data, fmt.Sprintf(`"cost_microdollars":%d`, wantSettles)) || !strings.Contains(data, `"cost_status":"final"`)) {
				t.Fatal("wrong terminal cost")
			}
		})
	}
}
