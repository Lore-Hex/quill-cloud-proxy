package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/design"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func TestDesignPurchaseOnlyDeliversPaidArtifacts(t *testing.T) {
	const auth = "auth-design"
	id := fmt.Sprintf("design_%x", sha256.Sum256([]byte("juice-v1:"+auth)))
	prompt := "my private synthetic brief"
	submitCount, settleCount := 0, 0
	status := "submitting"
	job := func(created bool) map[string]any {
		row := map[string]any{"id": id, "authorization_id": auth, "workspace_id": "ws", "key_hash": "kh",
			"status": status, "created": created, "tariff_version": "juice-1:retail-v1", "held_microdollars": design.JobHoldMicroUSD}
		if status != "submitting" {
			row["provider_id"] = "gen_test"
		}
		if status == "completed" || status == "settle_due" {
			row["cost"] = 480650
			row["prompt_tokens"] = 10
			row["completion_tokens"] = 20
			row["images_generated"] = 1
		}
		return row
	}
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if bytes.Contains(raw, []byte(prompt)) || bytes.Contains(raw, []byte("<html")) || bytes.Contains(raw, []byte("buyer-bearer")) {
			t.Error("customer content or credential sent to control plane")
		}
		var data any
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			if payload["route_type"] != "designs" || payload["estimated_input_tokens"] != float64(0) || payload["request_fingerprint"] == "" {
				t.Errorf("bad metadata %v", payload)
			}
			data = map[string]any{"authorization_id": auth, "workspace_id": "ws", "api_key_hash": "kh", "model": trustedrouter.DesignModel,
				"requested_model": trustedrouter.DesignModel, "endpoint_id": trustedrouter.DesignEndpoint, "provider": "juice", "usage_type": "Credits", "limit_usage_type": "Credits",
				"estimated_cost_microdollars": design.JobHoldMicroUSD, "additional_cost_reservation_microdollars": design.JobHoldMicroUSD}
		case "/internal/gateway/designs/prepare":
			data = job(true)
		case "/internal/gateway/designs/" + id + "/receipt":
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			if payload["artifacts"] != nil || payload["warnings"] != nil {
				t.Error("artifact in receipt")
			}
			if payload["status"] == "pending" {
				status = "pending"
			} else {
				status = "settle_due"
			}
			data = job(false)
		case "/internal/gateway/designs/" + id + "/lookup":
			data = job(false)
		case "/internal/gateway/settle":
			if status != "settle_due" {
				t.Error("settling before a complete receipt")
			}
			settleCount++
			status = "completed"
			data = map[string]any{"cost_microdollars": 480650, "generation_id": "generation"}
		default:
			t.Errorf("unexpected control operation %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer control.Close()
	p, _ := design.NewJuice("supplier-fixture", shadowV2StreamTransport(func(r *http.Request) (*http.Response, error) {
		resp := map[string]any{"id": "gen_test", "object": "generation", "external_reference": id, "client_user_id": id, "model": "juice-1", "status": "completed", "usage": map[string]int{"prompt_tokens": 10, "completion_tokens": 20, "images_generated": 1}}
		if r.Method == "POST" {
			submitCount++
			if r.Header.Get("Idempotency-Key") != id {
				t.Error("missing opaque submission reference")
			}
			raw, _ := io.ReadAll(r.Body)
			if !bytes.Contains(raw, []byte(prompt)) {
				t.Error("brief did not reach Juice")
			}
			resp["status"] = "pending"
			delete(resp, "usage")
		} else if r.URL.Query().Get("include") == "artifacts" {
			if status != "completed" {
				t.Error("retrieving artifacts before ledger confirmation")
			}
			resp["artifacts"] = map[string]any{"html": "<html>paid</html>", "assets": []any{}}
		}
		raw, _ := json.Marshal(resp)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw)), Header: make(http.Header)}, nil
	}))
	prior := juiceGateway
	juiceGateway = p
	t.Cleanup(func() { juiceGateway = prior })
	client := trustedrouter.New(control.URL, "internal", control.Client())
	invoke := func(method, path, key string, b []byte) string {
		var out bytes.Buffer
		if !maybeServeDesign(context.Background(), &out, method, path, b, client, "buyer-bearer", key, false) {
			t.Fatal("not handled")
		}
		return out.String()
	}
	body, _ := json.Marshal(designRequest{trustedrouter.DesignModel, prompt})
	if out := invoke("POST", "/v1/designs", "", body); !strings.Contains(out, "400") {
		t.Fatalf("missing key: %s", out)
	}
	if out := invoke("POST", "/v1/designs", "order-one", body); !strings.Contains(out, "202") || !strings.Contains(out, id) {
		t.Fatalf("create: %s", out)
	}
	if out := invoke("GET", "/v1/designs/"+id+"/artifacts", "", nil); !strings.Contains(out, "409") {
		t.Fatalf("early delivery: %s", out)
	}
	stored, err := client.LookupDesign(context.Background(), "buyer-bearer", id)
	if err != nil {
		t.Fatal(err)
	}
	if err := advanceDesign(context.Background(), client, p, stored); err != nil {
		t.Fatal(err)
	}
	out := invoke("GET", "/v1/designs/"+id+"/artifacts", "", nil)
	if !strings.Contains(out, "200") || !strings.Contains(out, "paid") || !strings.Contains(out, "nosniff") || strings.Contains(out, "<html>") {
		t.Fatalf("untrusted delivery: %s", out)
	}
	if submitCount != 1 || settleCount != 1 {
		t.Fatalf("creates=%d settlements=%d", submitCount, settleCount)
	}
}
