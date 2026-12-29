//go:build llm_multi

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/imagegen"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// TestImagesBillTheEndpointThatWasCalled: when the authorized endpoint cannot
// be used (its BYOK secret is not in the cache) and the next candidate makes
// the image, the settlement names the candidate that was called, and a failed
// call refunds once instead.
func TestImagesBillTheEndpointThatWasCalled(t *testing.T) {
	const model = "x-ai/grok-imagine-image-2.0"
	authorization, err := json.Marshal(map[string]any{"data": map[string]any{
		"authorization_id": "auth_fallback", "workspace_id": "ws_image", "api_key_hash": "hash_image",
		"model": model, "endpoint_id": "unusable-primary", "provider": "cohere", "usage_type": "BYOK",
		"additional_cost_reservation_microdollars": 63300,
		"route_candidates": []any{
			map[string]any{"endpoint_id": "unusable-primary", "provider": "cohere", "model": model, "usage_type": "BYOK",
				"byok_encrypted_secret": byokcache.EncryptedSecretEnvelope{Algorithm: byokcache.AlgorithmV2}},
			map[string]any{"endpoint_id": "called-fallback", "provider": "grok", "model": model,
				"upstream_model": "grok-imagine-image-2.0", "usage_type": "Credits"},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	reply := func(status int, body string) *http.Response {
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
	}

	for _, tc := range []struct {
		name     string
		status   int
		terminal string
		body     map[string]any
	}{
		{"made", http.StatusOK, "/internal/gateway/settle", map[string]any{
			"selected_endpoint": "called-fallback", "additional_cost_microdollars": float64(63300)}},
		{"refused", http.StatusBadRequest, "/internal/gateway/refund", map[string]any{
			"error_status": float64(400), "error_type": "image_provider_http_400"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var terminals []string
			var last map[string]any
			control := &http.Client{Transport: imageRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/internal/gateway/authorize" {
					return reply(http.StatusOK, string(authorization)), nil
				}
				terminals = append(terminals, r.URL.Path)
				last = nil
				if err := json.NewDecoder(r.Body).Decode(&last); err != nil {
					t.Errorf("decode %s: %v", r.URL.Path, err)
				}
				return reply(http.StatusOK, `{"data":{"settled":true,"cost_microdollars":63300}}`), nil
			})}
			calls := 0
			provider := &http.Client{Transport: imageRoundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				if tc.status != http.StatusOK {
					return reply(tc.status, `{"error":"refused"}`), nil
				}
				return reply(tc.status, `{"data":[{"b64_json":"`+jpegBase64(t, 1024, 1024)+`"}]}`), nil
			})}
			previous := imageProviderGateway
			imageProviderGateway = imagegen.NewRegistry(imagegen.ProviderKeys{XAI: "key"}, provider)
			t.Cleanup(func() { imageProviderGateway = previous })

			var out bytes.Buffer
			serveImages(t.Context(), &out, chatOnlyClient{}, []byte(`{"model":"`+model+`","prompt":"cat","aspect_ratio":"1:1"}`),
				trustedrouter.New("https://trustedrouter.com", "test", control), "key", nil, "image-fallback", requestAttributionHeaders{}, "image-fallback")

			if calls != 1 {
				t.Fatalf("provider calls = %d, want 1: %s", calls, out.String())
			}
			if len(terminals) != 1 || terminals[0] != tc.terminal {
				t.Fatalf("settlements and refunds = %v, want one %s", terminals, tc.terminal)
			}
			if last["authorization_id"] != "auth_fallback" {
				t.Fatalf("terminal body = %v, want the authorization's", last)
			}
			// The primary is BYOK and free of charge; the fallback is not. A refusal
			// is refunded with its own reason, not by the guard that catches a
			// request ending without one.
			for key, want := range tc.body {
				if last[key] != want {
					t.Errorf("terminal %s = %v, want %v", key, last[key], want)
				}
			}
		})
	}
}
