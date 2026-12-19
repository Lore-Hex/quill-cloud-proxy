package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func TestNearFailureVisibility(t *testing.T) {
	const model = "z-ai/glm-5.3-flash"
	opt := llm.InvokeOptions{Provider: "near-ai", Model: model, UpstreamModel: model, UsageType: "Credits"}
	wrong := opt
	wrong.Provider = "other"
	byok := opt
	byok.UsageType, byok.ProviderAPIKey = "BYOK", "synthetic-private-marker"
	for _, tc := range []struct {
		name   string
		stage  error
		opt    llm.InvokeOptions
		hidden bool
		want   any
	}{
		{"visible", llm.NearTransportFailure(27), opt, false, "near_receipt"},
		{"hidden", llm.NearTransportFailure(27), opt, true, nil},
		{"wrong provider", llm.NearTransportFailure(27), wrong, false, nil},
		{"byok", llm.NearTransportFailure(27), byok, false, nil},
		{"unknown exit", llm.NearTransportFailure(99), opt, false, nil},
		{"text not a stage", errors.New("near_receipt"), opt, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := withInvokeAttemptError(&url.Error{Op: "Post", URL: "https://example.invalid", Err: tc.stage}, tc.opt)
			auth := &trustedrouter.Authorization{HidePublicMetadata: tc.hidden}
			status, b := providerErrorBody(err, auth)
			if status != http.StatusBadGateway || b["code"] != tc.want || b["type"] != "provider_error" || b["metadata"] != nil || failureReason(err) != "provider_error" || isTransientUpstreamError(err) {
				t.Fatalf("unexpected status, diagnostic, retry or refund class: %d %v", status, b["code"])
			}
			data, _ := json.Marshal(b)
			if strings.Contains(string(data), "synthetic-private-marker") || (tc.hidden && strings.Contains(string(data), "near_")) {
				t.Fatal("diagnostics escaped redaction")
			}
		})
	}
}
