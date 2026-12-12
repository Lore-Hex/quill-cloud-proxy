package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func phalaTestRequest(model string) (*qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest) {
	return &qtypes.OpenAIChatRequest{Model: model},
		&qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "private prompt"}}}
}

func TestPhalaClientVerifiesThenPinsOnTheSameConnection(t *testing.T) {
	var paths []string
	var chat map[string]any
	httpc := &http.Client{Transport: nearAIRoundTripper(func(req *http.Request) (*http.Response, error) {
		paths = append(paths, req.Method+" "+req.URL.RequestURI())
		if req.Method == http.MethodGet && req.Header.Get("Authorization") != "" {
			t.Errorf("attestation request carried the API key")
		}
		body := `{"api_version":"aci/1"}`
		if req.Method == http.MethodPost {
			_ = json.NewDecoder(req.Body).Decode(&chat)
			body = "data: {\"id\":\"x\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"PONG\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}
	client := newPhala("operator-key")
	client.newNonce = func() (string, error) { return strings.Repeat("aa", 32), nil }
	client.openConnection = func() (nearAIConnection, *http.Client, error) {
		return &nearAITestConnection{fingerprint: strings.Repeat("bb", 32), dials: 1}, httpc, nil
	}
	client.verifyEvidence = func(_ context.Context, envelope *phalaEvidenceEnvelope) (*phalaVerificationResult, error) {
		if envelope.Domain != phalaGatewayDomain || envelope.TLSFingerprint != strings.Repeat("bb", 32) || len(paths) != 2 {
			t.Errorf("unexpected evidence %+v after %v", envelope, paths)
		}
		return &phalaVerificationResult{SessionIDs: []string{strings.Repeat("11", 32)}}, nil
	}
	req, body := phalaTestRequest("z-ai/glm-5.3")
	if err := client.InvokeStreaming(context.Background(), req, body, io.Discard, InvokeOptions{Provider: "phala", UpstreamModel: "z-ai/glm-5.3"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"GET /v1/aci/attestation?nonce=" + strings.Repeat("aa", 32),
		"GET /v1/aci/sessions?model=z-ai%2Fglm-5.3",
		"POST /v1/chat/completions",
	}
	if strings.Join(paths, "|") != strings.Join(want, "|") {
		t.Fatalf("requests = %v", paths)
	}
	pinned, _ := json.Marshal(chat["provider"])
	if string(pinned) != `{"aci_session_ids":["`+strings.Repeat("11", 32)+`"],"only":["phala"]}` {
		t.Fatalf("provider = %s", pinned)
	}
}

func TestPhalaClientNeverSendsAnUnverifiedPrompt(t *testing.T) {
	client := newPhala("operator-key")
	client.openConnection = func() (nearAIConnection, *http.Client, error) {
		return &nearAITestConnection{fingerprint: strings.Repeat("bb", 32), dials: 1},
			&http.Client{Transport: nearAIRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet {
					t.Fatal("prompt sent")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
			})}, nil
	}
	client.verifyEvidence = func(context.Context, *phalaEvidenceEnvelope) (*phalaVerificationResult, error) {
		return nil, errors.New("attestation refused")
	}
	req, body := phalaTestRequest("z-ai/glm-5.3")
	if err := client.InvokeStreaming(context.Background(), req, body, io.Discard, InvokeOptions{Provider: "phala", UpstreamModel: "z-ai/glm-5.3"}); err == nil {
		t.Fatal("unverified gateway accepted")
	}
	// Any other path to a Phala direct model, BYOK included, has no pins.
	err := invokeOpenAICompatibleStreamingWithClientOptions(context.Background(), nil, "phala", "https://"+phalaGatewayDomain+"/v1",
		"workspace-key", req, body, io.Discard, "z-ai/glm-5.3", openAICompatibleInvocationOptions{})
	if err == nil || !strings.Contains(err.Error(), "refusing an unverified route") {
		t.Fatalf("unpinned send: %v", err)
	}
}
