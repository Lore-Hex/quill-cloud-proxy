package llm

import (
	"context"
	"errors"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestNearAIManagedRefusesCheckedOperations(t *testing.T) {
	c := newNearAI("synthetic")
	c.openConnection = func(string, int) (nearAIConnection, *http.Client, error) {
		t.Fatal("attempted Direct")
		return nil, nil, nil
	}
	ctx := sendcheck.With(t.Context(), func() error { return nil })
	err := c.invokeManaged(ctx, &qtypes.OpenAIChatRequest{Model: nearGLM}, nil, io.Discard, InvokeOptions{UpstreamModel: nearGLM})
	if !errors.Is(err, sendcheck.ErrHelperUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestNearAIManagedNoOrdinaryHTTP(t *testing.T) {
	err := invokeOpenAICompatibleStreamingWithClient(context.Background(), http.DefaultClient, "near-ai", nearCloudAPI, "synthetic", nil, nil, io.Discard, nearGLM)
	if !errors.Is(err, errNearGateway) {
		t.Fatalf("got %v", err)
	}
	for _, url := range []string{nearCloudAPI + "/messages", nearCloudAPI + "/chat/completions?redirect=1", "https://other.invalid/v1/chat/completions"} {
		req, err := http.NewRequestWithContext(t.Context(), "POST", url, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer synthetic")
		if _, err := (nearGatewayTransport{}).RoundTrip(req); !errors.Is(err, errNearGateway) {
			t.Fatalf("unexpected result: %v", err)
		}
	}
}
