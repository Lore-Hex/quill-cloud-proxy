package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestNearGatewayWorkspaceIsolation(t *testing.T) {
	req := &qtypes.OpenAIChatRequest{Model: nearGLM, Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "test"}}}
	body, err := adapter.ToAnthropic(req, nearGLM)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := openAICompatibleMessagesWithFetchedImages(t.Context(), body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareChatRequest("near-ai", nearGLM, req, body, msgs, ChatPreparationOptions{}); err == nil {
		t.Fatal("unpartitioned cache allowed")
	}
	prepare := func(scope string) string {
		t.Helper()
		resolved := &openAICompatibleRequest{}
		if err := isolateProviderCache(resolved, "near-ai", scope); err != nil {
			t.Fatal(err)
		}
		p, err := PrepareChatRequest("near-ai", nearGLM, req, body, msgs, ChatPreparationOptions{privateWire: resolved})
		if err != nil {
			t.Fatal(err)
		}
		var wire openAICompatibleRequest
		if err := json.Unmarshal(p.Bytes, &wire); err != nil || len(wire.CacheSalt) != 64 || wire.CacheSalt != resolved.CacheSalt || strings.Contains(string(p.Bytes), "workspace-") {
			t.Fatal("missing or exposed cache namespace")
		}
		return wire.CacheSalt
	}
	first := prepare("workspace-one")
	unscoped := prepare("")
	if first != prepare("workspace-one") || first == prepare("workspace-two") || unscoped == prepare("") {
		t.Fatal("wrong cache scope")
	}
	if requiresCacheSalt("near-ai", "z-ai/glm-5.2") || requiresCacheSalt("other", nearGLM) {
		t.Fatal("NEAR cache policy leaked to an unrelated route")
	}
}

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

// The rule by which a sealed batch item is kept off this route
// (trustedrouter.HelperRoute) knows every spelling of it that invokeManaged
// takes to the helper, and none of the provider's other models.
func TestNearAIManagedIsAHelperRoute(t *testing.T) {
	ids := []string{"", nearGLM, nearGLM + ":nitro", "glm-5.3-flash", "zai-org/GLM-5.3-Flash", "unknown/model"}
	for id, upstream := range nearAIModelMap {
		ids = append(ids, id, upstream)
	}
	managed := 0
	for _, provider := range []string{"near-ai", "near", "nearai", " Near AI ", "near_ai"} {
		if normalizeDirectProvider(provider) != "near-ai" {
			t.Fatalf("control: %q is not a name of near-ai", provider)
		}
		for _, model := range ids {
			for _, upstream := range ids {
				helper := directModelID("near-ai", model, upstream) == nearGLM
				if helper {
					managed++
				}
				if rule := trustedrouter.HelperRoute(provider, model, upstream); helper && !rule {
					t.Errorf("%q at %q with the upstream model %q goes to the helper, and the rule does not say so", model, provider, upstream)
				} else if rule && !helper && !strings.HasPrefix(model, nearGLM) && !strings.HasPrefix(upstream, nearGLM) {
					t.Errorf("%q at %q with the upstream model %q does not go to the helper, and the rule says so", model, provider, upstream)
				}
			}
		}
	}
	if managed == 0 {
		t.Fatal("control: nothing goes to the helper")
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
