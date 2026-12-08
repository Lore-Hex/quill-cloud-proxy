//go:build llm_multi

package llm

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestProviderPinStopsMultiDispatchBeforeAnyClient(t *testing.T) {
	m := &multiClient{}
	p := &qtypes.ProviderRouting{Only: []string{"tinfoil"}}
	opt := InvokeOptions{Provider: "openai", UsageType: "Credits"}
	// Exercise both a request-local pin and a subcall with only the inherited pin.
	for _, inherited := range []bool{false, true} {
		ctx, routing := t.Context(), p
		if inherited {
			ctx = trustedrouter.WithRequestPrivacy(ctx, "", nil, p)
			routing = nil
		}
		chat := &qtypes.OpenAIChatRequest{Provider: routing}
		embed := &qtypes.EmbeddingRequest{Provider: routing}
		if err := m.InvokeStreaming(ctx, chat, nil, io.Discard, opt); err == nil || !strings.Contains(err.Error(), "dispatch not approved") {
			t.Fatalf("chat (inherited %v): %v", inherited, err)
		}
		if _, err := m.InvokeEmbedding(ctx, embed, opt); err == nil || !strings.Contains(err.Error(), "dispatch not approved") {
			t.Fatalf("embedding (inherited %v): %v", inherited, err)
		}
		rerank := &qtypes.RerankRequest{EmbeddingRequest: *embed}
		if _, err := m.InvokeRerank(ctx, rerank, InvokeOptions{Provider: "cohere"}); !errors.Is(err, ErrRerankUnsupported) {
			t.Fatalf("rerank (inherited %v): %v", inherited, err)
		}
	}
}

func TestOpenAuctionGrantStopsMultiDispatchToOtherProvider(t *testing.T) {
	m := &multiClient{}
	grant := trustedrouter.AuctionGrant{
		GrantID:       "grant_open_dispatch",
		OrderID:       "order_open_dispatch",
		WorkspaceID:   "ws_buyer_1",
		Provider:      "deepinfra",
		Model:         "meta-llama/llama-3.3-70b-instruct",
		UpstreamModel: "meta-llama/Llama-3.3-70B-Instruct-Turbo",
		EndpointID:    "meta-llama/llama-3.3-70b-instruct@deepinfra/prepaid",
		Open:          true,
	}
	ctx, _, err := trustedrouter.WithAuctionGrant(t.Context(), grant)
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	ctx = trustedrouter.WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
		Only: []string{grant.Provider},
	})
	if trustedrouter.ConfidentialOnly(ctx) {
		t.Fatal("open grant context must not carry confidential floor")
	}
	if !trustedrouter.PrivateDispatchAllowed(ctx, grant.Provider, grant.Model, grant.UpstreamModel, "Credits", false) {
		t.Fatal("PrivateDispatchAllowed refused pinned open grant provider")
	}
	chat := &qtypes.OpenAIChatRequest{Model: grant.Model}
	for _, other := range []InvokeOptions{
		{Provider: "openai", Model: grant.Model, UpstreamModel: grant.UpstreamModel, UsageType: "Credits"},
		{Provider: "chutes", Model: "deepseek/deepseek-v3.2", UpstreamModel: "deepseek-ai/DeepSeek-V3.2-TEE", UsageType: "Credits"},
	} {
		if trustedrouter.PrivateDispatchAllowed(ctx, other.Provider, other.Model, other.UpstreamModel, other.UsageType, false) {
			t.Fatalf("PrivateDispatchAllowed allowed unpinned provider %q", other.Provider)
		}
		if err := m.InvokeStreaming(ctx, chat, nil, io.Discard, other); err == nil || !strings.Contains(err.Error(), "dispatch not approved") {
			t.Fatalf("InvokeStreaming(%q) = %v, want dispatch not approved", other.Provider, err)
		}
	}
}

// The provider switch at the end of InvokeStreaming and the one in
// prepaidChatReady are two tables. They must name the same providers: one
// named only in InvokeStreaming would have its open Pool grants handed back
// unrun, and one named only in prepaidChatReady would be dispatched and fail
// as if the provider had failed.
func TestPrepaidChatReadyNamesTheProvidersInvokeStreamingDispatches(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "multi.go", nil, 0)
	if err != nil {
		t.Fatalf("parse multi.go: %v", err)
	}
	named := func(funcName string) map[string]bool {
		t.Helper()
		out := map[string]bool{}
		found := false
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Name.Name != funcName || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sw, ok := n.(*ast.SwitchStmt)
				if !ok {
					return true
				}
				tag, ok := sw.Tag.(*ast.Ident)
				if !ok || tag.Name != "provider" {
					return true
				}
				found = true
				for _, stmt := range sw.Body.List {
					for _, expr := range stmt.(*ast.CaseClause).List {
						lit, ok := expr.(*ast.BasicLit)
						if !ok {
							t.Fatalf("%s: a case of the provider switch is not a string literal", funcName)
						}
						value, err := strconv.Unquote(lit.Value)
						if err != nil {
							t.Fatalf("%s: unquote %s: %v", funcName, lit.Value, err)
						}
						out[value] = true
					}
				}
				return true
			})
		}
		if !found || len(out) < 10 {
			t.Fatalf("%s: found %d providers in its provider switch, want the full table", funcName, len(out))
		}
		return out
	}
	dispatched := named("InvokeStreaming")
	// An empty provider is dispatched to anthropic for older authorizations.
	// A Pool grant always names its provider, and CanDispatchPrepaid answers
	// false for an empty one.
	if !dispatched[""] {
		t.Fatal("InvokeStreaming no longer names the empty provider; update this test")
	}
	delete(dispatched, "")
	ready := named("prepaidChatReady")
	for provider := range dispatched {
		if !ready[provider] {
			t.Errorf("InvokeStreaming dispatches %q but prepaidChatReady does not name it", provider)
		}
	}
	for provider := range ready {
		if !dispatched[provider] {
			t.Errorf("prepaidChatReady names %q but InvokeStreaming does not dispatch it", provider)
		}
	}
}

func TestCanDispatchPrepaid(t *testing.T) {
	t.Run("nil_and_empty", func(t *testing.T) {
		if CanDispatchPrepaid(nil, "openai") {
			t.Fatal("nil client reported ready")
		}
		client := New(&qtypes.BootstrapData{AnthropicAPIKey: "anth-key", OpenAIAPIKey: "oa-key"})
		for _, empty := range []string{"", "   ", "\t"} {
			if CanDispatchPrepaid(client, empty) {
				t.Fatalf("CanDispatchPrepaid(%q) = true, want false", empty)
			}
		}
	})

	t.Run("configured_vs_unconfigured_providers", func(t *testing.T) {
		t.Setenv("QUILL_GCP_PROJECT_ID", "test-gcp-project")
		client := New(&qtypes.BootstrapData{
			OpenAIAPIKey:                 "oa-key",
			DeepInfraAPIKey:              "di-key",
			AnthropicAPIKey:              "anth-key",
			KimiAPIKey:                   "kimi-key",
			ZAIAPIKey:                    "zai-key",
			TinfoilAPIKey:                "tinfoil-key",
			NearAIAPIKey:                 "near-key",
			ChutesAPIKey:                 "chutes-key",
			CloudflareWorkersAIAPIKey:    "cf-key",
			CloudflareWorkersAIAccountID: "cf-acct",
			DatabricksHost:               "dbc-1234.cloud.databricks.com",
			DatabricksToken:              "db-tok",
			ZeroGAPIKey:                  "0g-key",
			AzureAPIKey:                  "az-key",
			CohereAPIKey:                 "coh-key",
			OpenRouterAPIKey:             "or-key",
			MiniMaxAPIKey:                "mm-key",
			VoyageAPIKey:                 "voy-key",
			ProviderAPIKeys: map[string]string{
				"hixtube":        "hix-key",
				"amazon-bedrock": "br-key",
				"scaledown":      "sd-key",
				"privatemode":    "pm-key",
				"maple":          "maple-key",
			},
		})

		wantReady := []string{
			"openai", "OpenAI", " deepinfra ", "deep_infra",
			"anthropic", "kimi", "moonshot", "zai", "tinfoil",
			"near-ai", "chutes", "cloudflare-workers-ai", "Workers AI",
			"databricks", "zero-g", "0g", "azure", "Azure AI Foundry",
			"cohere", "openrouter", "openrouter-exclusive", "minimax",
			"hixtube", "amazon-bedrock", "scaledown", "privatemode", "maple",
			"vertex", "google-vertex", "gemini",
		}
		for _, p := range wantReady {
			if !CanDispatchPrepaid(client, p) {
				t.Errorf("CanDispatchPrepaid(%q) = false, want true", p)
			}
		}

		wantNotReady := []string{
			"future-provider",
			"voyage",         // embeddings/rerank only, no chat adapter
			"cerebras",       // standard adapter with no prepaid key
			"coralbricks",    // direct provider with no prepaid key
			"perceptron-inc", // direct provider with no prepaid key
		}
		for _, p := range wantNotReady {
			if CanDispatchPrepaid(client, p) {
				t.Errorf("CanDispatchPrepaid(%q) = true, want false", p)
			}
		}
	})

	t.Run("missing_required_companion_config", func(t *testing.T) {
		t.Setenv("QUILL_GCP_PROJECT_ID", "")
		client := New(&qtypes.BootstrapData{
			CloudflareWorkersAIAPIKey: "cf-key", // missing account id
			DatabricksToken:           "db-tok", // missing host
			MiniMaxAPIKey:             "mm-primary",
			MiniMaxStandbyKey:         "mm-standby", // cutover requires ManagedKeyGeneration
		})
		for _, p := range []string{"cloudflare-workers-ai", "databricks", "minimax", "vertex", "google-vertex", "gemini", "openai", "anthropic", "amazon-bedrock"} {
			if CanDispatchPrepaid(client, p) {
				t.Errorf("CanDispatchPrepaid(%q) = true, want false", p)
			}
		}
	})
}
