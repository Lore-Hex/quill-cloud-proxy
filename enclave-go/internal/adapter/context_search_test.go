package adapter

import (
	"fmt"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestContextWebSearchSelection(t *testing.T) {
	for engine, want := range map[string]string{
		"context.dev": "context.dev", " CONTEXT.DEV ": "context.dev",
		"nimble": "nimble", " NIMBLE ": "nimble",
		"nimbleway": "nimbleway", " NIMBLEWAY ": "nimbleway",
		"webrouter": "webrouter", " WebRouter ": "webrouter",
	} {
		config, err := ResponsesWebSearchConfig([]any{map[string]any{"type": "web_search", "engine": engine}}, nil, nil)
		if err != nil || config.Engine != want || config.MaxCalls != 3 {
			t.Fatalf("config=%+v err=%v", config, err)
		}
		for _, tool := range []map[string]any{
			{"type": "web_search", "engine": engine},
			{"type": "openrouter:web_search", "parameters": map[string]any{"engine": engine, "max_uses": 1}},
		} {
			req := &types.OpenAIChatRequest{Tools: []any{tool}}
			if err := ConfigureChatWebSearch(req); err != nil || req.Response.WebSearch.Engine != want {
				t.Fatalf("chat: %v", err)
			}
		}
		req := &types.OpenAIChatRequest{Plugins: []any{map[string]any{"id": "web", "engine": engine}}}
		if err := ConfigureChatWebSearch(req); err != nil || req.Response.WebSearch.Engine != want {
			t.Fatalf("plugin: %v", err)
		}
	}
}

func TestNimblewayDomainLimits(t *testing.T) {
	domains := make([]any, 51)
	for i := range domains {
		domains[i] = fmt.Sprintf("example%d.org", i)
	}
	for _, engine := range []string{"nimble", "nimbleway", "webrouter"} {
		for _, count := range []int{50, 51} {
			_, err := ResponsesWebSearchConfig([]any{map[string]any{
				"type": "web_search", "engine": engine, "filters": map[string]any{"blocked_domains": domains[:count]},
			}}, nil, nil)
			if (err != nil) != (count > 50) {
				t.Fatalf("Responses: count=%d err=%v", count, err)
			}
			_, err = parseExaWebSearchParameters(map[string]any{"engine": engine, "allowed_domains": domains[:count]}, "tools.parameters")
			if (err != nil) != (count > 50) {
				t.Fatalf("Chat: count=%d err=%v", count, err)
			}
		}
	}
}

func TestContextWebSearchRejectsUnsupportedSettings(t *testing.T) {
	for _, parameters := range []map[string]any{
		{"engine": "context.dev", "mode": "deep"},
		{"engine": "nimbleway", "mode": "deep"},
		{"engine": "nimbleway", "api_key": "never-forward"},
		{"engine": "nimbleway", "full_content": true},
		{"engine": "webrouter", "mode": "deep"},
		{"engine": "webrouter", "api_key": "never-forward"},
		{"engine": "webrouter", "search_depth": "deep"},
		{"engine": "webrouter", "provider": "other"},
		{"engine": "context.dev", "max_characters": 1},
		{"engine": "context.dev", "max_characters": 99},
		{"engine": "context.dev", "max_characters": 20001},
		{"engine": "context.dev", "api_key": "never-forward"},
		{"engine": "context.dev", "credit_microdollars": 0},
		{"engine": true},
		{"engine": "unknown"},
	} {
		if _, err := parseExaWebSearchParameters(parameters, "tools.parameters"); err == nil {
			t.Fatalf("accepted %+v", parameters)
		}
	}
}

func TestContextWebSearchHighlightBoundaries(t *testing.T) {
	for _, engine := range []string{"context.dev", " CONTEXT.DEV "} {
		for _, limit := range []int{100, 20000} {
			config, err := parseExaWebSearchParameters(map[string]any{"engine": engine, "max_characters": limit}, "tools.parameters")
			if err != nil || config.MaxCharacters != limit {
				t.Fatalf("engine=%s limit=%d: config=%+v err=%v", engine, limit, config, err)
			}
		}
	}
	config, err := parseExaWebSearchParameters(map[string]any{"engine": "exa", "max_characters": 1}, "tools.parameters")
	if err != nil || config.MaxCharacters != 1 {
		t.Fatalf("Exa's existing lower bound changed: config=%+v err=%v", config, err)
	}
}

func TestContextWebSearchRejectsRemovedAlias(t *testing.T) {
	for _, engine := range []string{"context", " CONTEXT "} {
		t.Run(engine, func(t *testing.T) {
			if _, err := ResponsesWebSearchConfig([]any{map[string]any{"type": "web_search", "engine": engine}}, nil, nil); err == nil {
				t.Fatal("Responses accepted removed engine alias")
			}
			for _, tool := range []map[string]any{
				{"type": "web_search", "engine": engine},
				{"type": "web_search_preview", "engine": engine},
				{"type": "openrouter:web_search", "parameters": map[string]any{"engine": engine}},
			} {
				req := &types.OpenAIChatRequest{Tools: []any{tool}}
				if err := ConfigureChatWebSearch(req); err == nil {
					t.Fatal("Chat accepted removed engine alias")
				}
			}
			req := &types.OpenAIChatRequest{Plugins: []any{map[string]any{"id": "web", "engine": engine}}}
			if err := ConfigureChatWebSearch(req); err == nil {
				t.Fatal("web plugin accepted removed engine alias")
			}
		})
	}
}
