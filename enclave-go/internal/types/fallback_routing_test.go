package types

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestNormalizeFallbackRoutingPromotesTopLevelAliasAndDropsFallbackModels(t *testing.T) {
	var req OpenAIChatRequest
	if err := json.Unmarshal([]byte(`{
		"model":"openai/gpt-oss-20b",
		"models":["google/gemini-2.0-flash-lite"],
		"allow_fallbacks":false,
		"messages":[{"role":"user","content":"hello"}]
	}`), &req); err != nil {
		t.Fatalf("decode request: %v", err)
	}

	if err := req.NormalizeFallbackRouting(); err != nil {
		t.Fatalf("NormalizeFallbackRouting: %v", err)
	}
	if req.AllowFallbacks != nil {
		t.Fatal("top-level compatibility field must be consumed before provider invocation")
	}
	if req.Provider == nil || req.Provider.AllowFallbacks == nil || *req.Provider.AllowFallbacks {
		t.Fatalf("provider.allow_fallbacks = %#v, want false", req.Provider)
	}
	if len(req.Models) != 0 {
		t.Fatalf("disabled fallback models survived normalization: %#v", req.Models)
	}
	if req.FallbacksAllowed() {
		t.Fatal("FallbacksAllowed returned true after explicit disable")
	}
}

func TestNormalizeFallbackRoutingRejectsConflictingControls(t *testing.T) {
	var req OpenAIChatRequest
	if err := json.Unmarshal([]byte(`{
		"model":"openai/gpt-oss-20b",
		"allow_fallbacks":false,
		"provider":{"allow_fallbacks":true},
		"messages":[{"role":"user","content":"hello"}]
	}`), &req); err != nil {
		t.Fatalf("decode request: %v", err)
	}

	if err := req.NormalizeFallbackRouting(); err == nil {
		t.Fatal("conflicting fallback controls must fail closed")
	}
}

func TestNormalizeFallbackRoutingKeepsEnabledFallbackModels(t *testing.T) {
	allow := true
	req := OpenAIChatRequest{
		Model:          "openai/gpt-oss-20b",
		Models:         []string{"openai/gpt-oss-120b"},
		AllowFallbacks: &allow,
	}

	if err := req.NormalizeFallbackRouting(); err != nil {
		t.Fatalf("NormalizeFallbackRouting: %v", err)
	}
	if len(req.Models) != 1 || req.Models[0] != "openai/gpt-oss-120b" {
		t.Fatalf("enabled fallback models changed: %#v", req.Models)
	}
	if !req.FallbacksAllowed() {
		t.Fatal("FallbacksAllowed returned false for enabled fallbacks")
	}
}

func TestNormalizeFallbackRoutingUsesFirstModelAsPrimaryWhenFallbacksDisabled(t *testing.T) {
	allow := false
	req := OpenAIChatRequest{
		Models: []string{
			"openai/gpt-oss-20b",
			"google/gemini-2.0-flash-lite",
		},
		AllowFallbacks: &allow,
	}

	if err := req.NormalizeFallbackRouting(); err != nil {
		t.Fatalf("NormalizeFallbackRouting: %v", err)
	}
	if req.Model != "openai/gpt-oss-20b" {
		t.Fatalf("primary model = %q, want first models entry", req.Model)
	}
	if len(req.Models) != 0 {
		t.Fatalf("disabled fallback models survived normalization: %#v", req.Models)
	}
}

// TestRunnableModelsAreWhatNormalizationLeaves: what is asked of a request
// before it is normalized has to go by the models that it has afterwards.
func TestRunnableModelsAreWhatNormalizationLeaves(t *testing.T) {
	no, yes := false, true
	for name, tc := range map[string]struct {
		req    OpenAIChatRequest
		model  string
		models []string
	}{
		"nothing said":                   {OpenAIChatRequest{Model: "a", Models: []string{"b"}}, "a", []string{"b"}},
		"allowed":                        {OpenAIChatRequest{Model: "a", Models: []string{"b"}, AllowFallbacks: &yes}, "a", []string{"b"}},
		"only a list":                    {OpenAIChatRequest{Models: []string{"a", "b"}}, "", []string{"a", "b"}},
		"switched off":                   {OpenAIChatRequest{Model: "a", Models: []string{"b"}, AllowFallbacks: &no}, "a", nil},
		"switched off for the provider":  {OpenAIChatRequest{Model: "a", Models: []string{"b"}, Provider: &ProviderRouting{AllowFallbacks: &no}}, "a", nil},
		"switched off, only a list":      {OpenAIChatRequest{Models: []string{" a ", "b"}, AllowFallbacks: &no}, "a", nil},
		"switched off, no model at all":  {OpenAIChatRequest{AllowFallbacks: &no}, "", nil},
		"switched off, one model, blank": {OpenAIChatRequest{Model: " ", Models: []string{"a"}, AllowFallbacks: &no}, "a", nil},
	} {
		model, models := tc.req.RunnableModels()
		if model != tc.model || !slices.Equal(models, tc.models) {
			t.Errorf("%s: %q and %q, want %q and %q", name, model, models, tc.model, tc.models)
		}
		if err := tc.req.NormalizeFallbackRouting(); err != nil {
			t.Fatal(err)
		}
		if tc.req.Model != model || !slices.Equal(tc.req.Models, models) {
			t.Errorf("%s: normalized to %q and %q, want %q and %q", name, tc.req.Model, tc.req.Models, model, models)
		}
	}
}
