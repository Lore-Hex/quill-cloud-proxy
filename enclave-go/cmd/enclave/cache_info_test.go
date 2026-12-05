package main

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

var cacheInfoNow = time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)

func chatRequestFromJSON(t *testing.T, raw string) *types.OpenAIChatRequest {
	t.Helper()
	var req types.OpenAIChatRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatalf("unmarshal request: %v", err)
	}
	return &req
}

func TestCacheHintsReadBreakpointsAndTTL(t *testing.T) {
	cases := []struct {
		name        string
		raw         string
		breakpoints int
		ttl         int
	}{
		{"plain string content", `{"model":"m","messages":[{"role":"user","content":"hi"}]}`, 0, cacheTTLNone},
		{"default ttl", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"x","cache_control":{"type":"ephemeral"}}]}]}`, 1, cacheTTL5m},
		{"explicit 5m", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"x","cache_control":{"type":"ephemeral","ttl":"5m"}}]}]}`, 1, cacheTTL5m},
		{"one hour", `{"model":"m","messages":[{"role":"system","content":[{"type":"text","text":"s","cache_control":{"type":"ephemeral","ttl":"1h"}}]},{"role":"user","content":"hi"}]}`, 1, cacheTTL1h},
		{"mixed", `{"model":"m","messages":[{"role":"system","content":[{"type":"text","text":"s","cache_control":{"type":"ephemeral","ttl":"1h"}}]},{"role":"user","content":[{"type":"text","text":"u","cache_control":{"type":"ephemeral"}}]}]}`, 2, cacheTTLUnknown},
		{"non-string ttl is unknown", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"x","cache_control":{"type":"ephemeral","ttl":3600}}]}]}`, 1, cacheTTLUnknown},
		{"unknown marker ignored", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"x","cache_control":{"type":"persistent"}}]}]}`, 0, cacheTTLNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hints := cacheHintsForRequest(chatRequestFromJSON(t, tc.raw), nil, nil)
			if hints.Breakpoints != tc.breakpoints || hints.TTLSeconds != tc.ttl {
				t.Fatalf("hints = %+v, want breakpoints=%d ttl=%d", hints, tc.breakpoints, tc.ttl)
			}
		})
	}
}

func TestCacheHintsReadNativeMessagesAndTypedParts(t *testing.T) {
	anthropicReq := &types.AnthropicMessagesRequest{Messages: []types.AnthropicMessage{{
		Role:    "user",
		Content: []any{map[string]any{"type": "text", "text": "x", "cache_control": map[string]any{"type": "ephemeral", "ttl": "1h"}}},
	}}}
	if hints := cacheHintsForRequest(nil, anthropicReq, nil); hints.Breakpoints != 1 || hints.TTLSeconds != cacheTTL1h {
		t.Fatalf("native messages hints = %+v", hints)
	}
	// A native block-form system prompt is the most common breakpoint.
	systemOnly := &types.AnthropicMessagesRequest{
		SystemRaw: []any{map[string]any{"type": "text", "text": "s", "cache_control": map[string]any{"type": "ephemeral", "ttl": "1h"}}},
		Messages:  []types.AnthropicMessage{{Role: "user", Content: "hi"}},
	}
	if hints := cacheHintsForRequest(nil, systemOnly, nil); hints.Breakpoints != 1 || hints.TTLSeconds != cacheTTL1h {
		t.Fatalf("native system hints = %+v", hints)
	}
	systemOnly.Messages = []types.AnthropicMessage{{Role: "user", Content: []any{map[string]any{"type": "text", "text": "u", "cache_control": map[string]any{"type": "ephemeral"}}}}}
	if hints := cacheHintsForRequest(nil, systemOnly, nil); hints.Breakpoints != 2 || hints.TTLSeconds != cacheTTLUnknown {
		t.Fatalf("native system 1h + message 5m must be unknown: %+v", hints)
	}
	typed := &types.OpenAIChatRequest{Messages: []types.OpenAIChatMessage{{
		Role:    "user",
		Content: []types.ChatContentPart{{Type: "text", Text: "x", CacheControl: map[string]any{"type": "ephemeral"}}},
	}}}
	if hints := cacheHintsForRequest(typed, nil, nil); hints.Breakpoints != 1 || hints.TTLSeconds != cacheTTL5m {
		t.Fatalf("typed parts hints = %+v", hints)
	}
	hidden := cacheHintsForRequest(typed, nil, &trustedrouter.Authorization{HidePublicMetadata: true})
	if !hidden.HideRoute {
		t.Fatalf("hidden route not marked: %+v", hidden)
	}
}

func TestBuildCacheInfoStatus(t *testing.T) {
	cases := []struct {
		read, write int
		want        string
	}{
		{0, 0, "none"},
		{900, 0, "hit"},
		{900, 120, "hit_and_write"},
		{0, 1200, "write"},
		{-5, -1, "none"},
	}
	for _, tc := range cases {
		info := buildCacheInfo(tc.read, tc.write, cacheRequestHints{}, "google/gemini-4-neon", cacheInfoNow)
		if info["status"] != tc.want {
			t.Fatalf("read=%d write=%d status=%v want %s", tc.read, tc.write, info["status"], tc.want)
		}
	}
}

func TestBuildCacheInfoImplicitIsBestEffortWithoutExpiry(t *testing.T) {
	info := buildCacheInfo(90000, 0, cacheRequestHints{}, "google/gemini-4-neon", cacheInfoNow)
	if info["mode"] != "implicit" || info["best_effort"] != true {
		t.Fatalf("implicit info = %v", info)
	}
	if info["estimated_expires_at"] != nil || info["ttl_seconds"] != nil {
		t.Fatalf("implicit cache must not claim a lifetime: %v", info)
	}
	// Breakpoints sent to a model that does not honour them are still implicit.
	info = buildCacheInfo(90000, 0, cacheRequestHints{Breakpoints: 1, TTLSeconds: cacheTTL1h}, "openai/gpt-5.5", cacheInfoNow)
	if info["mode"] != "implicit" || info["estimated_expires_at"] != nil {
		t.Fatalf("non-Claude breakpoints info = %v", info)
	}
}

func TestBuildCacheInfoExplicitEstimatesExpiry(t *testing.T) {
	hints := cacheRequestHints{Breakpoints: 2, TTLSeconds: cacheTTL1h}
	info := buildCacheInfo(50000, 800, hints, "anthropic/claude-sonnet-4.6", cacheInfoNow)
	if info["mode"] != "explicit" || info["best_effort"] != false || info["ttl_seconds"] != cacheTTL1h || info["ttl_source"] != "request" {
		t.Fatalf("explicit info = %v", info)
	}
	if got := info["estimated_expires_at"]; got != "2026-12-05T16:00:00Z" {
		t.Fatalf("estimated_expires_at = %v", got)
	}
	info = buildCacheInfo(0, 4000, cacheRequestHints{Breakpoints: 1, TTLSeconds: cacheTTL5m}, "anthropic/claude-haiku-4.5", cacheInfoNow)
	if got := info["estimated_expires_at"]; got != "2026-12-05T15:05:00Z" {
		t.Fatalf("5m write estimated_expires_at = %v", got)
	}
}

func TestBuildCacheInfoExplicitWithoutCacheUseOrMixedTTLHasNoExpiry(t *testing.T) {
	info := buildCacheInfo(0, 0, cacheRequestHints{Breakpoints: 1, TTLSeconds: cacheTTL5m}, "anthropic/claude-haiku-4.5", cacheInfoNow)
	if info["estimated_expires_at"] != nil {
		t.Fatalf("no cache use must not refresh an expiry: %v", info)
	}
	info = buildCacheInfo(1000, 0, cacheRequestHints{Breakpoints: 2, TTLSeconds: cacheTTLUnknown}, "anthropic/claude-haiku-4.5", cacheInfoNow)
	if info["ttl_seconds"] != nil || info["estimated_expires_at"] != nil {
		t.Fatalf("mixed TTL must not pick one: %v", info)
	}
}

func TestBuildCacheInfoHiddenRouteRevealsOnlyCounts(t *testing.T) {
	info := buildCacheInfo(1000, 10, cacheRequestHints{Breakpoints: 1, TTLSeconds: cacheTTL5m, HideRoute: true}, "anthropic/claude-haiku-4.5", cacheInfoNow)
	for _, key := range []string{"mode", "best_effort", "ttl_seconds", "ttl_source", "estimated_expires_at"} {
		if _, ok := info[key]; ok {
			t.Fatalf("hidden route leaked %s: %v", key, info)
		}
	}
	if info["status"] != "hit_and_write" || info["cached_tokens"] != 1000 || info["cache_write_tokens"] != 10 {
		t.Fatalf("hidden route counts = %v", info)
	}
}

func TestAnnotateCacheInfoNeverCreatesUsage(t *testing.T) {
	annotateCacheInfo(nil, trustedrouter.Usage{CacheReadInputTokens: 5}, cacheRequestHints{}, cacheInfoNow)
	fields := map[string]any{}
	annotateCacheInfo(fields, trustedrouter.Usage{CacheReadInputTokens: 5, SelectedModel: "google/gemini-4-neon"}, cacheRequestHints{}, cacheInfoNow)
	if _, ok := fields["cache"].(map[string]any); !ok {
		t.Fatalf("usage.cache missing: %v", fields)
	}
}

func TestSettledResponseMetadataAddsUsageCache(t *testing.T) {
	billed := trustedrouter.Usage{CacheReadInputTokens: 900, CacheCreationInputTokens: 100, SelectedModel: "anthropic/claude-haiku-4.5"}
	result := adapter.StreamResult{Usage: &adapter.StreamUsage{CacheReadInputTokens: 900, CacheCreationInputTokens: 100}}
	body, err := annotateSettledResponseMetadata(
		[]byte(`{"choices":[],"usage":{"prompt_tokens":1100,"completion_tokens":3}}`),
		nil, &trustedrouter.SettleResult{CostMicrodollars: 9}, nil, nil, result, false,
		cacheRequestHints{Breakpoints: 1, TTLSeconds: cacheTTL5m}, billed,
	)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Usage struct {
			Cache map[string]any `json:"cache"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	cache := payload.Usage.Cache
	if cache["status"] != "hit_and_write" || cache["mode"] != "explicit" || cache["ttl_seconds"] != float64(cacheTTL5m) || cache["estimated_expires_at"] == nil {
		t.Fatalf("usage.cache = %v (body %s)", cache, body)
	}
}

func TestChatTerminalUsageAddsCacheOnlyToExistingUsage(t *testing.T) {
	usage := trustedrouter.Usage{InputTokens: 10, OutputTokens: 2, CacheReadInputTokens: 8, SelectedModel: "google/gemini-4-neon"}
	fields := map[string]any{}
	annotateChatTerminalUsage(adapter.StreamTerminal{UsageFields: fields}, &trustedrouter.SettleResult{CostMicrodollars: 1}, usage, cacheRequestHints{})
	cache, ok := fields["cache"].(map[string]any)
	if !ok || cache["status"] != "hit" || cache["mode"] != "implicit" {
		t.Fatalf("terminal usage cache = %v", fields)
	}
	// No usage object (usage opt-out): nothing is created.
	annotateChatTerminalUsage(adapter.StreamTerminal{}, &trustedrouter.SettleResult{CostMicrodollars: 1}, usage, cacheRequestHints{})
}
