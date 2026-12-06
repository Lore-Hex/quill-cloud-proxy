package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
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
		name           string
		raw            string
		hasBreakpoints bool
		ttl            int
	}{
		{"plain string content", `{"model":"m","messages":[{"role":"user","content":"hi"}]}`, false, cacheTTLNone},
		{"default ttl", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"x","cache_control":{"type":"ephemeral"}}]}]}`, true, cacheTTL5m},
		{"explicit 5m", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"x","cache_control":{"type":"ephemeral","ttl":"5m"}}]}]}`, true, cacheTTL5m},
		{"one hour", `{"model":"m","messages":[{"role":"system","content":[{"type":"text","text":"s","cache_control":{"type":"ephemeral","ttl":"1h"}}]},{"role":"user","content":"hi"}]}`, true, cacheTTL1h},
		{"mixed", `{"model":"m","messages":[{"role":"system","content":[{"type":"text","text":"s","cache_control":{"type":"ephemeral","ttl":"1h"}}]},{"role":"user","content":[{"type":"text","text":"u","cache_control":{"type":"ephemeral"}}]}]}`, true, cacheTTLUnknown},
		{"non-string ttl is unknown", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"x","cache_control":{"type":"ephemeral","ttl":3600}}]}]}`, true, cacheTTLUnknown},
		{"unknown marker ignored", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"x","cache_control":{"type":"persistent"}}]}]}`, false, cacheTTLNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hints := cacheHintsForRequest(chatRequestFromJSON(t, tc.raw), nil, nil, cacheInfoNow)
			if hints.HasBreakpoints != tc.hasBreakpoints || hints.TTLSeconds != tc.ttl {
				t.Fatalf("hints = %+v, want breakpoints=%t ttl=%d", hints, tc.hasBreakpoints, tc.ttl)
			}
		})
	}
}

func TestCacheHintsReadNativeMessagesAndTypedParts(t *testing.T) {
	anthropicReq := &types.AnthropicMessagesRequest{Messages: []types.AnthropicMessage{{
		Role:    "user",
		Content: []any{map[string]any{"type": "text", "text": "x", "cache_control": map[string]any{"type": "ephemeral", "ttl": "1h"}}},
	}}}
	if hints := cacheHintsForRequest(nil, anthropicReq, nil, cacheInfoNow); !hints.HasBreakpoints || hints.TTLSeconds != cacheTTL1h {
		t.Fatalf("native messages hints = %+v", hints)
	}
	// A native block-form system prompt is the most common breakpoint.
	systemOnly := &types.AnthropicMessagesRequest{
		SystemRaw: []any{map[string]any{"type": "text", "text": "s", "cache_control": map[string]any{"type": "ephemeral", "ttl": "1h"}}},
		Messages:  []types.AnthropicMessage{{Role: "user", Content: "hi"}},
	}
	if hints := cacheHintsForRequest(nil, systemOnly, nil, cacheInfoNow); !hints.HasBreakpoints || hints.TTLSeconds != cacheTTL1h {
		t.Fatalf("native system hints = %+v", hints)
	}
	systemOnly.Messages = []types.AnthropicMessage{{Role: "user", Content: []any{map[string]any{"type": "text", "text": "u", "cache_control": map[string]any{"type": "ephemeral"}}}}}
	if hints := cacheHintsForRequest(nil, systemOnly, nil, cacheInfoNow); !hints.HasBreakpoints || hints.TTLSeconds != cacheTTLUnknown {
		t.Fatalf("native system 1h + message 5m must be unknown: %+v", hints)
	}
	typed := &types.OpenAIChatRequest{Messages: []types.OpenAIChatMessage{{
		Role:    "user",
		Content: []types.ChatContentPart{{Type: "text", Text: "x", CacheControl: map[string]any{"type": "ephemeral"}}},
	}}}
	if hints := cacheHintsForRequest(typed, nil, nil, cacheInfoNow); !hints.HasBreakpoints || hints.TTLSeconds != cacheTTL5m || !hints.Started.Equal(cacheInfoNow) {
		t.Fatalf("typed parts hints = %+v", hints)
	}
}

// Anthropic promotes a marker on the last block of a tool_result's content or
// of a content-type document source to the parent block, so those count as
// breakpoints; a marker on an earlier nested block does not.
func TestCacheHintsReadNestedBreakpoints(t *testing.T) {
	marker := func(ttl string) map[string]any {
		if ttl == "" {
			return map[string]any{"type": "ephemeral"}
		}
		return map[string]any{"type": "ephemeral", "ttl": ttl}
	}
	text := func(control map[string]any) map[string]any {
		block := map[string]any{"type": "text", "text": "x"}
		if control != nil {
			block["cache_control"] = control
		}
		return block
	}
	toolResult := func(content any) map[string]any {
		return map[string]any{"type": "tool_result", "tool_use_id": "call_1", "content": content}
	}
	document := func(sourceType string, content []any) map[string]any {
		return map[string]any{"type": "document", "source": map[string]any{"type": sourceType, "content": content}}
	}
	oneHourSystem := []any{map[string]any{"type": "text", "text": "s", "cache_control": marker("1h")}}
	cases := []struct {
		name           string
		system         any
		content        any
		hasBreakpoints bool
		ttl            int
	}{
		{"tool_result last block", nil, []any{toolResult([]any{text(nil), text(marker(""))})}, true, cacheTTL5m},
		{"tool_result last block 1h", nil, []any{toolResult([]any{text(marker("1h"))})}, true, cacheTTL1h},
		{"tool_result earlier block", nil, []any{toolResult([]any{text(marker("1h")), text(nil)})}, false, cacheTTLNone},
		{"tool_result string content", nil, []any{toolResult("plain")}, false, cacheTTLNone},
		{"document source last block", nil, []any{document("content", []any{text(nil), text(marker("1h"))})}, true, cacheTTL1h},
		{"document source earlier block", nil, []any{document("content", []any{text(marker("")), text(nil)})}, false, cacheTTLNone},
		{"non-content document source", nil, []any{document("text", []any{text(marker(""))})}, false, cacheTTLNone},
		{"document inside tool_result", nil, []any{toolResult([]any{document("content", []any{text(marker(""))})})}, true, cacheTTL5m},
		// A one-hour system prefix with a five-minute nested write is mixed,
		// so no lifetime is guessed from the system prompt alone.
		{"1h system + nested 5m tool_result", oneHourSystem, []any{toolResult([]any{text(marker(""))})}, true, cacheTTLUnknown},
		{"1h system + nested 5m document", oneHourSystem, []any{document("content", []any{text(marker("5m"))})}, true, cacheTTLUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			native := &types.AnthropicMessagesRequest{SystemRaw: tc.system, Messages: []types.AnthropicMessage{{Role: "user", Content: tc.content}}}
			if hints := cacheHintsForRequest(nil, native, nil, cacheInfoNow); hints.HasBreakpoints != tc.hasBreakpoints || hints.TTLSeconds != tc.ttl {
				t.Fatalf("hints = %+v, want breakpoints=%t ttl=%d", hints, tc.hasBreakpoints, tc.ttl)
			}
		})
	}
	// The chat translation carries a tool message's typed parts verbatim as
	// tool_result content in []map[string]any blocks.
	translated := &types.AnthropicMessagesRequest{Messages: []types.AnthropicMessage{{Role: "user", Content: []map[string]any{{
		"type": "tool_result", "tool_use_id": "call_1",
		"content": []types.ChatContentPart{{Type: "text", Text: "a"}, {Type: "text", Text: "b", CacheControl: marker("1h")}},
	}}}}}
	if hints := cacheHintsForRequest(nil, translated, nil, cacheInfoNow); !hints.HasBreakpoints || hints.TTLSeconds != cacheTTL1h {
		t.Fatalf("translated tool_result hints = %+v", hints)
	}
	// A chat role:"tool" message is that tool_result's content, so the same
	// rule holds when the chat request is read next to its translation.
	for _, tc := range []struct {
		name           string
		parts          string
		hasBreakpoints bool
		ttl            int
	}{
		{"last part", `[{"type":"text","text":"a"},{"type":"text","text":"b","cache_control":{"type":"ephemeral","ttl":"1h"}}]`, true, cacheTTL1h},
		{"earlier part", `[{"type":"text","text":"a","cache_control":{"type":"ephemeral","ttl":"1h"}},{"type":"text","text":"b"}]`, false, cacheTTLNone},
		{"string content", `"plain"`, false, cacheTTLNone},
	} {
		t.Run("chat tool message "+tc.name, func(t *testing.T) {
			req := chatRequestFromJSON(t, `{"model":"m","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":`+tc.parts+`}]}`)
			anthropicReq, err := adapter.ToAnthropic(req, "anthropic/claude-sonnet-test")
			if err != nil {
				t.Fatal(err)
			}
			for name, hints := range map[string]cacheRequestHints{
				"chat alone":       cacheHintsForRequest(req, nil, nil, cacheInfoNow),
				"with translation": cacheHintsForRequest(req, anthropicReq, nil, cacheInfoNow),
			} {
				if hints.HasBreakpoints != tc.hasBreakpoints || hints.TTLSeconds != tc.ttl {
					t.Fatalf("%s: hints = %+v, want breakpoints=%t ttl=%d", name, hints, tc.hasBreakpoints, tc.ttl)
				}
			}
		})
	}
}

// The same rule that redacts route metadata (inference_location.go,
// chat_stream_usage.go) hides the cache detail: private-proxy models and
// custom models alike.
func TestCacheHintsHideServingModelFamily(t *testing.T) {
	for name, tc := range map[string]struct {
		auth *trustedrouter.Authorization
		hide bool
	}{
		"no authorization": {nil, false},
		"public route":     {&trustedrouter.Authorization{Model: "anthropic/claude-haiku-4.5"}, false},
		"private proxy":    {&trustedrouter.Authorization{Model: "anthropic/claude-haiku-4.5", HidePublicMetadata: true}, true},
		"custom model":     {&trustedrouter.Authorization{Model: "anthropic/claude-haiku-4.5", CustomModel: &trustedrouter.CustomModel{ID: "custom/legal-review"}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			if hints := cacheHintsForRequest(nil, nil, tc.auth, cacheInfoNow); hints.HideRoute != tc.hide {
				t.Fatalf("HideRoute = %t, want %t", hints.HideRoute, tc.hide)
			}
		})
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
		info := buildCacheInfo(trustedrouter.Usage{CacheReadInputTokens: tc.read, CacheCreationInputTokens: tc.write, SelectedModel: "google/gemini-4-neon"}, cacheRequestHints{})
		if info["status"] != tc.want {
			t.Fatalf("read=%d write=%d status=%v want %s", tc.read, tc.write, info["status"], tc.want)
		}
	}
}

func TestBuildCacheInfoImplicitIsBestEffortWithoutExpiry(t *testing.T) {
	info := buildCacheInfo(trustedrouter.Usage{CacheReadInputTokens: 90000, SelectedModel: "google/gemini-4-neon"}, cacheRequestHints{Started: cacheInfoNow})
	if info["mode"] != "implicit" || info["best_effort"] != true {
		t.Fatalf("implicit info = %v", info)
	}
	if info["estimated_expires_at"] != nil || info["ttl_seconds"] != nil {
		t.Fatalf("implicit cache must not claim a lifetime: %v", info)
	}
	// Breakpoints sent to a model that does not honour them are still implicit.
	info = buildCacheInfo(trustedrouter.Usage{CacheReadInputTokens: 90000, SelectedModel: "openai/gpt-5.5"}, cacheRequestHints{HasBreakpoints: true, TTLSeconds: cacheTTL1h, Started: cacheInfoNow})
	if info["mode"] != "implicit" || info["estimated_expires_at"] != nil {
		t.Fatalf("non-Claude breakpoints info = %v", info)
	}
}

// The expiry is anchored at the request's start, never at the terminal.
func TestBuildCacheInfoExplicitEstimatesExpiryFromRequestStart(t *testing.T) {
	hints := cacheRequestHints{HasBreakpoints: true, TTLSeconds: cacheTTL1h, Started: cacheInfoNow}
	info := buildCacheInfo(trustedrouter.Usage{CacheReadInputTokens: 50000, CacheCreationInputTokens: 800, SelectedModel: "anthropic/claude-sonnet-4.6"}, hints)
	if info["mode"] != "explicit" || info["best_effort"] != false || info["ttl_seconds"] != cacheTTL1h || info["ttl_source"] != "request" {
		t.Fatalf("explicit info = %v", info)
	}
	if got := info["estimated_expires_at"]; got != "2026-12-05T16:00:00Z" {
		t.Fatalf("estimated_expires_at = %v", got)
	}
	info = buildCacheInfo(trustedrouter.Usage{CacheCreationInputTokens: 4000, SelectedModel: "anthropic/claude-haiku-4.5"}, cacheRequestHints{HasBreakpoints: true, TTLSeconds: cacheTTL5m, Started: cacheInfoNow.In(time.FixedZone("PST", -8*3600))})
	if got := info["estimated_expires_at"]; got != "2026-12-05T15:05:00Z" {
		t.Fatalf("5m write estimated_expires_at = %v", got)
	}
	// Without a start time there is nothing to anchor to: no estimate.
	info = buildCacheInfo(trustedrouter.Usage{CacheCreationInputTokens: 4000, SelectedModel: "anthropic/claude-haiku-4.5"}, cacheRequestHints{HasBreakpoints: true, TTLSeconds: cacheTTL5m})
	if info["ttl_seconds"] != cacheTTL5m || info["estimated_expires_at"] != nil {
		t.Fatalf("unanchored info = %v", info)
	}
}

func TestBuildCacheInfoExplicitWithoutCacheUseOrMixedTTLHasNoExpiry(t *testing.T) {
	info := buildCacheInfo(trustedrouter.Usage{SelectedModel: "anthropic/claude-haiku-4.5"}, cacheRequestHints{HasBreakpoints: true, TTLSeconds: cacheTTL5m, Started: cacheInfoNow})
	if info["estimated_expires_at"] != nil {
		t.Fatalf("no cache use must not refresh an expiry: %v", info)
	}
	info = buildCacheInfo(trustedrouter.Usage{CacheReadInputTokens: 1000, SelectedModel: "anthropic/claude-haiku-4.5"}, cacheRequestHints{HasBreakpoints: true, TTLSeconds: cacheTTLUnknown, Started: cacheInfoNow})
	if info["ttl_seconds"] != nil || info["estimated_expires_at"] != nil {
		t.Fatalf("mixed TTL must not pick one: %v", info)
	}
	if _, ok := info["ttl_source"]; ok {
		t.Fatalf("no TTL must not name a source: %v", info)
	}
}

// On a write the provider's one-hour count outranks the request's TTL. A zero
// count is indistinguishable from an unreported split, so the request stands.
func TestBuildCacheInfoPrefersProviderReportedWriteTTL(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		read, write, oneHour int
		requestTTL           int
		wantTTL              any
		wantSource           any
		wantExpiry           any
	}{
		{"all writes one hour over a 5m request", 0, 2000, 2000, cacheTTL5m, cacheTTL1h, "provider", "2026-12-05T16:00:00Z"},
		{"all writes one hour over mixed breakpoints", 900, 2000, 2000, cacheTTLUnknown, cacheTTL1h, "provider", "2026-12-05T16:00:00Z"},
		{"count above the writes is bounded", 0, 2000, 9000, cacheTTL5m, cacheTTL1h, "provider", "2026-12-05T16:00:00Z"},
		{"provider reports a mix", 0, 2000, 800, cacheTTL1h, nil, nil, nil},
		{"no one-hour count keeps the request", 0, 2000, 0, cacheTTL1h, cacheTTL1h, "request", "2026-12-05T16:00:00Z"},
		{"a read-only hit states no lifetime", 900, 0, 0, cacheTTL5m, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := buildCacheInfo(
				trustedrouter.Usage{CacheReadInputTokens: tc.read, CacheCreationInputTokens: tc.write, CacheCreation1hInputTokens: tc.oneHour, SelectedModel: "anthropic/claude-sonnet-4.6"},
				cacheRequestHints{HasBreakpoints: true, TTLSeconds: tc.requestTTL, Started: cacheInfoNow},
			)
			if info["ttl_seconds"] != tc.wantTTL || info["ttl_source"] != tc.wantSource || info["estimated_expires_at"] != tc.wantExpiry {
				t.Fatalf("info = %v, want ttl=%v source=%v expiry=%v", info, tc.wantTTL, tc.wantSource, tc.wantExpiry)
			}
		})
	}
}

// A read refreshes an existing entry for the lifetime it was written with,
// which the reading request does not reveal: a 5-minute entry read by a
// request that now says ttl "1h" still lives 5 minutes. A read-only hit
// therefore states no lifetime and no expiry, whatever the request's TTL; a
// request that also wrote states the lifetime of what it wrote.
func TestBuildCacheInfoReadOnlyHitStatesNoLifetime(t *testing.T) {
	for _, requestTTL := range []int{cacheTTL5m, cacheTTL1h} {
		info := buildCacheInfo(trustedrouter.Usage{CacheReadInputTokens: 6000, SelectedModel: "anthropic/claude-sonnet-4.6"}, cacheRequestHints{HasBreakpoints: true, TTLSeconds: requestTTL, Started: cacheInfoNow})
		want := map[string]any{"status": "hit", "cached_tokens": 6000, "cache_write_tokens": 0, "mode": "explicit", "best_effort": false, "ttl_seconds": nil, "estimated_expires_at": nil}
		if !reflect.DeepEqual(info, want) {
			t.Fatalf("request ttl %d: read-only hit info = %v, want %v", requestTTL, info, want)
		}
	}
	info := buildCacheInfo(trustedrouter.Usage{CacheReadInputTokens: 6000, CacheCreationInputTokens: 300, SelectedModel: "anthropic/claude-sonnet-4.6"}, cacheRequestHints{HasBreakpoints: true, TTLSeconds: cacheTTL1h, Started: cacheInfoNow})
	if info["status"] != "hit_and_write" || info["ttl_seconds"] != cacheTTL1h || info["estimated_expires_at"] != "2026-12-05T16:00:00Z" {
		t.Fatalf("hit_and_write info = %v", info)
	}
	// No cache use states no lifetime either.
	info = buildCacheInfo(trustedrouter.Usage{SelectedModel: "anthropic/claude-sonnet-4.6"}, cacheRequestHints{HasBreakpoints: true, TTLSeconds: cacheTTL1h, Started: cacheInfoNow})
	if info["status"] != "none" || info["ttl_seconds"] != nil || info["estimated_expires_at"] != nil {
		t.Fatalf("no cache use info = %v", info)
	}
	if _, ok := info["ttl_source"]; ok {
		t.Fatalf("no lifetime must not name a source: %v", info)
	}
}

// Only Anthropic-shaped backends report cache writes, so a hidden route folds
// writes away: status is hit or none, and no write count or lifetime is shown.
func TestBuildCacheInfoHiddenRouteRevealsOnlyReads(t *testing.T) {
	for _, auth := range []*trustedrouter.Authorization{
		{HidePublicMetadata: true},
		{CustomModel: &trustedrouter.CustomModel{ID: "custom/legal-review"}},
	} {
		hints := cacheHintsForRequest(chatRequestFromJSON(t, `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"x","cache_control":{"type":"ephemeral","ttl":"1h"}}]}]}`), nil, auth, cacheInfoNow)
		for _, tc := range []struct {
			read, write int
			want        map[string]any
		}{
			{1000, 10, map[string]any{"status": "hit", "cached_tokens": 1000}},
			{1000, 0, map[string]any{"status": "hit", "cached_tokens": 1000}},
			{0, 1200, map[string]any{"status": "none", "cached_tokens": 0}},
			{0, 0, map[string]any{"status": "none", "cached_tokens": 0}},
		} {
			info := buildCacheInfo(trustedrouter.Usage{CacheReadInputTokens: tc.read, CacheCreationInputTokens: tc.write, CacheCreation1hInputTokens: tc.write, SelectedModel: "anthropic/claude-haiku-4.5"}, hints)
			if !reflect.DeepEqual(info, tc.want) {
				t.Fatalf("hidden route read=%d write=%d info = %v, want %v", tc.read, tc.write, info, tc.want)
			}
		}
	}
}

func TestAnnotateCacheInfoNeverCreatesUsage(t *testing.T) {
	annotateCacheInfo(nil, trustedrouter.Usage{CacheReadInputTokens: 5}, cacheRequestHints{})
	fields := map[string]any{}
	annotateCacheInfo(fields, trustedrouter.Usage{CacheReadInputTokens: 5, SelectedModel: "google/gemini-4-neon"}, cacheRequestHints{})
	if _, ok := fields["cache"].(map[string]any); !ok {
		t.Fatalf("usage.cache missing: %v", fields)
	}
	body := []byte(`{"id":"msg_1","content":[]}`)
	got, err := annotateJSONCacheInfo(body, trustedrouter.Usage{CacheReadInputTokens: 5}, cacheRequestHints{})
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("a body without usage changed: %s (err %v)", got, err)
	}
}

func TestSettledResponseMetadataAddsUsageCache(t *testing.T) {
	billed := trustedrouter.Usage{CacheReadInputTokens: 900, CacheCreationInputTokens: 100, SelectedModel: "anthropic/claude-haiku-4.5"}
	result := adapter.StreamResult{Usage: &adapter.StreamUsage{CacheReadInputTokens: 900, CacheCreationInputTokens: 100}}
	annotate := func(t *testing.T, body string, hints cacheRequestHints) map[string]any {
		t.Helper()
		out, err := annotateSettledResponseMetadata([]byte(body), nil, &trustedrouter.SettleResult{CostMicrodollars: 9}, nil, nil, result, false, hints, billed)
		if err != nil {
			t.Fatal(err)
		}
		var payload struct {
			Usage map[string]any `json:"usage"`
		}
		if err := json.Unmarshal(out, &payload); err != nil {
			t.Fatal(err)
		}
		return payload.Usage
	}
	chat := `{"object":"chat.completion","choices":[],"usage":{"prompt_tokens":1100,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":900}}}`
	usage := annotate(t, chat, cacheRequestHints{HasBreakpoints: true, TTLSeconds: cacheTTL5m, Started: cacheInfoNow})
	cache, _ := usage["cache"].(map[string]any)
	if cache["status"] != "hit_and_write" || cache["mode"] != "explicit" || cache["ttl_seconds"] != float64(cacheTTL5m) || cache["estimated_expires_at"] != "2026-12-05T15:05:00Z" {
		t.Fatalf("usage.cache = %v", cache)
	}
	if details, _ := usage["prompt_tokens_details"].(map[string]any); details["cache_write_tokens"] != float64(100) || details["cached_tokens"] != float64(900) {
		t.Fatalf("chat prompt_tokens_details = %v", usage["prompt_tokens_details"])
	}
	// A hidden route: reads only, and no cache_write_tokens anywhere.
	usage = annotate(t, chat, cacheRequestHints{HasBreakpoints: true, TTLSeconds: cacheTTL5m, Started: cacheInfoNow, HideRoute: true})
	if cache, _ := usage["cache"].(map[string]any); !reflect.DeepEqual(cache, map[string]any{"status": "hit", "cached_tokens": float64(900)}) {
		t.Fatalf("hidden usage.cache = %v", cache)
	}
	if details, _ := usage["prompt_tokens_details"].(map[string]any); !reflect.DeepEqual(details, map[string]any{"cached_tokens": float64(900)}) {
		t.Fatalf("hidden prompt_tokens_details = %v", usage["prompt_tokens_details"])
	}
	// The Responses shape has no prompt_tokens_details to extend.
	usage = annotate(t, `{"object":"response","output":[],"usage":{"input_tokens":1100,"output_tokens":3}}`, cacheRequestHints{Started: cacheInfoNow})
	if _, ok := usage["prompt_tokens_details"]; ok {
		t.Fatalf("responses usage gained prompt_tokens_details: %v", usage)
	}
	if _, ok := usage["cache"].(map[string]any); !ok {
		t.Fatalf("responses usage.cache missing: %v", usage)
	}
}

// A hidden authorization always hides, whatever hints the caller passed:
// zero-value hints, or hints built without the authorization, must not put
// cache writes, a mode or a lifetime back into the reply.
func TestSettledResponseMetadataHiddenAuthorizationOverridesHints(t *testing.T) {
	billed := trustedrouter.Usage{CacheReadInputTokens: 900, CacheCreationInputTokens: 100, CacheCreation1hInputTokens: 100, SelectedModel: "anthropic/claude-haiku-4.5"}
	result := adapter.StreamResult{Usage: &adapter.StreamUsage{CacheReadInputTokens: 900, CacheCreationInputTokens: 100, CacheCreation1hInputTokens: 100}}
	bodies := map[string]string{
		"chat":      `{"object":"chat.completion","choices":[],"usage":{"prompt_tokens":1100,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":900}}}`,
		"responses": `{"object":"response","output":[],"usage":{"input_tokens":1100,"output_tokens":3}}`,
	}
	auths := map[string]*trustedrouter.Authorization{
		"private proxy": {Model: "anthropic/claude-haiku-4.5", HidePublicMetadata: true},
		"custom model":  {Model: "anthropic/claude-haiku-4.5", CustomModel: &trustedrouter.CustomModel{ID: "custom/legal-review"}},
	}
	hints := map[string]cacheRequestHints{
		"zero value":       {},
		"built without it": {HasBreakpoints: true, TTLSeconds: cacheTTL1h, Started: cacheInfoNow},
	}
	for shape, body := range bodies {
		for authName, auth := range auths {
			for hintName, hint := range hints {
				t.Run(shape+"/"+authName+"/"+hintName, func(t *testing.T) {
					out, err := annotateSettledResponseMetadata([]byte(body), auth, &trustedrouter.SettleResult{CostMicrodollars: 9}, nil, nil, result, false, hint, billed)
					if err != nil {
						t.Fatal(err)
					}
					for _, leak := range []string{"cache_write", "cache_creation", "ttl_seconds", "estimated_expires_at", `"mode"`, "best_effort"} {
						if bytes.Contains(out, []byte(leak)) {
							t.Fatalf("hidden reply carries %s: %s", leak, out)
						}
					}
					var payload struct {
						Usage map[string]any `json:"usage"`
					}
					if err := json.Unmarshal(out, &payload); err != nil {
						t.Fatal(err)
					}
					if cache, _ := payload.Usage["cache"].(map[string]any); !reflect.DeepEqual(cache, map[string]any{"status": "hit", "cached_tokens": float64(900)}) {
						t.Fatalf("hidden usage.cache = %v", cache)
					}
				})
			}
		}
	}
}

// usage.cache rides on the usage chunk, so the client's usage opt-out (the
// adapter's emitUsageChunk) drops it with the chunk: annotating the terminal's
// fields never creates a frame. The display hook needs no settlement.
func TestChatTerminalUsageCacheFollowsUsageOptOut(t *testing.T) {
	stream := `event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":10,"output_tokens":2,"cache_read_input_tokens":8}}

event: message_stop
data: {"type":"message_stop"}

`
	for _, includeUsage := range []bool{true, false} {
		t.Run(fmt.Sprintf("include_usage=%t", includeUsage), func(t *testing.T) {
			annotated := false
			control := withCacheInfo(&adapter.StreamControl{BeforeTerminal: func(terminal adapter.StreamTerminal) error {
				err := terminal.Emit()
				_, annotated = terminal.UsageFields["cache"]
				return err
			}}, "chat.completions", cacheRequestHints{}, func() string { return "google/gemini-4-neon" })
			var out bytes.Buffer
			if _, err := adapter.TransformStreamCaptureControlled(strings.NewReader(stream), &out, "id1", "model1", includeUsage, nil, nil, control); err != nil {
				t.Fatal(err)
			}
			if !annotated {
				t.Fatal("terminal usage fields were not annotated")
			}
			var cache map[string]any
			usageChunks := 0
			for _, line := range strings.Split(out.String(), "\n") {
				if !strings.HasPrefix(line, "data: {") {
					continue
				}
				var chunk struct {
					Usage map[string]any `json:"usage"`
				}
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &chunk); err != nil {
					t.Fatal(err)
				}
				if chunk.Usage != nil {
					usageChunks++
					cache, _ = chunk.Usage["cache"].(map[string]any)
				}
			}
			if !includeUsage {
				if usageChunks != 0 || strings.Contains(out.String(), `"cache":`) {
					t.Fatalf("opted-out stream carries usage: %s", out.String())
				}
				return
			}
			if usageChunks != 1 || cache["status"] != "hit" || cache["mode"] != "implicit" || cache["cached_tokens"] != float64(8) {
				t.Fatalf("usage chunks = %d, cache = %v: %s", usageChunks, cache, out.String())
			}
		})
	}
}

// A native Messages terminal hands the hook the message_delta's own usage
// object. When the provider reported usage on message_start only and nothing
// else annotated the terminal, usage.cache must not create a usage object the
// message_delta never had; once a settlement hook has added fields, it joins
// them.
func TestMessagesTerminalUsageCacheCreatesNoUsageObject(t *testing.T) {
	const stream = `event: message_start
data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[],"model":"claude","stop_reason":null,"usage":{"input_tokens":14,"cache_read_input_tokens":6081,"output_tokens":1}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}%s}

event: message_stop
data: {"type":"message_stop"}

`
	settled := func(terminal adapter.StreamTerminal) error {
		terminal.UsageFields["cost_microdollars"] = 7
		return terminal.Emit()
	}
	for _, tc := range []struct {
		name      string
		usage     string
		before    func(adapter.StreamTerminal) error
		wantUsage bool
	}{
		{"no usage, no settlement", "", nil, false},
		{"no usage, settled", "", settled, true},
		{"provider usage", `,"usage":{"output_tokens":6}`, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			hook := messagesCacheInfoTerminalHook(tc.before, cacheRequestHints{}, func() string { return "anthropic/claude-sonnet-test" })
			result, err := adapter.RelayAnthropicStreamWithOptions(strings.NewReader(fmt.Sprintf(stream, tc.usage)), &out, "msg_x", "m", adapter.AnthropicRelayOptions{BeforeTerminal: hook})
			if err != nil {
				t.Fatal(err)
			}
			if result.Usage == nil || result.Usage.CacheReadInputTokens != 6081 {
				t.Fatalf("settlement usage = %+v", result.Usage)
			}
			var delta map[string]any
			for _, line := range strings.Split(out.String(), "\n") {
				if strings.HasPrefix(line, "data: ") && strings.Contains(line, `"message_delta"`) {
					if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &delta); err != nil {
						t.Fatal(err)
					}
				}
			}
			usage, present := delta["usage"].(map[string]any)
			if present != tc.wantUsage {
				t.Fatalf("message_delta usage present = %t, want %t: %v", present, tc.wantUsage, delta)
			}
			if cache, _ := usage["cache"].(map[string]any); tc.wantUsage && (cache["status"] != "hit" || cache["cached_tokens"] != float64(6081)) {
				t.Fatalf("usage.cache = %v: %v", cache, delta)
			}
		})
	}
}

// cacheInfoLLM replies with an internal Anthropic-format stream. With
// explicit set it is a native Anthropic relay that read 6081 cached tokens
// and wrote 2000; otherwise it is the OpenAI/Gemini translators' shape, a
// cache-inclusive message_delta that read 1024 and never reports writes.
// delay holds the terminal back so the terminal's clock differs from the
// request's start. noUsage replies with no usage at all.
type cacheInfoLLM struct {
	explicit bool
	noUsage  bool
	delay    time.Duration
	mu       sync.Mutex
	invoked  time.Time
}

func (f *cacheInfoLLM) InvokeStreaming(_ context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	f.mu.Lock()
	f.invoked = time.Now()
	f.mu.Unlock()
	start, usage := "", `,"usage":{"input_tokens":1200,"output_tokens":6,"cache_read_input_tokens":1024}`
	if f.explicit {
		start = `event: message_start
data: {"type":"message_start","message":{"id":"msg_cache","type":"message","role":"assistant","content":[],"model":"claude","stop_reason":null,"usage":{"input_tokens":14,"cache_creation_input_tokens":2000,"cache_read_input_tokens":6081,"output_tokens":1}}}

`
		usage = `,"usage":{"input_tokens":14,"cache_creation_input_tokens":2000,"cache_read_input_tokens":6081,"output_tokens":6}`
	}
	if f.noUsage {
		start, usage = "", ""
	}
	if _, err := fmt.Fprintf(out, `%sevent: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}

`, start); err != nil {
		return err
	}
	time.Sleep(f.delay)
	_, err := fmt.Fprintf(out, `event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null}%s}

event: message_stop
data: {"type":"message_stop"}

`, usage)
	return err
}

func (f *cacheInfoLLM) invokedAt() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.invoked
}

// The redaction rule, the request-start anchor and the usage opt-out hold
// end to end on every route that reports usage.cache: chat completions,
// Responses and native Messages, as JSON, as a stream, and as a Stage D
// stream. Private-proxy and custom-model routes show cache reads only.
func TestUsageCacheEndToEnd(t *testing.T) {
	t.Setenv("QUILL_TERMINATE_AT_CAP", "off")
	originalQueue := settlementRetries
	t.Cleanup(func() { settlementRetries = originalQueue })
	const breakpoint = `[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]`
	for _, provider := range []string{"anthropic", "openai", "google-vertex"} {
		for _, route := range []string{"chat.completions", "responses", "messages"} {
			for _, mode := range []string{"json", "stream", "stream-stage-d", "stream-no-usage"} {
				for _, access := range []string{"public", "private-proxy", "custom-model"} {
					if (route == "messages" && mode == "stream-stage-d") || (route != "chat.completions" && mode == "stream-no-usage") {
						continue
					}
					if provider != "anthropic" && (route != "chat.completions" || access != "public") {
						continue
					}
					// serveMessages authorizes for itself, and authorization refuses a
					// custom model (410, retired) before any reply is written.
					if route == "messages" && access == "custom-model" {
						continue
					}
					t.Run(fmt.Sprintf("%s/%s/%s/%s", provider, route, mode, access), func(t *testing.T) {
						stream, stageD := mode != "json", mode == "stream-stage-d"
						t.Setenv("QUILL_USAGE_HEARTBEAT", map[bool]string{true: "on", false: "off"}[stageD])
						settlementRetries = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 100)}
						model := map[string]string{"anthropic": "anthropic/claude-sonnet-test", "openai": "openai/gpt-test", "google-vertex": "google/gemini-test"}[provider]
						auth := costReportingAuthorization()
						auth.AuthorizationID, auth.Model, auth.Provider, auth.CapMicro = "cache-info-auth", model, provider, 1_000_000
						switch access {
						case "private-proxy":
							auth.HidePublicMetadata, auth.ResponseModel = true, "private/proxy-model"
						case "custom-model":
							auth.CustomModel, auth.RequestedModel = &trustedrouter.CustomModel{ID: "custom/legal-review"}, "custom/legal-review"
						}
						var heartbeats atomic.Int32
						var settleBodies [][]byte
						gateway := trustedrouter.New("http://127.0.0.1:18080", "test", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
							body := ""
							switch r.URL.Path {
							case "/internal/gateway/authorize":
								encoded, _ := json.Marshal(map[string]any{"data": auth})
								body = string(encoded)
							case trustedrouter.HeartbeatPath:
								heartbeats.Add(1)
								body = string(enclaveStageDFixture(t, "heartbeat_response_accepted.json"))
							case "/internal/gateway/settle":
								raw, _ := io.ReadAll(r.Body)
								settleBodies = append(settleBodies, raw)
								body = `{"data":{"cost_microdollars":3147,"disposition":"finalized"}}`
							default:
								t.Errorf("unexpected path %s", r.URL.Path)
								return &http.Response{StatusCode: 500, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
							}
							return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
						})})
						if stageD {
							signer, err := receipt.NewSigner()
							if err != nil {
								t.Fatal(err)
							}
							gateway.ConfigureStageDBoot(signer)
						}
						llmClient := &cacheInfoLLM{explicit: provider == "anthropic"}
						if route == "messages" && access == "public" {
							llmClient.delay = 1100 * time.Millisecond
						}
						req := chatRequestFromJSON(t, fmt.Sprintf(`{"model":%q,"stream":%t,"stream_options":{"include_usage":%t},"messages":[{"role":"user","content":%s}]}`, model, stream, mode != "stream-no-usage", breakpoint))
						options := []llm.InvokeOptions{{Model: model, Provider: provider, EndpointID: "served"}}
						started := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
						var out bytes.Buffer
						callStart := time.Now()
						switch {
						case route == "messages":
							body := []byte(fmt.Sprintf(`{"model":%q,"max_tokens":32,"stream":%t,"system":%s,"messages":[{"role":"user","content":"hi"}]}`, model, stream, breakpoint))
							serveMessages(context.Background(), &out, llmClient, body, gateway, nil, "test-key", "", "cache-info", requestAttributionHeaders{})
						case stream:
							serveStreaming(context.Background(), &out, llmClient, req, &types.AnthropicMessagesRequest{}, options, gateway, auth, nil, started, nil, route, "cache-info", model)
						case route == "responses":
							serveResponsesNonStreaming(context.Background(), &out, llmClient, req, &types.AnthropicMessagesRequest{}, options, gateway, auth, nil, started, nil, "cache-info", model)
						default:
							serveChatNonStreaming(context.Background(), &out, llmClient, req, &types.AnthropicMessagesRequest{}, options, gateway, auth, nil, started, nil, "cache-info", model)
						}
						if stageD != (heartbeats.Load() > 0) {
							t.Fatalf("stage D = %t but %d heartbeats", stageD, heartbeats.Load())
						}
						// Redaction is display-only: settlement receives the writes on
						// every route.
						if provider == "anthropic" && (len(settleBodies) != 1 || !bytes.Contains(settleBodies[0], []byte(`"cache_creation_input_tokens":2000`))) {
							t.Fatalf("settlement lost the cache writes: %q", settleBodies)
						}
						response, err := http.ReadResponse(bufio.NewReader(&out), nil)
						if err != nil {
							t.Fatal(err)
						}
						body, err := io.ReadAll(response.Body)
						response.Body.Close()
						if err != nil || response.StatusCode != 200 {
							t.Fatalf("status = %d, err = %v: %s", response.StatusCode, err, body)
						}
						if mode == "stream-no-usage" {
							if bytes.Contains(body, []byte(`"usage"`)) || bytes.Contains(body, []byte(`"cache":`)) || bytes.Contains(body, []byte("cache_write_tokens")) {
								t.Fatalf("usage opt-out leaked usage: %s", body)
							}
							return
						}
						usage := oneHourFinalUsage(t, body, route, stream)
						cache, _ := usage["cache"].(map[string]any)
						details, hasDetails := usage["prompt_tokens_details"].(map[string]any)
						if access != "public" {
							if !reflect.DeepEqual(cache, map[string]any{"status": "hit", "cached_tokens": float64(6081)}) {
								t.Fatalf("hidden usage.cache = %v: %s", cache, body)
							}
							for _, leak := range []string{"cache_write_tokens", "cache_creation_input_tokens", "cache_creation", "estimated_expires_at", "ttl_seconds", "best_effort"} {
								if bytes.Contains(body, []byte(leak)) {
									t.Fatalf("hidden route leaked %s: %s", leak, body)
								}
							}
							if route == "chat.completions" && !reflect.DeepEqual(details, map[string]any{"cached_tokens": float64(6081)}) {
								t.Fatalf("hidden prompt_tokens_details = %v", details)
							}
							return
						}
						if provider != "anthropic" {
							want := map[string]any{"status": "hit", "cached_tokens": float64(1024), "cache_write_tokens": float64(0), "mode": "implicit", "best_effort": true, "ttl_seconds": nil, "estimated_expires_at": nil}
							if !reflect.DeepEqual(cache, want) {
								t.Fatalf("implicit usage.cache = %v, want %v", cache, want)
							}
							if !reflect.DeepEqual(details, map[string]any{"cached_tokens": float64(1024)}) {
								t.Fatalf("implicit hit prompt_tokens_details = %v: %s", details, body)
							}
							return
						}
						for key, want := range map[string]any{"status": "hit_and_write", "cached_tokens": float64(6081), "cache_write_tokens": float64(2000), "mode": "explicit", "best_effort": false, "ttl_seconds": float64(cacheTTL1h), "ttl_source": "request"} {
							if cache[key] != want {
								t.Fatalf("usage.cache[%s] = %v, want %v: %v", key, cache[key], want, cache)
							}
						}
						expires, _ := cache["estimated_expires_at"].(string)
						if route == "messages" {
							// serveMessages takes its own start time: the estimate lies between
							// the call and the provider's invocation, before the delayed terminal.
							got, err := time.Parse(time.RFC3339, expires)
							low, high := callStart.Truncate(time.Second).Add(time.Hour), llmClient.invokedAt().Add(time.Hour)
							if err != nil || got.Before(low) || got.After(high) {
								t.Fatalf("estimated_expires_at = %q, want within [%s, %s]", expires, low, high)
							}
						} else if want := started.Add(time.Hour).UTC().Format(time.RFC3339); expires != want {
							t.Fatalf("estimated_expires_at = %q, want %q (request start + 1h)", expires, want)
						}
						switch route {
						case "chat.completions":
							if !reflect.DeepEqual(details, map[string]any{"cached_tokens": float64(6081), "cache_write_tokens": float64(2000)}) {
								t.Fatalf("prompt_tokens_details = %v", details)
							}
						default:
							if hasDetails {
								t.Fatalf("%s usage gained prompt_tokens_details: %v", route, details)
							}
						}
					})
				}
			}
		}
	}
}

// sseEvents decodes an HTTP response and returns its SSE data payloads.
func sseEvents(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("status = %d, err = %v: %s", response.StatusCode, err, body)
	}
	var events []map[string]any
	for _, line := range strings.Split(string(body), "\n") {
		if !strings.HasPrefix(line, "data: {") {
			continue
		}
		var event map[string]any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	return events
}

// usage.cache is display-only, so a stream with no gateway (device-key
// authentication, no settlement hook) reports it too. It annotates only usage
// the stream already carries: no new frame, and no usage object where the
// provider reported none. Its expiry counts from the request's ingress time.
func TestUsageCacheWithoutGateway(t *testing.T) {
	const breakpoint = `[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]`
	const model = "anthropic/claude-sonnet-test"
	for _, route := range []string{"chat.completions", "responses", "messages"} {
		for _, reported := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/usage_reported=%t", route, reported), func(t *testing.T) {
				llmClient := &cacheInfoLLM{explicit: reported, noUsage: !reported}
				ingress := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
				ctx := withCacheIngress(context.Background(), ingress)
				var out bytes.Buffer
				if route == "messages" {
					body := fmt.Sprintf(`{"model":%q,"max_tokens":32,"stream":true,"system":%s,"messages":[{"role":"user","content":"hi"}]}`, model, breakpoint)
					serveMessages(ctx, &out, llmClient, []byte(body), nil, nil, "device-key", "", "cache-info", requestAttributionHeaders{})
				} else {
					req := chatRequestFromJSON(t, fmt.Sprintf(`{"model":%q,"stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":%s}]}`, model, breakpoint))
					serveStreaming(ctx, &out, llmClient, req, &types.AnthropicMessagesRequest{}, nil, nil, nil, nil, time.Now(), nil, route, "cache-info", model)
				}
				var usages []map[string]any
				terminals := 0
				for _, event := range sseEvents(t, out.Bytes()) {
					switch route {
					case "chat.completions":
						if usage, ok := event["usage"].(map[string]any); ok {
							usages = append(usages, usage)
						}
					case "responses":
						if event["type"] == "response.completed" {
							terminals++
							response, _ := event["response"].(map[string]any)
							if usage, ok := response["usage"].(map[string]any); ok {
								usages = append(usages, usage)
							}
						}
					case "messages":
						if event["type"] == "message_delta" {
							terminals++
							if usage, ok := event["usage"].(map[string]any); ok {
								usages = append(usages, usage)
							}
						}
					}
				}
				if route != "chat.completions" && terminals != 1 {
					t.Fatalf("%d terminal events: %s", terminals, out.String())
				}
				if !reported {
					// Chat and Messages carried no usage, and still carry none.
					// Responses always reports usage, so it says nothing was read.
					if route != "responses" {
						if len(usages) != 0 || strings.Contains(out.String(), `"cache":`) {
							t.Fatalf("a stream without provider usage gained usage: %s", out.String())
						}
						return
					}
					if len(usages) != 1 {
						t.Fatalf("usage objects = %d: %s", len(usages), out.String())
					}
					if cache, _ := usages[0]["cache"].(map[string]any); cache["status"] != "none" || cache["estimated_expires_at"] != nil {
						t.Fatalf("usage.cache = %v", cache)
					}
					return
				}
				if len(usages) != 1 {
					t.Fatalf("usage objects = %d: %s", len(usages), out.String())
				}
				want := map[string]any{
					"status": "hit_and_write", "cached_tokens": float64(6081), "cache_write_tokens": float64(2000),
					"mode": "explicit", "best_effort": false, "ttl_seconds": float64(cacheTTL1h), "ttl_source": "request",
					"estimated_expires_at": ingress.Add(time.Hour).UTC().Format(time.RFC3339),
				}
				if cache, _ := usages[0]["cache"].(map[string]any); !reflect.DeepEqual(cache, want) {
					t.Fatalf("usage.cache = %v, want %v", cache, want)
				}
				if route == "chat.completions" {
					if details, _ := usages[0]["prompt_tokens_details"].(map[string]any); details["cache_write_tokens"] != float64(2000) {
						t.Fatalf("prompt_tokens_details = %v", details)
					}
				}
			})
		}
	}
}

// The expiry estimate counts from when the enclave finished reading the
// request, not from when the handler started: here caller-safety binding
// holds preprocessing on a slow key lookup for more than a second.
func TestUsageCacheExpiryCountsFromIngress(t *testing.T) {
	const model = "anthropic/claude-sonnet-test"
	const lookupDelay = 1200 * time.Millisecond
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			var mu sync.Mutex
			var lookupStarted time.Time
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				data := map[string]any{}
				switch r.URL.Path {
				case "/internal/gateway/validate":
					mu.Lock()
					lookupStarted = time.Now()
					mu.Unlock()
					time.Sleep(lookupDelay)
					data["workspace_id"], data["api_key_hash"] = "workspace-cache", "key"
				case "/internal/gateway/authorize":
					var billed struct{ Tags map[string]string }
					_ = json.Unmarshal(raw, &billed)
					data = map[string]any{"authorization_id": "auth_cache", "workspace_id": "workspace-cache", "api_key_hash": "key", "model": model,
						"endpoint_id": model + "@anthropic/prepaid", "provider": "anthropic", "usage_type": "Credits", "limit_usage_type": "Credits",
						"request_metadata_version": 1, "tags": billed.Tags}
				case "/internal/gateway/settle":
					data = map[string]any{"settled": true, "generation_id": "gen_cache", "cost_microdollars": 12, "model": model, "provider": "anthropic"}
				case "/internal/gateway/refund":
					data["refunded"] = true
				default:
					t.Errorf("unexpected call: %s", r.URL.Path)
					w.WriteHeader(500)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
			}))
			defer server.Close()
			body := fmt.Sprintf(`{"model":%q,"stream":%t,"stream_options":{"include_usage":true},"safety_identifier":"synthetic-account-cache","messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]}]}`, model, stream)
			if !stream {
				body = fmt.Sprintf(`{"model":%q,"safety_identifier":"synthetic-account-cache","messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]}]}`, model)
			}
			request := fmt.Sprintf("POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer sk-cache-ingress-%t\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", stream, len(body), body)
			conn := newScriptedConn(request, nil)
			sent := time.Now()
			serveOne(context.Background(), conn, auth.New(nil), &cacheInfoLLM{explicit: true}, nil, nil, trustedrouter.New(server.URL, "internal-test", server.Client()), nil)
			var usage map[string]any
			if stream {
				for _, event := range sseEvents(t, conn.writes.Bytes()) {
					if fields, ok := event["usage"].(map[string]any); ok {
						usage = fields
					}
				}
			} else {
				response, responseBody := readRawHTTPResponse(t, conn.writes.Bytes())
				if response.StatusCode != 200 {
					t.Fatalf("status = %d: %s", response.StatusCode, responseBody)
				}
				var payload struct {
					Usage map[string]any `json:"usage"`
				}
				if err := json.Unmarshal(responseBody, &payload); err != nil {
					t.Fatal(err)
				}
				usage = payload.Usage
			}
			mu.Lock()
			started := lookupStarted
			mu.Unlock()
			if started.IsZero() {
				t.Fatal("caller-safety lookup never ran")
			}
			cache, _ := usage["cache"].(map[string]any)
			expires, _ := cache["estimated_expires_at"].(string)
			got, err := time.Parse(time.RFC3339, expires)
			// Ingress precedes the lookup; the handler's own start follows it by
			// more than a second, so anchoring there would land past high.
			low, high := sent.Truncate(time.Second).Add(time.Hour), started.Add(time.Hour)
			if err != nil || got.Before(low) || got.After(high) {
				t.Fatalf("estimated_expires_at = %q, want within [%s, %s]; usage.cache = %v", expires, low, high, cache)
			}
		})
	}
}

// A hidden advisor route reports cache reads in provider_usage but no cache
// writes; a public one keeps both.
func TestAdvisorProviderUsageHidesCacheWritesOnHiddenRoutes(t *testing.T) {
	details := func(hidden bool) map[string]any {
		out := map[string]any{
			"worker_attempts":  []map[string]any{{"model": "anthropic/claude-test", "cache_read_input_tokens": 900, "cache_creation_input_tokens": 100}},
			"advisor_attempts": []map[string]any{},
		}
		if hidden {
			out["_hide_public_metadata"] = true
		}
		return out
	}
	public := advisorPublicProviderUsage(details(false))
	if public["cache_read_input_tokens"] != 900 || public["cache_creation_input_tokens"] != 100 {
		t.Fatalf("public provider_usage = %v", public)
	}
	hidden := advisorPublicProviderUsage(details(true))
	if _, leaked := hidden["cache_creation_input_tokens"]; leaked || hidden["cache_read_input_tokens"] != 900 {
		t.Fatalf("hidden provider_usage = %v", hidden)
	}
}

// A native Messages request that reads a one-hour system prefix and marks a
// five-minute breakpoint on the last block of a tool_result's content or of a
// document source writes a five-minute entry. The provider reports no
// one-hour split, so the request's breakpoints are all that tell the
// lifetime; they are mixed, so no lifetime or expiry is stated, as JSON and
// as a stream. A request with only the one-hour system breakpoint is the
// control: it states one hour.
func TestUsageCacheNestedBreakpointsEndToEnd(t *testing.T) {
	t.Setenv("QUILL_TERMINATE_AT_CAP", "off")
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	originalQueue := settlementRetries
	t.Cleanup(func() { settlementRetries = originalQueue })
	const model = "anthropic/claude-sonnet-test"
	const system = `[{"type":"text","text":"policy","cache_control":{"type":"ephemeral","ttl":"1h"}}]`
	turns := map[string]string{
		"tool_result": `[{"role":"user","content":"look it up"},` +
			`{"role":"assistant","content":[{"type":"tool_use","id":"call_1","name":"lookup","input":{}}]},` +
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_1","content":[{"type":"text","text":"first"},{"type":"text","text":"result","cache_control":{"type":"ephemeral"}}]}]}]`,
		"document": `[{"role":"user","content":[{"type":"document","source":{"type":"content","content":[{"type":"text","text":"a"},{"type":"text","text":"b","cache_control":{"type":"ephemeral","ttl":"5m"}}]}},{"type":"text","text":"summarize"}]}]`,
		"control":  `[{"role":"user","content":"hi"}]`,
	}
	for _, placement := range []string{"tool_result", "document", "control"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", placement, stream), func(t *testing.T) {
				settlementRetries = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 100)}
				auth := costReportingAuthorization()
				auth.AuthorizationID, auth.Model, auth.Provider, auth.CapMicro = "cache-nested-auth", model, "anthropic", 1_000_000
				gateway := trustedrouter.New("http://127.0.0.1:18080", "test", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					body := ""
					switch r.URL.Path {
					case "/internal/gateway/authorize":
						encoded, _ := json.Marshal(map[string]any{"data": auth})
						body = string(encoded)
					case "/internal/gateway/settle":
						body = `{"data":{"cost_microdollars":3147,"disposition":"finalized"}}`
					default:
						t.Errorf("unexpected path %s", r.URL.Path)
						return &http.Response{StatusCode: 500, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
					}
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
				})})
				ingress := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
				request := fmt.Sprintf(`{"model":%q,"max_tokens":32,"stream":%t,"system":%s,"messages":%s}`, model, stream, system, turns[placement])
				var out bytes.Buffer
				serveMessages(withCacheIngress(context.Background(), ingress), &out, &cacheInfoLLM{explicit: true}, []byte(request), gateway, nil, "test-key", "", "cache-nested", requestAttributionHeaders{})
				response, err := http.ReadResponse(bufio.NewReader(&out), nil)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil || response.StatusCode != 200 {
					t.Fatalf("status = %d, err = %v: %s", response.StatusCode, err, body)
				}
				cache, _ := oneHourFinalUsage(t, body, "messages", stream)["cache"].(map[string]any)
				want := map[string]any{
					"status": "hit_and_write", "cached_tokens": float64(6081), "cache_write_tokens": float64(2000),
					"mode": "explicit", "best_effort": false, "ttl_seconds": nil, "estimated_expires_at": nil,
				}
				if placement == "control" {
					want["ttl_seconds"], want["ttl_source"] = float64(cacheTTL1h), "request"
					want["estimated_expires_at"] = ingress.Add(time.Hour).UTC().Format(time.RFC3339)
				}
				if !reflect.DeepEqual(cache, want) {
					t.Fatalf("usage.cache = %v, want %v: %s", cache, want, body)
				}
			})
		}
	}
}

// A breakpoint is counted where the enclave forwards it. A system block's
// cache_control reaches the provider from chat (promoted to block form) and
// from native Messages, so it is counted. A tool definition's does not: both
// decoders build AnthropicTool from the name, description and input schema
// alone, so the body sent upstream carries no marker, and usage.cache must
// not report an explicit breakpoint the provider never saw. If tool markers
// are ever forwarded, cacheHintsForRequest must count them, and this test
// says so by failing.
func TestCacheHintsCountSystemBreakpointsAndNoUnforwardedToolBreakpoints(t *testing.T) {
	const model = "anthropic/claude-sonnet-test"
	marker := func(on bool) string {
		if on {
			return `,"cache_control":{"type":"ephemeral","ttl":"1h"}`
		}
		return ""
	}
	build := map[string]func(t *testing.T, system, tool bool) (*types.OpenAIChatRequest, *types.AnthropicMessagesRequest){
		"chat": func(t *testing.T, system, tool bool) (*types.OpenAIChatRequest, *types.AnthropicMessagesRequest) {
			req := chatRequestFromJSON(t, fmt.Sprintf(`{"model":%q,"messages":[{"role":"system","content":[{"type":"text","text":"policy"%s}]},{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup","description":"d","parameters":{"type":"object","properties":{}}}%s}]}`, model, marker(system), marker(tool)))
			anthropicReq, err := adapter.ToAnthropic(req, model)
			if err != nil {
				t.Fatal(err)
			}
			return req, anthropicReq
		},
		"messages": func(t *testing.T, system, tool bool) (*types.OpenAIChatRequest, *types.AnthropicMessagesRequest) {
			var native adapter.AnthropicNativeRequest
			body := fmt.Sprintf(`{"model":%q,"max_tokens":32,"system":[{"type":"text","text":"policy"%s}],"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"lookup","description":"d","input_schema":{"type":"object","properties":{}}%s}]}`, model, marker(system), marker(tool))
			if err := json.Unmarshal([]byte(body), &native); err != nil {
				t.Fatal(err)
			}
			anthropicReq, err := adapter.MessagesToAnthropic(&native)
			if err != nil {
				t.Fatal(err)
			}
			return adapter.MessagesToChatShim(&native), anthropicReq
		},
	}
	for route, request := range build {
		for _, system := range []bool{false, true} {
			for _, tool := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/system=%t/tool=%t", route, system, tool), func(t *testing.T) {
					req, anthropicReq := request(t, system, tool)
					if len(anthropicReq.Tools) != 1 || anthropicReq.Tools[0].Name != "lookup" {
						t.Fatalf("tools = %+v", anthropicReq.Tools)
					}
					upstream, err := json.Marshal(anthropicReq)
					if err != nil {
						t.Fatal(err)
					}
					// The marker goes upstream exactly when the system block has one.
					if sent := bytes.Contains(upstream, []byte(`"cache_control"`)); sent != system {
						t.Fatalf("cache_control sent upstream = %t, want %t: %s", sent, system, upstream)
					}
					hints := cacheHintsForRequest(req, anthropicReq, nil, cacheInfoNow)
					wantTTL := cacheTTLNone
					if system {
						wantTTL = cacheTTL1h
					}
					if hints.HasBreakpoints != system || hints.TTLSeconds != wantTTL {
						t.Fatalf("hints = %+v, want breakpoints=%t ttl=%d", hints, system, wantTTL)
					}
				})
			}
		}
	}
}

// A streaming /v1/responses reply carries usage.cache on its terminal event,
// whichever one it is: response.completed, or response.incomplete when the
// model stopped at the output limit. The display hook needs no settlement,
// and a hidden route's terminal shows cache reads only.
func TestResponsesStreamTerminalCarriesUsageCache(t *testing.T) {
	const start = `event: message_start
data: {"type":"message_start","message":{"id":"msg_cache","type":"message","role":"assistant","content":[],"model":"claude","stop_reason":null,"usage":{"input_tokens":14,"cache_creation_input_tokens":2000,"cache_read_input_tokens":6081,"output_tokens":1}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}

`
	oneHour := cacheRequestHints{HasBreakpoints: true, TTLSeconds: cacheTTL1h, Started: cacheInfoNow}
	for _, tc := range []struct {
		name, stopReason, terminal string
		usage                      string
		hide                       bool
		want                       map[string]any
	}{
		{"completed", "end_turn", "response.completed", `,"usage":{"output_tokens":6}`, false, map[string]any{
			"status": "hit_and_write", "cached_tokens": float64(6081), "cache_write_tokens": float64(2000), "mode": "explicit", "best_effort": false,
			"ttl_seconds": float64(cacheTTL1h), "ttl_source": "request", "estimated_expires_at": "2026-12-05T16:00:00Z",
		}},
		{"completed, no terminal usage", "end_turn", "response.completed", "", false, map[string]any{
			"status": "hit_and_write", "cached_tokens": float64(6081), "cache_write_tokens": float64(2000), "mode": "explicit", "best_effort": false,
			"ttl_seconds": float64(cacheTTL1h), "ttl_source": "request", "estimated_expires_at": "2026-12-05T16:00:00Z",
		}},
		{"incomplete at the output limit", "max_tokens", "response.incomplete", `,"usage":{"output_tokens":6}`, false, map[string]any{
			"status": "hit_and_write", "cached_tokens": float64(6081), "cache_write_tokens": float64(2000), "mode": "explicit", "best_effort": false,
			"ttl_seconds": float64(cacheTTL1h), "ttl_source": "request", "estimated_expires_at": "2026-12-05T16:00:00Z",
		}},
		{"hidden route", "end_turn", "response.completed", `,"usage":{"output_tokens":6}`, true, map[string]any{"status": "hit", "cached_tokens": float64(6081)}},
		{"hidden route, incomplete", "max_tokens", "response.incomplete", `,"usage":{"output_tokens":6}`, true, map[string]any{"status": "hit", "cached_tokens": float64(6081)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := start + fmt.Sprintf(`event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":%q,"stop_sequence":null}%s}

event: message_stop
data: {"type":"message_stop"}

`, tc.stopReason, tc.usage)
			hints := oneHour
			hints.HideRoute = tc.hide
			control := withCacheInfo(nil, "responses", hints, func() string { return "anthropic/claude-sonnet-test" })
			var out bytes.Buffer
			if _, err := adapter.TransformResponsesStreamControlled(strings.NewReader(stream), &out, "resp_cache", "anthropic/claude-sonnet-test", 14, nil, nil, nil, control); err != nil {
				t.Fatal(err)
			}
			var terminals []map[string]any
			for _, line := range strings.Split(out.String(), "\n") {
				if !strings.HasPrefix(line, "data: {") {
					continue
				}
				var event map[string]any
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event); err != nil {
					t.Fatal(err)
				}
				switch event["type"] {
				case "response.completed", "response.incomplete", "response.failed":
					terminals = append(terminals, event)
				}
			}
			if len(terminals) != 1 || terminals[0]["type"] != tc.terminal {
				t.Fatalf("terminal events = %v: %s", terminals, out.String())
			}
			response, _ := terminals[0]["response"].(map[string]any)
			usage, _ := response["usage"].(map[string]any)
			if cache, _ := usage["cache"].(map[string]any); !reflect.DeepEqual(cache, tc.want) {
				t.Fatalf("%s usage.cache = %v, want %v", tc.terminal, usage["cache"], tc.want)
			}
			if usage["input_tokens"] == nil || usage["output_tokens"] == nil {
				t.Fatalf("terminal usage lost its token counts: %v", usage)
			}
			if tc.hide && (strings.Contains(out.String(), "cache_write_tokens") || strings.Contains(out.String(), "cache_creation")) {
				t.Fatalf("hidden route leaked cache writes: %s", out.String())
			}
		})
	}
}
