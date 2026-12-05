package main

import (
	"strings"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// Prompt-cache visibility (usage.cache).
//
// Developers pay roughly 10x more for a prompt-cache miss than for a hit, and
// no router tells them whether the cache is still warm. usage.cache reports
// what the provider did with the cache on this request and, only where the
// lifetime is deterministic, when the entry is expected to expire.
//
// It is display-only. It is built from counts the provider already reported
// and that settlement already received; it never feeds settlement, pricing or
// routing, and it carries no content, cache key or affinity digest.
//
// Lifetimes are stated only for Anthropic-style explicit breakpoints
// (cache_control), where the provider documents them: 5 minutes by default,
// 1 hour with ttl "1h", refreshed by every read. The estimate uses the
// enclave's clock at response time, so it is labelled an estimate. Implicit
// caches (Gemini, OpenAI, most open-weight hosts) are best effort with no
// documented lifetime, so they report best_effort and no expiry rather than a
// guess.

const (
	cacheTTLNone = 0
	cacheTTL5m   = 300
	cacheTTL1h   = 3600
	// cacheTTLUnknown covers mixed 5m/1h breakpoints and TTL values we do
	// not recognise: the lifetime is not stated rather than guessed.
	cacheTTLUnknown = -1
)

// cacheRequestHints is what the request itself says about prompt caching.
// HideRoute suppresses anything that would reveal the serving model family
// on routes whose public metadata is hidden (custom models).
type cacheRequestHints struct {
	Breakpoints int
	TTLSeconds  int // cacheTTL5m, cacheTTL1h, cacheTTLUnknown, or cacheTTLNone without breakpoints
	HideRoute   bool
}

func cacheHintsForRequest(req *types.OpenAIChatRequest, anthropicReq *types.AnthropicMessagesRequest, authorization *trustedrouter.Authorization) cacheRequestHints {
	hints := cacheRequestHints{HideRoute: hidesPublicRouteMetadata(authorization)}
	seen5m, seen1h, seenUnknown := false, false, false
	visit := func(control any) {
		ttl, ok := cacheControlTTL(control)
		if !ok {
			return
		}
		hints.Breakpoints++
		switch ttl {
		case cacheTTL1h:
			seen1h = true
		case cacheTTL5m:
			seen5m = true
		default:
			seenUnknown = true
		}
	}
	if req != nil {
		for _, message := range req.Messages {
			visitContentCacheControls(message.Content, visit)
		}
	}
	if anthropicReq != nil {
		// Native /v1/messages keeps a block-form system prompt (the most
		// common breakpoint) in SystemRaw. Tool definitions are not counted:
		// AnthropicTool does not forward cache_control upstream.
		visitContentCacheControls(anthropicReq.SystemRaw, visit)
		for _, message := range anthropicReq.Messages {
			visitContentCacheControls(message.Content, visit)
		}
	}
	switch {
	case seenUnknown || (seen1h && seen5m):
		hints.TTLSeconds = cacheTTLUnknown
	case seen1h:
		hints.TTLSeconds = cacheTTL1h
	case seen5m:
		hints.TTLSeconds = cacheTTL5m
	}
	return hints
}

// visitContentCacheControls calls visit for each content block's
// cache_control, across the shapes the enclave carries: plain strings (none),
// typed chat parts, and decoded JSON block lists.
func visitContentCacheControls(content any, visit func(any)) {
	switch blocks := content.(type) {
	case []types.ChatContentPart:
		for _, part := range blocks {
			if part.CacheControl != nil {
				visit(part.CacheControl)
			}
		}
	case []any:
		for _, block := range blocks {
			if m, ok := block.(map[string]any); ok {
				if control, ok := m["cache_control"]; ok {
					visit(control)
				}
			}
		}
	case []map[string]any:
		for _, m := range blocks {
			if control, ok := m["cache_control"]; ok {
				visit(control)
			}
		}
	}
}

// cacheControlTTL reads an Anthropic cache_control marker. Anything that is
// not an object with type "ephemeral" is not counted as a breakpoint.
func cacheControlTTL(control any) (int, bool) {
	m, ok := control.(map[string]any)
	if !ok {
		return 0, false
	}
	if kind, _ := m["type"].(string); kind != "ephemeral" {
		return 0, false
	}
	raw, present := m["ttl"]
	if !present {
		return cacheTTL5m, true
	}
	switch ttl, _ := raw.(string); ttl {
	case "5m":
		return cacheTTL5m, true
	case "1h":
		return cacheTTL1h, true
	default:
		// A breakpoint with a TTL we do not recognise: counted, lifetime unknown.
		return cacheTTLUnknown, true
	}
}

// explicitCacheModel reports models whose provider honours cache_control
// breakpoints with documented lifetimes (Claude on Anthropic, Bedrock and
// Vertex). Other models may cache, but implicitly.
func explicitCacheModel(model string) bool {
	return strings.Contains(strings.ToLower(model), "claude")
}

// buildCacheInfo returns the usage.cache object. Status vocabulary:
// hit (read, no write), hit_and_write (read a prefix and extended the cache),
// write (new entry, nothing read), none (the provider reported no cache use).
func buildCacheInfo(cacheRead, cacheWrite int, hints cacheRequestHints, model string, now time.Time) map[string]any {
	cacheRead, cacheWrite = max(cacheRead, 0), max(cacheWrite, 0)
	status := "none"
	switch {
	case cacheRead > 0 && cacheWrite > 0:
		status = "hit_and_write"
	case cacheRead > 0:
		status = "hit"
	case cacheWrite > 0:
		status = "write"
	}
	info := map[string]any{
		"status":             status,
		"cached_tokens":      cacheRead,
		"cache_write_tokens": cacheWrite,
	}
	if hints.HideRoute {
		return info
	}
	explicit := hints.Breakpoints > 0 && explicitCacheModel(model)
	if !explicit {
		info["mode"] = "implicit"
		info["best_effort"] = true
		info["ttl_seconds"] = nil
		info["estimated_expires_at"] = nil
		return info
	}
	info["mode"] = "explicit"
	info["best_effort"] = false
	info["ttl_seconds"] = nil
	info["estimated_expires_at"] = nil
	if hints.TTLSeconds == cacheTTL5m || hints.TTLSeconds == cacheTTL1h {
		info["ttl_seconds"] = hints.TTLSeconds
		info["ttl_source"] = "request"
		// Only a request that read or wrote the cache refreshed an entry.
		if status != "none" {
			info["estimated_expires_at"] = now.UTC().Add(time.Duration(hints.TTLSeconds) * time.Second).Format(time.RFC3339)
		}
	}
	return info
}

// annotateCacheInfo adds usage.cache to an existing usage object. It never
// creates a usage object, so stream framing and usage opt-out are unchanged.
func annotateCacheInfo(fields map[string]any, usage trustedrouter.Usage, hints cacheRequestHints, now time.Time) {
	if fields == nil {
		return
	}
	fields["cache"] = buildCacheInfo(usage.CacheReadInputTokens, usage.CacheCreationInputTokens, hints, usage.SelectedModel, now)
}
