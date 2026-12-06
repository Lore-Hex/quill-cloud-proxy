package main

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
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
// 1 hour with ttl "1h", refreshed by every read. They are stated only for
// entries the request wrote: a read refreshes an existing entry for the
// lifetime it was written with, which the reading request's cache_control
// does not reveal (a 5-minute entry read by a request now marked ttl "1h"
// still lives 5 minutes), so a read-only hit states no lifetime or expiry.
// The estimate is anchored at
// the time the enclave finished reading the request (cacheEstimateAnchor),
// before any preprocessing, and is labelled an estimate. The provider starts
// or refreshes an entry when it processes the prompt, which is later, so
// neither preprocessing nor a long generation makes the estimate optimistic.
// Implicit caches (Gemini, OpenAI, most open-weight hosts) are best effort
// with no documented lifetime, so they report best_effort and no expiry
// rather than a guess.
//
// Routes that hide their serving model family (hidesServingModelFamily)
// report cache reads only: no mode, lifetime or expiry, and no cache writes
// in any field (usage.cache, cache_write_tokens, cache_creation_input_tokens,
// provider_usage, native Messages usage), because only Anthropic-shaped
// backends report writes. Settlement still receives the writes.

const (
	cacheTTLNone = 0
	cacheTTL5m   = 300
	cacheTTL1h   = 3600
	// cacheTTLUnknown covers mixed 5m/1h breakpoints and TTL values we do
	// not recognise: the lifetime is not stated rather than guessed.
	cacheTTLUnknown = -1
)

// cacheRequestHints is what the request itself says about prompt caching.
type cacheRequestHints struct {
	// HasBreakpoints reports at least one cache_control breakpoint. It is a
	// flag, not a count: a chat request's breakpoints appear both in its chat
	// messages and in their Anthropic translation.
	HasBreakpoints bool
	TTLSeconds     int // cacheTTL5m, cacheTTL1h, cacheTTLUnknown, or cacheTTLNone without breakpoints
	// HideRoute withholds anything that would reveal the serving model
	// family (see hidesServingModelFamily).
	HideRoute bool
	// Started is when the enclave received the request (cacheEstimateAnchor).
	// It anchors estimated_expires_at; a zero value states no expiry.
	Started time.Time
}

type cacheIngressKey struct{}

// withCacheIngress records when the enclave finished reading the request,
// before authentication, de-identification and other preprocessing. It is
// used only for the usage.cache expiry estimate, never for billing timing.
func withCacheIngress(ctx context.Context, received time.Time) context.Context {
	return context.WithValue(ctx, cacheIngressKey{}, received)
}

// cacheEstimateAnchor is the time the expiry estimate counts from: the
// request's ingress time when serveOneRequest recorded one, otherwise
// fallback (a handler's own start time, for callers that bypass
// serveOneRequest). Preprocessing can take seconds and the provider may write
// the entry as soon as it is called, so a later anchor would overstate the
// remaining lifetime.
func cacheEstimateAnchor(ctx context.Context, fallback time.Time) time.Time {
	if received, ok := ctx.Value(cacheIngressKey{}).(time.Time); ok && !received.IsZero() {
		return received
	}
	return fallback
}

// hidesServingModelFamily is the redaction rule every public reply follows
// (hidesUpstreamIdentity): private-proxy models (HidePublicMetadata) and
// custom models both hide what serves them.
func hidesServingModelFamily(authorization *trustedrouter.Authorization) bool {
	return hidesUpstreamIdentity(authorization)
}

// hiddenFor returns the hints with HideRoute also set when authorization
// hides its serving model family. Hints can only add hiding, never lift it:
// a caller that holds an authorization applies this, so zero-value hints or
// hints built from another authorization still hide a hidden route.
func (hints cacheRequestHints) hiddenFor(authorization *trustedrouter.Authorization) cacheRequestHints {
	hints.HideRoute = hints.HideRoute || hidesServingModelFamily(authorization)
	return hints
}

func cacheHintsForRequest(req *types.OpenAIChatRequest, anthropicReq *types.AnthropicMessagesRequest, authorization *trustedrouter.Authorization, started time.Time) cacheRequestHints {
	hints := cacheRequestHints{Started: started}.hiddenFor(authorization)
	seen5m, seen1h, seenUnknown := false, false, false
	visit := func(control any) {
		ttl, ok := cacheControlTTL(control)
		if !ok {
			return
		}
		hints.HasBreakpoints = true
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
			content := message.Content
			if message.Role == "tool" {
				// A tool message is sent as a tool_result block's content,
				// where only the last block's marker counts
				// (visitBlockCacheControls).
				content = lastContentBlock(content)
			}
			visitContentCacheControls(content, visit)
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
				visitBlockCacheControls(m, visit)
			}
		}
	case []map[string]any:
		for _, m := range blocks {
			visitBlockCacheControls(m, visit)
		}
	}
}

// visitBlockCacheControls visits a block's own cache_control and the nested
// placements Anthropic promotes to the block: a marker on the last block of a
// tool_result's content or of a content-type document source
// (document.source.content).
func visitBlockCacheControls(block map[string]any, visit func(any)) {
	if control, ok := block["cache_control"]; ok {
		visit(control)
	}
	var nested any
	switch kind, _ := block["type"].(string); kind {
	case "tool_result":
		nested = block["content"]
	case "document":
		if source, ok := block["source"].(map[string]any); ok {
			if sourceType, _ := source["type"].(string); sourceType == "content" {
				nested = source["content"]
			}
		}
	}
	visitContentCacheControls(lastContentBlock(nested), visit)
}

// lastContentBlock returns a block list holding only the last block of
// content, or nil when content is not a non-empty block list.
func lastContentBlock(content any) any {
	switch blocks := content.(type) {
	case []types.ChatContentPart:
		if len(blocks) > 0 {
			return blocks[len(blocks)-1:]
		}
	case []any:
		if len(blocks) > 0 {
			return blocks[len(blocks)-1:]
		}
	case []map[string]any:
		if len(blocks) > 0 {
			return blocks[len(blocks)-1:]
		}
	}
	return nil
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

// explicitCacheTTL prefers the provider's report to the request. On a write,
// the one-hour count (Anthropic's cache_creation.ephemeral_1h_input_tokens)
// says what lifetime the new entries got: all one hour, or a mix. Anthropic
// orders 1h breakpoints before 5m ones, so writes that are all one hour leave
// no 5m entry after them. A zero one-hour count cannot be told apart from a
// provider that does not report the split, so the request's TTL stands.
func explicitCacheTTL(usage trustedrouter.Usage, hints cacheRequestHints) (int, string) {
	cacheWrite := max(usage.CacheCreationInputTokens, 0)
	oneHour := min(max(usage.CacheCreation1hInputTokens, 0), cacheWrite)
	switch {
	case oneHour > 0 && oneHour == cacheWrite:
		return cacheTTL1h, "provider"
	case oneHour > 0:
		return cacheTTLUnknown, "provider"
	}
	return hints.TTLSeconds, "request"
}

// buildCacheInfo returns the usage.cache object. Status vocabulary:
// hit (read, no write), hit_and_write (read a prefix and extended the cache),
// write (new entry, nothing read), none (the provider reported no cache read
// or write). A hidden route reports no writes, so its status is hit or none,
// and none there means the provider reported no cache read.
func buildCacheInfo(usage trustedrouter.Usage, hints cacheRequestHints) map[string]any {
	cacheRead, cacheWrite := max(usage.CacheReadInputTokens, 0), max(usage.CacheCreationInputTokens, 0)
	if hints.HideRoute {
		status := "none"
		if cacheRead > 0 {
			status = "hit"
		}
		return map[string]any{"status": status, "cached_tokens": cacheRead}
	}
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
	explicit := hints.HasBreakpoints && explicitCacheModel(usage.SelectedModel)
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
	if cacheWrite == 0 {
		// Nothing written: a read-only hit refreshed an entry whose lifetime
		// was set by the request that wrote it, and none means no entry.
		return info
	}
	if ttl, source := explicitCacheTTL(usage, hints); ttl == cacheTTL5m || ttl == cacheTTL1h {
		info["ttl_seconds"] = ttl
		info["ttl_source"] = source
		if !hints.Started.IsZero() {
			info["estimated_expires_at"] = hints.Started.UTC().Add(time.Duration(ttl) * time.Second).Format(time.RFC3339)
		}
	}
	return info
}

// annotateCacheInfo adds usage.cache to an existing usage object. It never
// creates a usage object, so stream framing and usage opt-out are unchanged.
func annotateCacheInfo(fields map[string]any, usage trustedrouter.Usage, hints cacheRequestHints) {
	if fields == nil {
		return
	}
	fields["cache"] = buildCacheInfo(usage, hints)
}

// annotateCacheWriteTokens adds prompt_tokens_details.cache_write_tokens to a
// chat usage object, except on a route that hides its model family.
func annotateCacheWriteTokens(chatUsage map[string]any, usage trustedrouter.Usage, hints cacheRequestHints) {
	if hints.HideRoute {
		return
	}
	adapter.AddCacheWriteTokens(chatUsage, usage.CacheCreationInputTokens)
}

// annotateJSONCacheInfo adds usage.cache to a JSON response body's existing
// usage object, for shapes that do not pass through
// annotateSettledResponseMetadata (native Messages). On a hidden route it
// also removes the native cache-write counts.
func annotateJSONCacheInfo(body []byte, usage trustedrouter.Usage, hints cacheRequestHints) ([]byte, error) {
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	fields, _ := payload["usage"].(map[string]any)
	if fields == nil {
		return body, nil
	}
	if hints.HideRoute {
		adapter.StripCacheWriteUsage(fields)
	}
	annotateCacheInfo(fields, usage, hints)
	return json.Marshal(payload)
}

// streamCacheUsage is the display view of a stream's provider-reported cache
// counts, bounded as applyCacheUsage bounds them. It never feeds settlement.
func streamCacheUsage(result adapter.StreamResult, selectedModel string) trustedrouter.Usage {
	usage := trustedrouter.Usage{SelectedModel: selectedModel}
	if result.Usage != nil {
		usage.CacheReadInputTokens = result.Usage.CacheReadInputTokens
		usage.CacheCreationInputTokens = result.Usage.CacheCreationInputTokens
		usage.CacheCreation1hInputTokens = max(min(result.Usage.CacheCreation1hInputTokens, result.Usage.CacheCreationInputTokens), 0)
	}
	return usage
}

// cacheInfoTerminalHook adds usage.cache to a chat or Responses stream's
// terminal usage when the terminal is emitted, after any settlement hook has
// run. It is display-only and needs no settlement, so streams without a
// gateway report it too. There UsageFields is laid over the usage the adapter
// builds from the provider's report, so it annotates when the provider
// reported usage or a settlement hook added fields: it never creates a usage
// frame, and the client's usage opt-out still drops it.
func cacheInfoTerminalHook(before func(adapter.StreamTerminal) error, hints cacheRequestHints, selectedModel func() string) func(adapter.StreamTerminal) error {
	return cacheInfoHook(before, hints, selectedModel, false)
}

// messagesCacheInfoTerminalHook is cacheInfoTerminalHook for a native
// Messages stream, where UsageFields is the terminal message_delta's own
// usage object. It annotates only an object that already has fields (the
// provider's, or a settlement hook's): usage reported on message_start alone
// never creates a usage object on a message_delta that had none.
func messagesCacheInfoTerminalHook(before func(adapter.StreamTerminal) error, hints cacheRequestHints, selectedModel func() string) func(adapter.StreamTerminal) error {
	return cacheInfoHook(before, hints, selectedModel, true)
}

func cacheInfoHook(before func(adapter.StreamTerminal) error, hints cacheRequestHints, selectedModel func() string, fieldsAreFrameUsage bool) func(adapter.StreamTerminal) error {
	return func(terminal adapter.StreamTerminal) error {
		emit, fields, result := terminal.Emit, terminal.UsageFields, terminal.Result
		terminal.Emit = func() error {
			if len(fields) > 0 || (result.Usage != nil && !fieldsAreFrameUsage) {
				annotateCacheInfo(fields, streamCacheUsage(result, selectedModel()), hints)
			}
			return emit()
		}
		if before != nil {
			return before(terminal)
		}
		return terminal.Emit()
	}
}

// withCacheInfo installs cacheInfoTerminalHook on a chat or Responses stream.
// Exposing the Responses terminal usage object to hooks changes no bytes by
// itself.
func withCacheInfo(control *adapter.StreamControl, routeType string, hints cacheRequestHints, selectedModel func() string) *adapter.StreamControl {
	if control == nil {
		control = &adapter.StreamControl{}
	}
	if routeType == "responses" {
		control.ExposeResponsesUsage = true
	}
	control.BeforeTerminal = cacheInfoTerminalHook(control.BeforeTerminal, hints, selectedModel)
	return control
}
