package main

import (
	"context"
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
// what the provider did with its cache on this request and, where the
// lifetime is known, when the entry it wrote is expected to expire.
//
// It is display only: built from counts the provider reported, it feeds no
// settlement, price or route. A reply only ever gains it, and only beside
// token counts the reply already carries.

type requestReceivedKey struct{}

// withRequestReceived records when the enclave finished reading the request,
// before authentication, de-identification and other preprocessing. It is
// used for usage.cache and for the end of the answer (limitAnswer), never for
// billing timing.
func withRequestReceived(ctx context.Context, received time.Time) context.Context {
	return context.WithValue(ctx, requestReceivedKey{}, received)
}

// requestReceived is that time, or now if nobody recorded it.
func requestReceived(ctx context.Context) time.Time {
	if received, ok := ctx.Value(requestReceivedKey{}).(time.Time); ok {
		return received
	}
	return time.Now()
}

// cacheRequest is what usage.cache needs to know of the request. The zero
// value gives a reply no cache fields.
type cacheRequest struct {
	received time.Time
	// sent is the request as a provider that speaks Anthropic's Messages API
	// gets it. Every other provider gets a translation without its markers.
	sent *types.AnthropicMessagesRequest
}

func cacheRequestFor(ctx context.Context, sent *types.AnthropicMessagesRequest) cacheRequest {
	received, _ := ctx.Value(requestReceivedKey{}).(time.Time)
	return cacheRequest{received: received, sent: sent}
}

// annotateCache adds usage.cache to a reply's usage and, when a chat reply's
// provider wrote to its cache, prompt_tokens_details.cache_write_tokens
// (OpenRouter's field). It adds neither on a route that hides what serves it,
// nor without an authorization to say so, nor when the provider reported no
// token counts, whatever settlement estimated.
func annotateCache(usage map[string]any, reported *adapter.StreamUsage, authorization *trustedrouter.Authorization, request cacheRequest, chat bool) {
	if usage == nil || request.received.IsZero() || authorization == nil || hidesUpstreamIdentity(authorization) {
		return
	}
	if reported == nil || reported.InputTokens+reported.OutputTokens+reported.CacheReadInputTokens+reported.CacheCreationInputTokens == 0 {
		return
	}
	usage["cache"] = cacheInfo(*reported, request)
	if !chat || reported.CacheCreationInputTokens == 0 {
		return
	}
	details, _ := usage["prompt_tokens_details"].(map[string]any)
	if details == nil {
		details = map[string]any{}
		if reported.CacheReadInputTokens > 0 {
			// A stream's fields replace the object the adapter writes.
			details["cached_tokens"] = reported.CacheReadInputTokens
		}
		usage["prompt_tokens_details"] = details
	}
	details["cache_write_tokens"] = reported.CacheCreationInputTokens
}

// annotateTerminalCache is annotateCache for a stream's final usage, before
// any settlement hook adds to it. A stream the gateway cut short gains
// nothing, nor does a Responses or Messages frame with no token counts of its
// own. A chat stream's fields are laid over the counts the adapter writes.
func annotateTerminalCache(terminal adapter.StreamTerminal, authorization *trustedrouter.Authorization, request cacheRequest, routeType string) {
	chat := routeType == "chat.completions"
	if terminal.TRFinishReason != "" || !chat && tokenCountFromUsage(terminal.UsageFields, "input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens") == 0 {
		return
	}
	annotateCache(terminal.UsageFields, terminal.Result.Usage, authorization, request, chat)
}

// cacheInfo is the usage.cache object. Every key is always present; null is
// unknown.
//
//   - status: hit (read, no write), hit_and_write, write, or none (the
//     provider reported neither).
//   - mode: explicit (the provider was sent cache_control markers), implicit
//     (it caches by itself), or none (it caches only what is marked, and
//     nothing was).
//   - ttl_seconds: the lifetime of what this request wrote. A read keeps the
//     lifetime its entry was written with, which this request cannot tell.
//   - ttl_source: provider (its own split of the writes) or request (its
//     markers).
//   - estimated_expires_at: that lifetime from when the enclave had read the
//     request. The provider starts it later, so the estimate is never late.
func cacheInfo(reported adapter.StreamUsage, request cacheRequest) map[string]any {
	read, written := reported.CacheReadInputTokens, reported.CacheCreationInputTokens
	info := map[string]any{
		"status": "none", "cached_tokens": read, "cache_write_tokens": written,
		"mode": "implicit", "ttl_seconds": nil, "ttl_source": nil, "estimated_expires_at": nil,
	}
	switch {
	case read > 0 && written > 0:
		info["status"] = "hit_and_write"
	case read > 0:
		info["status"] = "hit"
	case written > 0:
		info["status"] = "write"
	}
	// InputExcludesCache is the winning stream's own word that it speaks
	// Anthropic's Messages API: only such a stream opens with a message_start.
	// A model's name is not: an OpenAI-compatible host of Claude drops markers.
	if !reported.InputExcludesCache {
		return info
	}
	marked, fiveMinutes := cacheMarkers(request.sent)
	if !marked {
		info["mode"] = "none"
		if read > 0 || written > 0 {
			info["mode"] = nil // cached, but not by a marker of this request
		}
		return info
	}
	info["mode"] = "explicit"
	if written == 0 {
		return info
	}
	ttl, source := 0, "provider"
	switch oneHour, fiveMinute := reported.CacheCreation1hInputTokens, reported.CacheCreation5mInputTokens; {
	case oneHour == written && fiveMinute == 0:
		ttl = 3600
	case fiveMinute == written && oneHour == 0:
		ttl = 300
	case oneHour == 0 && fiveMinute == 0 && fiveMinutes:
		// No split reported. One-hour markers alone do not prove the provider
		// honored them, so only the shorter lifetime is taken from the request.
		ttl, source = 300, "request"
	}
	if ttl > 0 {
		info["ttl_seconds"], info["ttl_source"] = ttl, source
		info["estimated_expires_at"] = request.received.UTC().Add(time.Duration(ttl) * time.Second).Format(time.RFC3339)
	}
	return info
}

// cacheMarkers reports whether the request carries any cache_control marker,
// and whether every one asks for five minutes, the default. Tool definitions
// have none: AnthropicTool does not forward theirs.
func cacheMarkers(sent *types.AnthropicMessagesRequest) (marked, fiveMinutes bool) {
	if sent == nil {
		return false, false
	}
	fiveMinutes = true
	visit := func(control any) {
		marker, _ := control.(map[string]any)
		if marker["type"] != "ephemeral" {
			return
		}
		marked = true
		if ttl, stated := marker["ttl"]; stated && ttl != "5m" {
			fiveMinutes = false
		}
	}
	visitCacheControls(sent.SystemRaw, visit)
	for _, message := range sent.Messages {
		visitCacheControls(message.Content, visit)
	}
	return marked, fiveMinutes
}

// visitCacheControls visits each block's cache_control, and those nested in a
// tool_result's content or a document's source. It skips blank text blocks,
// which are never sent.
func visitCacheControls(content any, visit func(any)) {
	switch blocks := content.(type) {
	case []types.ChatContentPart:
		for _, part := range blocks {
			if part.Type != "text" || strings.TrimSpace(part.Text) != "" {
				visit(part.CacheControl)
			}
		}
	case []map[string]any:
		for _, block := range blocks {
			visitBlockCacheControls(block, visit)
		}
	case []any:
		for _, item := range blocks {
			block, _ := item.(map[string]any)
			visitBlockCacheControls(block, visit)
		}
	}
}

func visitBlockCacheControls(block map[string]any, visit func(any)) {
	switch kind, _ := block["type"].(string); kind {
	case "", "text", "input_text":
		if text, _ := block["text"].(string); strings.TrimSpace(text) == "" {
			return
		}
	case "tool_result":
		visitCacheControls(block["content"], visit)
	case "document":
		source, _ := block["source"].(map[string]any)
		visitCacheControls(source["content"], visit)
	}
	visit(block["cache_control"])
}
