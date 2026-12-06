package adapter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// cacheBearingAnthropicStream mirrors a native Anthropic cache HIT: message_start
// reports input_tokens EXCLUSIVE of cache (3) plus cache_read_input_tokens
// (6034), and message_delta carries the output count.
const cacheBearingAnthropicStream = `event: message_start
data: {"type":"message_start","message":{"id":"msg_02","type":"message","role":"assistant","content":[],"model":"claude-haiku-4-5","stop_reason":null,"usage":{"input_tokens":3,"cache_read_input_tokens":6034,"output_tokens":0}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10}}

event: message_stop
data: {"type":"message_stop"}
`

const providerTierBearingStream = `event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"PONG"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":1265,"output_tokens":62,"cache_read_input_tokens":1202,"price_tier_input_tokens":5}}

event: message_stop
data: {"type":"message_stop"}
`

func TestProviderPriceTierInputRemainsPrivateSettlementMetadata(t *testing.T) {
	var out bytes.Buffer
	result, err := TransformStreamCaptureWithOptions(
		strings.NewReader(providerTierBearingStream),
		&out,
		"id-tier",
		"sakana-ai/fugu-ultra-v1.1",
		true,
	)
	if err != nil {
		t.Fatalf("TransformStreamCaptureWithOptions: %v", err)
	}
	if result.Usage == nil || result.Usage.PriceTierInputTokens != 5 {
		t.Fatalf("PriceTierInputTokens = %#v, want 5", result.Usage)
	}
	if strings.Contains(out.String(), "price_tier_input_tokens") {
		t.Fatalf("private settlement field leaked into public stream: %s", out.String())
	}
}

// TestUsageChunkFoldsAnthropicCacheEndToEnd is the end-to-end guard: an Anthropic
// cache-read stream must yield a stream_options.include_usage chunk whose
// prompt_tokens is the FULL prompt (input 3 + cache_read 6034 = 6037) with
// prompt_tokens_details.cached_tokens=6034 — proving the message_start-based
// convention detection folds cache back into prompt_tokens for Anthropic.
func TestUsageChunkFoldsAnthropicCacheEndToEnd(t *testing.T) {
	var out bytes.Buffer
	result, err := TransformStreamCaptureWithOptions(strings.NewReader(cacheBearingAnthropicStream), &out, "id1", "claude-haiku-4-5", true)
	if err != nil {
		t.Fatalf("TransformStreamCaptureWithOptions: %v", err)
	}
	if result.Usage == nil || !result.Usage.InputExcludesCache {
		t.Fatalf("expected InputExcludesCache=true from message_start usage: %#v", result.Usage)
	}
	if result.Usage.CacheReadInputTokens != 6034 {
		t.Fatalf("CacheReadInputTokens = %d, want 6034", result.Usage.CacheReadInputTokens)
	}

	blocks := strings.Split(strings.TrimSpace(out.String()), "\n\n")
	var chunk map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(blocks[len(blocks)-2], "data: ")), &chunk); err != nil {
		t.Fatalf("unmarshal usage chunk: %v", err)
	}
	usage := chunk["usage"].(map[string]any)
	if usage["prompt_tokens"] != float64(6037) {
		t.Fatalf("prompt_tokens = %v, want 6037", usage["prompt_tokens"])
	}
	if usage["total_tokens"] != float64(6047) {
		t.Fatalf("total_tokens = %v, want 6047", usage["total_tokens"])
	}
	details := usage["prompt_tokens_details"].(map[string]any)
	if details["cached_tokens"] != float64(6034) {
		t.Fatalf("cached_tokens = %v, want 6034", details["cached_tokens"])
	}
}

// TestRelayAnthropicStreamRecordsCacheConvention covers the native /v1/messages
// streaming relay: it must record the Anthropic cache convention on message_start
// (like the chat/non-streaming paths) so a full cache hit settles on the real
// input_tokens:0 rather than the chars/4 estimate.
func TestRelayAnthropicStreamRecordsCacheConvention(t *testing.T) {
	var out bytes.Buffer
	result, err := RelayAnthropicStream(strings.NewReader(cacheBearingAnthropicStream), &out, "msg_x", "claude-haiku-4-5")
	if err != nil {
		t.Fatalf("RelayAnthropicStream: %v", err)
	}
	if result.Usage == nil || !result.Usage.InputExcludesCache {
		t.Fatalf("expected InputExcludesCache=true for native /v1/messages relay: %#v", result.Usage)
	}
	if result.Usage.CacheReadInputTokens != 6034 {
		t.Fatalf("CacheReadInputTokens = %d, want 6034", result.Usage.CacheReadInputTokens)
	}
}

// TestResponsesUsageFoldsAnthropicFullCacheHit covers the /v1/responses builder:
// a non-streaming full cache hit passes real input_tokens:0 (realOrEstimatedTokens
// keeps the real zero) with cache_read>0, and WriteResponsesResponse must fold
// the cache into input_tokens/total_tokens so the client-facing usage is coherent
// (input_tokens:6034, total:6044, input_tokens_details.cached_tokens:6034) rather
// than input_tokens:0 with a positive cached_tokens.
func TestResponsesUsageFoldsAnthropicFullCacheHit(t *testing.T) {
	var out bytes.Buffer
	err := WriteResponsesResponse(
		&out, "resp_test", "anthropic/claude-haiku-4.5", "ok", nil, "stop",
		0,  // real uncached input_tokens for a full cache hit
		10, // output
		&StreamUsage{OutputTokens: 10, CacheReadInputTokens: 6034, InputExcludesCache: true},
		123, nil, nil,
	)
	if err != nil {
		t.Fatalf("WriteResponsesResponse: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	usage := payload["usage"].(map[string]any)
	if usage["input_tokens"] != float64(6034) {
		t.Fatalf("input_tokens = %v, want 6034 (folded)", usage["input_tokens"])
	}
	if usage["total_tokens"] != float64(6044) {
		t.Fatalf("total_tokens = %v, want 6044", usage["total_tokens"])
	}
	details := usage["input_tokens_details"].(map[string]any)
	if details["cached_tokens"] != float64(6034) {
		t.Fatalf("cached_tokens = %v, want 6034", details["cached_tokens"])
	}
}

// fullyCachedAnthropicStream is the edge case where the ENTIRE prompt was served
// from cache: message_start reports input_tokens:0 with cache_read_input_tokens.
const fullyCachedAnthropicStream = `event: message_start
data: {"type":"message_start","message":{"id":"msg_03","type":"message","role":"assistant","content":[],"model":"claude-haiku-4-5","stop_reason":null,"usage":{"input_tokens":0,"cache_read_input_tokens":6034,"output_tokens":0}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}

event: message_stop
data: {"type":"message_stop"}
`

// cacheOnDeltaAnthropicStream is the defensive shape where message_start carries
// an all-zero usage object and cache_read_input_tokens first appears on a later
// message_delta. message_start is Anthropic-exclusive, so the convention must
// still be recorded despite the zero counters up front.
const cacheOnDeltaAnthropicStream = `event: message_start
data: {"type":"message_start","message":{"id":"msg_04","type":"message","role":"assistant","content":[],"model":"claude-haiku-4-5","stop_reason":null,"usage":{"input_tokens":0,"output_tokens":0}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"y"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":4,"cache_read_input_tokens":6034}}

event: message_stop
data: {"type":"message_stop"}
`

// TestUsageChunkFoldsCacheArrivingOnDelta guards the all-zero-message_start plus
// cache-on-message_delta shape: InputExcludesCache must be recorded from the
// message_start (Anthropic-exclusive) so the late cache tokens still fold into
// prompt_tokens (6034) instead of leaving prompt_tokens:0 with cached_tokens:6034.
func TestUsageChunkFoldsCacheArrivingOnDelta(t *testing.T) {
	var out bytes.Buffer
	result, err := TransformStreamCaptureWithOptions(strings.NewReader(cacheOnDeltaAnthropicStream), &out, "id1", "claude-haiku-4-5", true)
	if err != nil {
		t.Fatalf("TransformStreamCaptureWithOptions: %v", err)
	}
	if result.Usage == nil || !result.Usage.InputExcludesCache {
		t.Fatalf("expected InputExcludesCache=true from all-zero message_start: %#v", result.Usage)
	}
	blocks := strings.Split(strings.TrimSpace(out.String()), "\n\n")
	var chunk map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(blocks[len(blocks)-2], "data: ")), &chunk); err != nil {
		t.Fatalf("unmarshal usage chunk: %v", err)
	}
	usage := chunk["usage"].(map[string]any)
	if usage["prompt_tokens"] != float64(6034) {
		t.Fatalf("prompt_tokens = %v, want 6034", usage["prompt_tokens"])
	}
	details := usage["prompt_tokens_details"].(map[string]any)
	if details["cached_tokens"] != float64(6034) {
		t.Fatalf("cached_tokens = %v, want 6034", details["cached_tokens"])
	}
}

// TestUsageChunkFoldsFullyCachedAnthropicPrompt guards the input_tokens:0 edge
// case: message_start is Anthropic-exclusive even with a zero uncached
// remainder, so the cache tokens must still fold into prompt_tokens (6034) and
// not leave prompt_tokens:0 with cached_tokens:6034.
func TestUsageChunkFoldsFullyCachedAnthropicPrompt(t *testing.T) {
	var out bytes.Buffer
	result, err := TransformStreamCaptureWithOptions(strings.NewReader(fullyCachedAnthropicStream), &out, "id1", "claude-haiku-4-5", true)
	if err != nil {
		t.Fatalf("TransformStreamCaptureWithOptions: %v", err)
	}
	if result.Usage == nil || !result.Usage.InputExcludesCache {
		t.Fatalf("expected InputExcludesCache=true for fully-cached message_start: %#v", result.Usage)
	}

	blocks := strings.Split(strings.TrimSpace(out.String()), "\n\n")
	var chunk map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(blocks[len(blocks)-2], "data: ")), &chunk); err != nil {
		t.Fatalf("unmarshal usage chunk: %v", err)
	}
	usage := chunk["usage"].(map[string]any)
	if usage["prompt_tokens"] != float64(6034) {
		t.Fatalf("prompt_tokens = %v, want 6034 (fully-cached fold)", usage["prompt_tokens"])
	}
	details := usage["prompt_tokens_details"].(map[string]any)
	if details["cached_tokens"] != float64(6034) {
		t.Fatalf("cached_tokens = %v, want 6034", details["cached_tokens"])
	}
}

// usageChunkPromptDetails streams through the controlled chat transform with
// cache-write exposure on or off and returns the usage chunk's
// prompt_tokens_details (nil when absent).
func usageChunkPromptDetails(t *testing.T, stream string, expose bool) map[string]any {
	t.Helper()
	var out bytes.Buffer
	if _, err := TransformStreamCaptureControlled(strings.NewReader(stream), &out, "id1", "model1", true, nil, nil, &StreamControl{ExposeCacheWriteTokens: expose}); err != nil {
		t.Fatalf("TransformStreamCaptureControlled: %v", err)
	}
	var usage map[string]any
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
			if usage != nil {
				t.Fatalf("more than one usage chunk: %s", out.String())
			}
			usage = chunk.Usage
		}
	}
	if usage == nil {
		t.Fatalf("no usage chunk: %s", out.String())
	}
	details, _ := usage["prompt_tokens_details"].(map[string]any)
	return details
}

// Cache writes reach the chat usage chunk only when the caller opts in, and
// only as a positive count: an OpenAI or Gemini cache hit (the translators'
// message_delta shape, which never carries writes) keeps exactly the
// cached_tokens it always had.
func TestUsageChunkCacheWriteTokensAreOptIn(t *testing.T) {
	anthropicHitAndWrite := `event: message_start
data: {"type":"message_start","message":{"id":"msg_01","usage":{"input_tokens":400,"output_tokens":0,"cache_read_input_tokens":350,"cache_creation_input_tokens":20}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}

event: message_stop
data: {"type":"message_stop"}

`
	implicitHit := `event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":1200,"output_tokens":5,"cache_read_input_tokens":1024}}

event: message_stop
data: {"type":"message_stop"}

`
	for _, tc := range []struct {
		name   string
		stream string
		expose bool
		want   string
	}{
		{"anthropic write, opted in", anthropicHitAndWrite, true, `{"cache_write_tokens":20,"cached_tokens":350}`},
		{"anthropic write, not opted in", anthropicHitAndWrite, false, `{"cached_tokens":350}`},
		{"openai or gemini hit, opted in", implicitHit, true, `{"cached_tokens":1024}`},
		{"openai or gemini hit, not opted in", implicitHit, false, `{"cached_tokens":1024}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := json.Marshal(usageChunkPromptDetails(t, tc.stream, tc.expose))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("prompt_tokens_details = %s, want %s", got, tc.want)
			}
		})
	}
}

// A native stream that wrote 2000 cache tokens, all with a one-hour lifetime.
const cacheWritingAnthropicStream = `event: message_start
data: {"type":"message_start","message":{"id":"msg_03","type":"message","role":"assistant","content":[],"model":"claude-haiku-4-5","stop_reason":null,"usage":{"input_tokens":3,"cache_read_input_tokens":6034,"cache_creation_input_tokens":2000,"cache_creation":{"ephemeral_1h_input_tokens":2000},"output_tokens":0}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10,"cache_creation_input_tokens":2000}}

event: message_stop
data: {"type":"message_stop"}

`

// HideCacheWrites removes the cache-write counts from the relayed frames but
// not from the result settlement reads; without it the native stream passes
// through byte for byte.
func TestRelayAnthropicStreamHidesCacheWrites(t *testing.T) {
	for _, hide := range []bool{false, true} {
		var out bytes.Buffer
		result, err := RelayAnthropicStreamWithOptions(strings.NewReader(cacheWritingAnthropicStream), &out, "msg_x", "m", AnthropicRelayOptions{HideCacheWrites: hide})
		if err != nil {
			t.Fatal(err)
		}
		if result.Usage == nil || result.Usage.CacheCreationInputTokens != 2000 || result.Usage.CacheCreation1hInputTokens != 2000 || result.Usage.CacheReadInputTokens != 6034 {
			t.Fatalf("hide=%t: settlement usage = %+v", hide, result.Usage)
		}
		if !hide {
			if out.String() != cacheWritingAnthropicStream {
				t.Fatalf("public passthrough changed:\n%s", out.String())
			}
			continue
		}
		if strings.Contains(out.String(), "cache_creation") || !strings.Contains(out.String(), `"cache_read_input_tokens":6034`) || !strings.Contains(out.String(), `"output_tokens":10`) {
			t.Fatalf("hidden relay output:\n%s", out.String())
		}
	}
}

// The relay attaches a usage map so a terminal hook can annotate it, and
// drops the map again when the hook added nothing: a message_delta without
// usage keeps none.
func TestRelayAnthropicTerminalHookAddsNoEmptyUsage(t *testing.T) {
	const stream = `event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}

event: message_stop
data: {"type":"message_stop"}

`
	for _, annotate := range []bool{false, true} {
		var out bytes.Buffer
		_, err := RelayAnthropicStreamWithOptions(strings.NewReader(stream), &out, "msg_x", "m", AnthropicRelayOptions{BeforeTerminal: func(terminal StreamTerminal) error {
			if annotate {
				terminal.UsageFields["cost_microdollars"] = 7
			}
			return terminal.Emit()
		}})
		if err != nil {
			t.Fatal(err)
		}
		var delta map[string]any
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.HasPrefix(line, `data: {"delta"`) || strings.Contains(line, `"type":"message_delta"`) {
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &delta); err != nil {
					t.Fatal(err)
				}
			}
		}
		usage, present := delta["usage"].(map[string]any)
		if annotate != present || (annotate && usage["cost_microdollars"] != float64(7)) {
			t.Fatalf("annotate=%t: message_delta = %v", annotate, delta)
		}
	}
}

// A route that hides what serves it sets both redactions. However the relay
// publishes an event there (relayed as received, re-encoded for the terminal
// hook, or read again by the SSE rules from a CRLF-framed block), it carries
// no cache-write count, while settlement still reads them.
// HideUpstreamIdentity alone keeps the standard cache detail.
func TestRelayAnthropicHiddenRouteHidesCacheWrites(t *testing.T) {
	// The relay splits blocks at LF line ends, so the CRLF-framed events
	// after message_start reach it as one block.
	start, rest, _ := strings.Cut(cacheWritingAnthropicStream, "\n\n")
	crlfAfterStart := start + "\n\n" + toLineEnding(rest, "\r\n")
	annotate := func(terminal StreamTerminal) error {
		terminal.UsageFields["cost_microdollars"] = 7
		return terminal.Emit()
	}
	for _, tc := range []struct {
		name   string
		stream string
		hook   func(StreamTerminal) error
	}{
		{"relayed", cacheWritingAnthropicStream, nil},
		{"terminal hook", cacheWritingAnthropicStream, annotate},
		{"crlf after start", crlfAfterStart, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, hideWrites := range []bool{false, true} {
				var out bytes.Buffer
				result, err := RelayAnthropicStreamWithOptions(strings.NewReader(tc.stream), &out, "msg_public", "public-model", AnthropicRelayOptions{
					BeforeTerminal: tc.hook, HideUpstreamIdentity: true, HideCacheWrites: hideWrites,
				})
				if err != nil {
					t.Fatal(err)
				}
				if result.Usage == nil || result.Usage.CacheCreationInputTokens != 2000 || result.Usage.CacheCreation1hInputTokens != 2000 || result.Usage.CacheReadInputTokens != 6034 {
					t.Fatalf("hideWrites=%t: settlement usage = %+v", hideWrites, result.Usage)
				}
				got := out.String()
				if strings.Contains(got, "msg_03") || strings.Contains(got, "claude-haiku") || !strings.Contains(got, `"cache_read_input_tokens":6034`) || !strings.Contains(got, `"output_tokens":10`) || !strings.Contains(got, "event: message_stop") {
					t.Fatalf("hideWrites=%t: hidden relay output:\n%s", hideWrites, got)
				}
				if tc.hook != nil && !strings.Contains(got, `"cost_microdollars":7`) {
					t.Fatalf("hideWrites=%t: terminal hook's field missing:\n%s", hideWrites, got)
				}
				if wrote := strings.Contains(got, "cache_creation"); wrote == hideWrites {
					t.Fatalf("hideWrites=%t: cache writes published = %t:\n%s", hideWrites, wrote, got)
				}
			}
		})
	}
}
