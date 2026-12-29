package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/billingv1"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

var cacheTestReceived = time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)

// cacheTestIngress is when served requests came in. The end of an answer counts
// from there too, so it is not in the past.
var cacheTestIngress = time.Now().UTC().Add(time.Hour)

const (
	fiveMinuteMarker = `{"type":"ephemeral"}`
	oneHourMarker    = `{"type":"ephemeral","ttl":"1h"}`
)

// markedRequest is a native request with one marked block for each marker.
func markedRequest(t *testing.T, markers ...string) *types.AnthropicMessagesRequest {
	t.Helper()
	blocks := []string{`{"type":"text","text":"q"}`}
	for _, marker := range markers {
		blocks = append(blocks, `{"type":"text","text":"x","cache_control":`+marker+`}`)
	}
	return nativeRequest(t, `"messages":[{"role":"user","content":[`+strings.Join(blocks, ",")+`]}]`)
}

func nativeRequest(t *testing.T, fields string) *types.AnthropicMessagesRequest {
	t.Helper()
	var native adapter.AnthropicNativeRequest
	if err := json.Unmarshal([]byte(`{"model":"m","max_tokens":8,`+fields+`}`), &native); err != nil {
		t.Fatal(err)
	}
	sent, err := adapter.MessagesToAnthropic(&native)
	if err != nil {
		t.Fatal(err)
	}
	return sent
}

func chatRequest(t *testing.T, raw string) *types.OpenAIChatRequest {
	t.Helper()
	var req types.OpenAIChatRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatal(err)
	}
	return &req
}

// Every key is always present, the mode is what the winning route really was
// sent, and no lifetime is longer than the provider is known to have granted.
func TestCacheInfo(t *testing.T) {
	const fiveMinutes, oneHour = "2026-12-05T15:05:00Z", "2026-12-05T16:00:00Z"
	for _, tc := range []struct {
		name          string
		reported      adapter.StreamUsage
		markers       []string
		otherWire     bool
		status        string
		mode, ttl     any
		source, until any
	}{
		{name: "nothing cached", markers: []string{fiveMinuteMarker}, status: "none", mode: "explicit"},
		{name: "read only, whatever was asked or split", reported: adapter.StreamUsage{CacheReadInputTokens: 9, CacheCreation5mInputTokens: 7}, markers: []string{fiveMinuteMarker}, status: "hit", mode: "explicit"},
		{name: "write, no split, default markers", reported: adapter.StreamUsage{CacheCreationInputTokens: 7}, markers: []string{fiveMinuteMarker}, status: "write", mode: "explicit", ttl: 300, source: "request", until: fiveMinutes},
		{name: "write, no split, stated 5m", reported: adapter.StreamUsage{CacheCreationInputTokens: 7}, markers: []string{`{"type":"ephemeral","ttl":"5m"}`}, status: "write", mode: "explicit", ttl: 300, source: "request", until: fiveMinutes},
		{name: "write, no split, one hour asked", reported: adapter.StreamUsage{CacheCreationInputTokens: 7}, markers: []string{oneHourMarker}, status: "write", mode: "explicit"},
		{name: "write, no split, mixed markers", reported: adapter.StreamUsage{CacheCreationInputTokens: 7}, markers: []string{oneHourMarker, fiveMinuteMarker}, status: "write", mode: "explicit"},
		{name: "write, no split, mixed the other way", reported: adapter.StreamUsage{CacheCreationInputTokens: 7}, markers: []string{fiveMinuteMarker, oneHourMarker}, status: "write", mode: "explicit"},
		{name: "write, no split, unreadable ttl", reported: adapter.StreamUsage{CacheCreationInputTokens: 7}, markers: []string{`{"type":"ephemeral","ttl":3600}`}, status: "write", mode: "explicit"},
		{name: "all one hour", reported: adapter.StreamUsage{CacheReadInputTokens: 9, CacheCreationInputTokens: 7, CacheCreation1hInputTokens: 7}, markers: []string{fiveMinuteMarker}, status: "hit_and_write", mode: "explicit", ttl: 3600, source: "provider", until: oneHour},
		{name: "all five minutes", reported: adapter.StreamUsage{CacheCreationInputTokens: 7, CacheCreation5mInputTokens: 7}, markers: []string{oneHourMarker}, status: "write", mode: "explicit", ttl: 300, source: "provider", until: fiveMinutes},
		{name: "mixed split", reported: adapter.StreamUsage{CacheCreationInputTokens: 7, CacheCreation1hInputTokens: 4, CacheCreation5mInputTokens: 3}, markers: []string{fiveMinuteMarker}, status: "write", mode: "explicit"},
		{name: "split short of the total, 1h", reported: adapter.StreamUsage{CacheCreationInputTokens: 7, CacheCreation1hInputTokens: 4}, markers: []string{fiveMinuteMarker}, status: "write", mode: "explicit"},
		{name: "split short of the total, 5m", reported: adapter.StreamUsage{CacheCreationInputTokens: 7, CacheCreation5mInputTokens: 3}, markers: []string{fiveMinuteMarker}, status: "write", mode: "explicit"},
		{name: "split over the total, 1h", reported: adapter.StreamUsage{CacheCreationInputTokens: 7, CacheCreation1hInputTokens: 7, CacheCreation5mInputTokens: 1}, markers: []string{fiveMinuteMarker}, status: "write", mode: "explicit"},
		{name: "split over the total, 5m", reported: adapter.StreamUsage{CacheCreationInputTokens: 7, CacheCreation1hInputTokens: 1, CacheCreation5mInputTokens: 7}, markers: []string{fiveMinuteMarker}, status: "write", mode: "explicit"},
		{name: "no marker", status: "none", mode: "none"},
		{name: "a marker of no known type", markers: []string{`{"type":"persistent"}`, `"ephemeral"`, `null`}, status: "none", mode: "none"},
		{name: "a hit without a marker", reported: adapter.StreamUsage{CacheReadInputTokens: 9}, status: "hit"},
		{name: "a write without a marker", reported: adapter.StreamUsage{CacheCreationInputTokens: 7, CacheCreation1hInputTokens: 7}, status: "write"},
		// The same Claude request on an OpenAI-compatible host, which drops the
		// markers, so no lifetime follows from them.
		{name: "another wire", otherWire: true, reported: adapter.StreamUsage{CacheReadInputTokens: 9, CacheCreationInputTokens: 7}, markers: []string{fiveMinuteMarker}, status: "hit_and_write", mode: "implicit"},
		{name: "another wire, nothing cached", otherWire: true, markers: []string{fiveMinuteMarker}, status: "none", mode: "implicit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.reported.InputExcludesCache = !tc.otherWire
			received := cacheTestReceived.In(time.FixedZone("elsewhere", 3600))
			got := cacheInfo(tc.reported, cacheRequest{received: received, sent: markedRequest(t, tc.markers...)})
			want := map[string]any{
				"status": tc.status, "cached_tokens": tc.reported.CacheReadInputTokens, "cache_write_tokens": tc.reported.CacheCreationInputTokens,
				"mode": tc.mode, "ttl_seconds": tc.ttl, "ttl_source": tc.source, "estimated_expires_at": tc.until,
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("usage.cache = %v, want %v", got, want)
			}
		})
	}
}

// Markers are read from the request as it is sent, after translation, so one
// that never reaches the provider does not count.
func TestCacheMarkersAreThoseSent(t *testing.T) {
	const marked5m, marked1h = `{"type":"text","text":"x","cache_control":` + fiveMinuteMarker + `}`, `{"type":"text","text":"x","cache_control":` + oneHourMarker + `}`
	const plain, blank = `{"type":"text","text":"x"}`, `{"type":"text","text":" ","cache_control":` + oneHourMarker + `}`
	user := func(blocks string) string { return `"messages":[{"role":"user","content":[` + blocks + `]}]` }
	result := func(blocks string) string {
		return `{"type":"tool_result","tool_use_id":"t","content":[` + blocks + `]}`
	}
	document := func(blocks string) string {
		return `{"type":"document","source":{"type":"content","content":[` + blocks + `]}}`
	}
	call := `"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":%s,"tool_calls":[{"id":"t","type":"function","function":{"name":"f","arguments":"{}"}}]},{"role":"tool","tool_call_id":"t","content":%s}]`
	const tool = `"tools":[{"type":"function","function":{"name":"f","parameters":{}},"cache_control":` + oneHourMarker + `}],"messages":[{"role":"user","content":"hi"}]`
	for _, tc := range []struct {
		name, fields        string
		chat                bool
		marked, fiveMinutes bool
	}{
		{"native user block", user(plain + "," + marked5m), false, true, true},
		{"native system", `"system":[` + marked1h + `],"messages":[{"role":"user","content":"hi"}]`, false, true, false},
		{"native system and user", `"system":[` + marked1h + `],` + user(marked5m), false, true, false},
		{"native tool_result itself", user(`{"type":"tool_result","tool_use_id":"t","content":"x","cache_control":` + fiveMinuteMarker + `}`), false, true, true},
		{"nested in a tool_result", user(result(marked1h + "," + plain)), false, true, false},
		{"nested in a document", user(document(plain + "," + marked5m)), false, true, true},
		{"a document in a tool_result", user(result(document(marked1h))), false, true, false},
		{"blank text is not sent", user(blank + "," + plain), false, false, true},
		{"unmarked", user(plain), false, false, true},
		{"native tool definition", `"tools":[{"name":"f","input_schema":{},"cache_control":` + oneHourMarker + `}],` + user(plain), false, false, true},
		{"chat user part", user(marked5m), true, true, true},
		{"chat system part", `"messages":[{"role":"system","content":[` + marked1h + `]},{"role":"user","content":"hi"}]`, true, true, false},
		{"chat image part", user(`{"type":"image_url","image_url":{"url":"https://example.com/a.png"},"cache_control":` + oneHourMarker + `}`), true, true, false},
		{"chat blank text is not sent", user(blank + "," + plain), true, false, true},
		{"chat blank input_text is not sent", user(strings.Replace(blank, "text", "input_text", 1) + "," + plain), true, false, true},
		{"chat blank untyped text is not sent", user(strings.Replace(blank, `"type":"text",`, "", 1) + "," + plain), true, false, true},
		{"chat untyped text", user(strings.Replace(marked5m, `"type":"text",`, "", 1)), true, true, true},
		{"a document by reference", user(`{"type":"document","source":null,"cache_control":` + oneHourMarker + `},"x"`), false, true, false},
		{"chat tool message", fmt.Sprintf(call, `""`, "["+marked1h+"]"), true, true, false},
		{"chat assistant part with a tool call", fmt.Sprintf(call, "["+marked1h+"]", `"x"`), true, false, true},
		{"chat tool definition", tool, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent *types.AnthropicMessagesRequest
			if tc.chat {
				var err error
				if sent, err = adapter.ToAnthropic(chatRequest(t, `{"model":"m",`+tc.fields+`}`), "m"); err != nil {
					t.Fatal(err)
				}
			} else {
				sent = nativeRequest(t, tc.fields)
			}
			if marked, fiveMinutes := cacheMarkers(sent); marked != tc.marked || fiveMinutes != tc.fiveMinutes {
				t.Fatalf("marked = %t, five minutes = %t", marked, fiveMinutes)
			}
		})
	}
	// Typed parts, as a caller in this process may build them.
	parts := []types.ChatContentPart{{Type: "text", Text: " ", CacheControl: map[string]any{"type": "ephemeral", "ttl": "1h"}}, {Type: "text", Text: "x", CacheControl: map[string]any{"type": "ephemeral"}}}
	if marked, fiveMinutes := cacheMarkers(&types.AnthropicMessagesRequest{Messages: []types.AnthropicMessage{{Content: parts}}}); !marked || !fiveMinutes {
		t.Fatalf("typed parts: marked = %t, five minutes = %t", marked, fiveMinutes)
	}
	if marked, _ := cacheMarkers(nil); marked {
		t.Fatal("no request, yet a marker")
	}
}

// Nothing is added unless all of it is known: a public authorization, counts
// from the provider, and the time of ingress.
func TestAnnotateCacheFailsClosed(t *testing.T) {
	public := &trustedrouter.Authorization{Model: "m"}
	reported := &adapter.StreamUsage{InputTokens: 5, CacheReadInputTokens: 3, CacheCreationInputTokens: 4}
	request := cacheRequestFor(withRequestReceived(context.Background(), cacheTestReceived), nil)
	for _, tc := range []struct {
		name          string
		reported      *adapter.StreamUsage
		authorization *trustedrouter.Authorization
		request       cacheRequest
		added         bool
	}{
		{"public", reported, public, request, true},
		{"only input reported", &adapter.StreamUsage{InputTokens: 1}, public, request, true},
		{"only output reported", &adapter.StreamUsage{OutputTokens: 1}, public, request, true},
		{"only a read reported", &adapter.StreamUsage{CacheReadInputTokens: 1}, public, request, true},
		{"only a write reported", &adapter.StreamUsage{CacheCreationInputTokens: 1}, public, request, true},
		{"nothing reported", nil, public, request, false},
		{"empty usage reported", &adapter.StreamUsage{InputExcludesCache: true}, public, request, false},
		{"only a tier reported", &adapter.StreamUsage{ServiceTier: "flex", ReasoningTokens: 2}, public, request, false},
		{"no authorization", reported, nil, request, false},
		{"private proxy", reported, &trustedrouter.Authorization{HidePublicMetadata: true}, request, false},
		{"custom model", reported, &trustedrouter.Authorization{CustomModel: &trustedrouter.CustomModel{ID: "c"}}, request, false},
		{"no ingress", reported, public, cacheRequestFor(context.Background(), nil), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, chat := range []bool{true, false} {
				usage := map[string]any{"prompt_tokens": 5}
				annotateCache(usage, tc.reported, tc.authorization, tc.request, chat)
				if _, added := usage["cache"]; added != tc.added || !tc.added && len(usage) != 1 {
					t.Fatalf("usage = %v", usage)
				}
			}
		})
	}
	annotateCache(nil, reported, public, request, true) // no usage object: none is made
	// One count in a stream's frame is enough, whichever it is.
	for _, count := range []string{"input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"} {
		fields := map[string]any{count: 5}
		annotateTerminalCache(adapter.StreamTerminal{UsageFields: fields, Result: adapter.StreamResult{Usage: reported}}, public, request, "responses")
		if fields["cache"] == nil {
			t.Fatalf("no usage.cache beside %s", count)
		}
	}
	for _, tc := range []struct {
		name          string
		usage         map[string]any
		read, written int
		chat          bool
		want          any
	}{
		{"chat", map[string]any{}, 3, 4, true, map[string]any{"cached_tokens": 3, "cache_write_tokens": 4}},
		{"chat, nothing read", map[string]any{}, 0, 4, true, map[string]any{"cache_write_tokens": 4}},
		{"chat, nothing written", map[string]any{}, 3, 0, true, nil},
		{"chat, details there already", map[string]any{"prompt_tokens_details": map[string]any{"cached_tokens": 2, "audio_tokens": 1}}, 3, 4, true, map[string]any{"cached_tokens": 2, "audio_tokens": 1, "cache_write_tokens": 4}},
		{"not chat", map[string]any{}, 3, 4, false, nil},
	} {
		t.Run("details/"+tc.name, func(t *testing.T) {
			annotateCache(tc.usage, &adapter.StreamUsage{CacheReadInputTokens: tc.read, CacheCreationInputTokens: tc.written}, public, request, tc.chat)
			if got := tc.usage["prompt_tokens_details"]; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("prompt_tokens_details = %v, want %v", got, tc.want)
			}
		})
	}
}

func cacheEvent(name, fields string) string {
	return "event: " + name + "\ndata: {\"type\":\"" + name + "\"" + fields + "}\n\n"
}

const (
	cacheSplit   = `,"cache_creation":{"ephemeral_5m_input_tokens":2000,"ephemeral_1h_input_tokens":0}`
	cacheCounts  = `"input_tokens":14,"cache_read_input_tokens":6081,"cache_creation_input_tokens":2000` + cacheSplit
	openAICounts = `"input_tokens":1200,"output_tokens":6,"cache_read_input_tokens":1024`
)

// cacheWire is a provider's stream in the enclave's internal form. A start
// makes it Anthropic's own; the translators of other wires send none.
func cacheWire(start, text, end string) string {
	if start != "" {
		start = cacheEvent("message_start", `,"message":{"id":"msg_x","type":"message","role":"assistant","content":[],"model":"claude","stop_reason":null`+start+`}`)
	}
	return start + cacheEvent("content_block_delta", `,"index":0,"delta":{"type":"text_delta","text":"`+text+`"}`) +
		cacheEvent("message_delta", `,"delta":{"stop_reason":"end_turn","stop_sequence":null}`+end) + cacheEvent("message_stop", "")
}

var (
	anthropicCacheWire = cacheWire(`,"usage":{`+cacheCounts+`,"output_tokens":1}`, "Hello", `,"usage":{"output_tokens":6}`)
	openAICacheWire    = cacheWire("", "Hello", `,"usage":{`+openAICounts+`}`)
	// cutCacheWire reports usage, then more text than a lost heartbeat allows.
	cutCacheWire = cacheEvent("message_delta", `,"delta":{},"usage":{`+openAICounts+`}`) + cacheWire("", strings.Repeat("x", 1100), "")
)

// cacheCall is one request to a handler. ingress false is main: without it
// no reply gains anything.
type cacheCall struct {
	route  string // chat.completions, responses or messages
	mode   string // json, stream, stage-d, async or async-stage-d
	access string // public, private-proxy, custom-model or no-gateway
	wire   string
	cut    bool // the second heartbeat is refused
	optOut bool // no stream_options.include_usage
}

// cacheClocks are the parts of a settlement that differ from one run to the
// next, beyond normalizeTranscriptClocks'.
var cacheClocks = regexp.MustCompile(`"(?:request_id|cache_affinity_key|settlement_ticket)":"[^"]*"`)

func (c cacheCall) run(t *testing.T, ingress bool) (body, settled string) {
	t.Helper()
	const model = "anthropic/claude-test"
	async := strings.HasPrefix(c.mode, "async")
	stream, stageD := c.mode != "json", strings.HasSuffix(c.mode, "stage-d")
	onOff := map[bool]string{true: "on", false: "off"}
	t.Setenv("QUILL_TERMINATE_AT_CAP", "off")
	t.Setenv("QUILL_USAGE_HEARTBEAT", onOff[stageD])
	t.Setenv("TR_ASYNC_SETTLE_NEGOTIATE", onOff[async])
	originalQueue := settlementRetries
	defer func() { settlementRetries = originalQueue }()
	settlementRetries = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 100)}

	authorization := costReportingAuthorization()
	authorization.Model, authorization.CapMicro = model, 1_000_000
	hide := func() {
		switch c.access {
		case "private-proxy":
			authorization.HidePublicMetadata, authorization.ResponseModel = true, "private/proxy-model"
		case "custom-model":
			authorization.CustomModel, authorization.RequestedModel = &trustedrouter.CustomModel{ID: "custom/model"}, "custom/model"
		}
	}
	hide()
	authorized, provider := any(map[string]any{"data": authorization}), "openai"
	if async {
		if strings.Contains(c.wire, "message_start") {
			provider = "anthropic"
		}
		authorized = asyncAuthorizeResponse(t, c.route, provider, true, stageD)
	}
	var mu sync.Mutex
	heartbeats, settles := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		raw, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_ = json.NewEncoder(w).Encode(authorized)
		case trustedrouter.HeartbeatPath:
			if heartbeats++; c.cut && heartbeats > 1 {
				w.WriteHeader(409)
				_, _ = w.Write(enclaveStageDFixture(t, "rejection_stale_seq.json"))
				return
			}
			_, _ = w.Write(enclaveStageDFixture(t, "heartbeat_response_accepted.json"))
		case "/internal/gateway/settle":
			settles++
			settled = string(raw)
			if r.Header.Get("X-TR-Settlement-Mode") == "" {
				_, _ = io.WriteString(w, `{"data":{"cost_microdollars":3147,"disposition":"finalized"}}`)
				return
			}
			var sent struct {
				Terminal billingv1.TerminalEnvelope `json:"terminal"`
			}
			if err := json.Unmarshal(raw, &sent); err != nil {
				t.Error(err)
			}
			hash, err := billingv1.CanonicalHash(sent.Terminal)
			if err != nil {
				t.Error(err)
			}
			w.WriteHeader(202)
			_, _ = fmt.Fprintf(w, `{"data":{"acceptance":{"status":"accepted","payload_hash":%q,"settlement_status":"pending"},"trusted_router_settlement":{"v":1,"settlement_id":"auth-v1.settle","settlement_status":"pending","cost_microdollars":%d,"status_url":"/v1/settlements/auth-v1.settle","poll_after_ms":1000}}}`, hash, sent.Terminal.ChargeMicro)
		default:
			t.Errorf("unexpected call to %s", r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	defer server.Close()
	gateway := trustedrouter.New(server.URL, "test", server.Client())
	if stageD {
		signer, err := receipt.NewSigner()
		if err != nil {
			t.Fatal(err)
		}
		gateway.ConfigureStageDBoot(signer)
	}

	ctx := t.Context()
	if ingress {
		ctx = withRequestReceived(ctx, cacheTestIngress)
	}
	const marked = `[{"type":"text","text":"hi","cache_control":` + fiveMinuteMarker + `}]`
	req := chatRequest(t, fmt.Sprintf(`{"model":%q,"stream":%t,"stream_options":{"include_usage":%t},"messages":[{"role":"user","content":%s}]}`, model, stream, !c.optOut, marked))
	if async {
		var err error
		req.Model, req.IdempotencyKey = provider+"/billing-v1", "cache"
		if authorization, err = gateway.AuthorizeWithRoute(ctx, "key", req, c.route); err != nil {
			t.Fatal(err)
		}
		hide()
		if !gateway.AsyncSettlementNegotiated(authorization) {
			t.Fatal("async settlement was not negotiated")
		}
	}
	options := []llm.InvokeOptions{{Model: authorization.Model, Provider: authorization.Provider, EndpointID: authorization.EndpointID}}
	if c.access == "no-gateway" {
		gateway, authorization, options = nil, nil, nil
	}
	sent, err := adapter.ToAnthropic(req, model)
	if err != nil {
		t.Fatal(err)
	}
	var out asyncOutput
	upstream := rawMessagesStream(c.wire)
	switch {
	case c.route == "messages":
		native := fmt.Sprintf(`{"model":%q,"max_tokens":32,"stream":%t,"system":%s,"messages":[{"role":"user","content":"hi"}]}`, model, stream, marked)
		serveMessages(ctx, &out, upstream, []byte(native), gateway, nil, "key", "", "cache", requestAttributionHeaders{})
	case stream:
		serveStreaming(ctx, &out, upstream, req, sent, options, gateway, authorization, nil, time.Now(), nil, c.route, "cache", req.Model)
	case c.route == "responses":
		serveResponsesNonStreaming(ctx, &out, upstream, req, sent, options, gateway, authorization, nil, time.Now(), nil, "cache", req.Model)
	default:
		serveChatNonStreaming(ctx, &out, upstream, req, sent, options, gateway, authorization, nil, time.Now(), nil, "cache", req.Model)
	}
	response, raw := readRawHTTPResponse(t, []byte(out.String()))
	mu.Lock()
	defer mu.Unlock()
	if wantSettles := map[bool]int{true: 0, false: 1}[c.access == "no-gateway"]; response.StatusCode != 200 || settles != wantSettles {
		t.Fatalf("status %d, %d settles: %s", response.StatusCode, settles, raw)
	}
	if stageD != (heartbeats > 0) || c.cut != strings.Contains(string(raw), `"tr_finish_reason":"heartbeat_lost"`) {
		t.Fatalf("%d heartbeats: %s", heartbeats, raw)
	}
	if asyncSettled := strings.Contains(settled, `"terminal"`); asyncSettled != (async && !c.cut) {
		t.Fatalf("async settlement = %t: %s", asyncSettled, settled)
	}
	return normalizeTranscriptClocks(string(raw)), cacheClocks.ReplaceAllString(normalizeTranscriptClocks(settled), "")
}

// asyncAuthorizeResponse is the fixture's authorization for a request of route
// by provider. Only Anthropic's input count leaves out the cached tokens, and
// the price snapshot must agree for a stream to settle async.
func asyncAuthorizeResponse(t *testing.T, route, provider string, stream, stageD bool, fallbacks ...string) any {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	t.Setenv("TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS", `{"test":"router-fixture~`+base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))+`"}`)
	raw, err := os.ReadFile("../../internal/trustedrouter/testdata/async_settlement/authorize_v1_builder.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Claims   map[string]any
		Response struct {
			Data map[string]any `json:"data"`
		}
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	data := fixture.Response.Data
	model := provider + "/billing-v1"
	endpoint := model + "@" + provider + "/prepaid"
	if provider == "anthropic" {
		snapshot := data["billing_snapshot"].(map[string]any)
		candidates := snapshot["candidates"].([]any)
		routes := []any{map[string]any{"provider": provider, "model": model, "endpoint_id": endpoint, "usage_type": "Credits"}}
		for _, next := range fallbacks {
			route := map[string]any{"provider": next, "model": next + "/billing-v1", "endpoint_id": next + "/billing-v1@" + next + "/prepaid", "usage_type": "Credits"}
			candidate := maps.Clone(candidates[0].(map[string]any))
			candidate["provider"], candidate["model_id"], candidate["endpoint_id"] = route["provider"], route["model"], route["endpoint_id"]
			candidates, routes = append(candidates, candidate), append(routes, route)
		}
		candidate := candidates[0].(map[string]any)
		candidate["provider"], candidate["model_id"], candidate["endpoint_id"], candidate["prompt_convention"] = provider, model, endpoint, "excludes_cache"
		snapshot["candidates"] = candidates
		if len(fallbacks) > 0 {
			data["route_candidates"] = routes
		}
		raw, _ := json.Marshal(snapshot)
		parsed, err := billingv1.ParseSnapshot(raw)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := billingv1.CanonicalHash(parsed)
		if err != nil {
			t.Fatal(err)
		}
		data["billing_snapshot_hash"], fixture.Claims["snapshot_hash"] = hash, hash
	}
	fixture.Claims["streamed"], fixture.Claims["route_type"] = stream, route
	fixture.Claims["iat"], fixture.Claims["exp"] = time.Now().Unix()-1, time.Now().Unix()+299
	claims, _ := json.Marshal(fixture.Claims)
	signed := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"test","typ":"tr-async-settle-v1"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims)
	data["settlement_ticket"] = signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(signed)))
	data["stage_d"] = map[string]any{"eligible": stageD}
	for field, value := range map[string]string{"credit_reservation_id": "res-v1", "workspace_id": "ws-v1", "api_key_hash": "key-v1", "invocation_nonce": "nonce-v1", "usage_type": "Credits", "model": model, "provider": provider, "endpoint_id": endpoint} {
		data[field] = value
	}
	return fixture.Response
}

// withoutCache takes the two additions out of a reply, and returns usage.cache
// and prompt_tokens_details as they were. A chat stream that settles async has
// a second usage, which must give the same of both.
func withoutCache(t *testing.T, body string, chat bool) (rest string, cache, details any) {
	t.Helper()
	lines, seen := strings.Split(body, "\n"), 0
	for i, line := range lines {
		if !strings.Contains(line, `"usage":{`) {
			continue
		}
		prefix := line[:strings.Index(line, "{")]
		var payload map[string]any
		decoder := json.NewDecoder(strings.NewReader(line[len(prefix):]))
		decoder.UseNumber()
		if err := decoder.Decode(&payload); err != nil {
			t.Fatal(err)
		}
		holder := payload
		if response, ok := payload["response"].(map[string]any); ok {
			holder = response
		}
		usage, _ := holder["usage"].(map[string]any)
		if !chat && usage["cache"] == nil {
			continue
		}
		if seen++; seen > 1 && (!chat || !reflect.DeepEqual(usage["cache"], cache) || !reflect.DeepEqual(usage["prompt_tokens_details"], details)) {
			t.Fatalf("usage.cache differs, or is there twice: %s", body)
		}
		cache, details = usage["cache"], usage["prompt_tokens_details"]
		delete(usage, "cache")
		if fields, ok := details.(map[string]any); ok {
			kept := map[string]any{}
			for name, value := range fields {
				if name != "cache_write_tokens" {
					kept[name] = value
				}
			}
			usage["prompt_tokens_details"] = kept
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		lines[i] = prefix + string(encoded)
	}
	return strings.Join(lines, "\n"), cache, details
}

// A public reply gains usage.cache, a chat reply cache_write_tokens too, and
// is otherwise main's; what is settled is main's.
func TestUsageCacheIsAllAPublicReplyGains(t *testing.T) {
	expires := cacheTestIngress.Add(5 * time.Minute).Format(time.RFC3339)
	n := func(value int) json.Number { return json.Number(fmt.Sprint(value)) }
	explicit := map[string]any{"status": "hit_and_write", "cached_tokens": n(6081), "cache_write_tokens": n(2000), "mode": "explicit", "ttl_seconds": n(300), "ttl_source": "provider", "estimated_expires_at": expires}
	implicit := map[string]any{"status": "hit", "cached_tokens": n(1024), "cache_write_tokens": n(0), "mode": "implicit", "ttl_seconds": nil, "ttl_source": nil, "estimated_expires_at": nil}
	for _, route := range []string{"chat.completions", "responses", "messages"} {
		for _, mode := range []string{"json", "stream", "stage-d", "async", "async-stage-d"} {
			for wire, stream := range map[string]string{"anthropic": anthropicCacheWire, "openai": openAICacheWire} {
				if route == "messages" && mode != "json" && mode != "stream" {
					continue // it has no other mode
				}
				t.Run(route+"/"+mode+"/"+wire, func(t *testing.T) {
					call := cacheCall{route: route, mode: mode, access: "public", wire: stream}
					body, settled := call.run(t, true)
					mainBody, mainSettled := call.run(t, false)
					chat := route == "chat.completions"
					rest, cache, details := withoutCache(t, body, chat)
					mainRest, mainCache, _ := withoutCache(t, mainBody, chat)
					want, wantDetails := implicit, any(map[string]any{"cached_tokens": n(1024)})
					if wire == "anthropic" {
						want, wantDetails = explicit, map[string]any{"cached_tokens": n(6081), "cache_write_tokens": n(2000)}
					}
					if !chat {
						wantDetails = details // main's, as rest shows
					}
					if !reflect.DeepEqual(cache, any(want)) || !reflect.DeepEqual(details, wantDetails) {
						t.Fatalf("usage.cache = %v, details = %v: %s", cache, details, body)
					}
					if rest != mainRest || mainCache != nil || strings.Contains(mainBody, "cache_write_tokens") || strings.Contains(rest, `"cache":`) {
						t.Fatalf("the rest of the reply changed\ngot  %s\nmain %s", rest, mainRest)
					}
					// Every usage of a chat counts the whole prompt.
					prompt := map[string]string{"anthropic": `"prompt_tokens":8095,`, "openai": `"prompt_tokens":1200,`}[wire]
					usages := 1
					if strings.HasPrefix(mode, "async") {
						usages = 2
					}
					if chat && (strings.Count(body, `"usage":{`) != usages || strings.Count(body, prompt) != usages) {
						t.Fatalf("want %d usages, all with %s: %s", usages, prompt, body)
					}
					if settled != mainSettled {
						t.Fatalf("settlement changed\ngot  %s\nmain %s", settled, mainSettled)
					}
					// The five-minute count is for display: settlement is the same
					// without it.
					call.wire = strings.ReplaceAll(stream, cacheSplit, "")
					if _, unsplit := call.run(t, true); settled != unsplit {
						t.Fatalf("the split changed settlement\ngot     %s\nwithout %s", settled, unsplit)
					}
				})
			}
		}
	}
}

// Every other reply is main's, byte for byte, and so is its settlement.
func TestUsageCacheElsewhereIsMain(t *testing.T) {
	calls := map[string]cacheCall{}
	add := func(name string, call cacheCall) { calls[name+"/"+call.route+"/"+call.mode] = call }
	for _, route := range []string{"chat.completions", "responses", "messages"} {
		for _, mode := range []string{"json", "stream", "stage-d", "async", "async-stage-d"} {
			wire := anthropicCacheWire
			if route == "messages" && mode != "json" && mode != "stream" {
				continue
			}
			add("hidden", cacheCall{route: route, mode: mode, access: "private-proxy", wire: wire})
			if route != "messages" { // which refuses a custom model
				add("custom", cacheCall{route: route, mode: mode, access: "custom-model", wire: wire})
			}
			if mode != "json" && route == "chat.completions" {
				add("opted out of usage", cacheCall{route: route, mode: mode, access: "public", wire: wire, optOut: true})
			}
			if strings.HasSuffix(mode, "stage-d") {
				add("cut", cacheCall{route: route, mode: mode, access: "public", wire: cutCacheWire, cut: true})
			}
			if strings.HasPrefix(mode, "async") {
				continue // its settlement needs reported usage
			}
			add("no usage", cacheCall{route: route, mode: mode, access: "public", wire: cacheWire(`,"usage":null`, "Hello", "")})
			add("empty usage", cacheCall{route: route, mode: mode, access: "public", wire: cacheWire(`,"usage":{}`, "Hello", `,"usage":{}`)})
			add("only a tier", cacheCall{route: route, mode: mode, access: "public", wire: cacheWire(`,"usage":{"service_tier":"standard"}`, "Hello", `,"usage":{"service_tier":"standard"}`)})
			if mode != "stage-d" {
				add("no gateway", cacheCall{route: route, mode: mode, access: "no-gateway", wire: wire})
			}
		}
	}
	// The provider reported usage, though not in the frame that would gain it.
	for name, usage := range map[string]string{"absent": "", "null": `,"usage":null`, "empty": `,"usage":{}`, "countless": `,"usage":{"service_tier":"standard"}`} {
		calls["message_delta usage "+name] = cacheCall{route: "messages", mode: "stream", access: "public", wire: cacheWire(`,"usage":{`+cacheCounts+`}`, "Hello", usage)}
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			body, settled := call.run(t, true)
			mainBody, mainSettled := call.run(t, false)
			if body != mainBody || strings.Contains(body, `"cache":`) {
				t.Fatalf("the reply changed\ngot  %s\nmain %s", body, mainBody)
			}
			if settled != mainSettled {
				t.Fatalf("settlement changed\ngot  %s\nmain %s", settled, mainSettled)
			}
		})
	}
}

// A provider's CRLF blank lines leave several events in what the relay reads
// as one block. A hidden route publishes each, also when the last of them
// reports cache writes.
func TestHiddenMessagesStreamKeepsCoalescedEvents(t *testing.T) {
	lf := func(name, fields string) string { return cacheEvent(name, fields) }
	crlf := func(name, fields string) string { return strings.ReplaceAll(cacheEvent(name, fields), "\n", "\r\n") }
	wire := lf("message_start", `,"message":{"id":"msg_x","type":"message","role":"assistant","content":[],"model":"claude","stop_reason":null,"usage":{`+cacheCounts+`}}`) +
		crlf("content_block_start", `,"index":0,"content_block":{"type":"text","text":""}`) +
		crlf("content_block_delta", `,"index":0,"delta":{"type":"text_delta","text":"first"}`) +
		crlf("content_block_delta", `,"index":0,"delta":{"type":"text_delta","text":"second"}`) +
		strings.TrimSuffix(crlf("message_delta", `,"delta":{},"usage":{`+cacheCounts+`,"output_tokens":3}`), "\r\n\r\n") + "\n\n" +
		lf("message_delta", `,"delta":{"stop_reason":"end_turn"},"usage":{`+cacheCounts+`,"output_tokens":6}`) + lf("message_stop", "")
	body, _ := cacheCall{route: "messages", mode: "stream", access: "private-proxy", wire: wire}.run(t, true)
	var events []string
	for _, line := range strings.Split(body, "\n") {
		var event struct {
			Type  string
			Delta struct{ Text string }
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event) == nil {
			events = append(events, event.Type+event.Delta.Text)
		}
	}
	want := []string{"message_start", "content_block_start", "content_block_deltafirst", "content_block_deltasecond", "message_delta", "message_delta", "message_stop"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events = %v, want %v: %s", events, want, body)
	}
}

// A whole request gains usage.cache, and its estimate counts from when the
// enclave had read the request, before the first, slow call to the gateway.
func TestUsageCacheCountsFromIngress(t *testing.T) {
	const model = "anthropic/claude-test"
	const marked = `[{"type":"text","text":"hi","cache_control":` + fiveMinuteMarker + `}]`
	for path, fields := range map[string]string{
		"chat/completions": `"stream_options":{"include_usage":true},"messages":[{"role":"user","content":` + marked + `}]`,
		"responses":        `"input":[{"role":"user","content":` + strings.Replace(marked, "text", "input_text", 1) + `}]`, // its marker is not sent
		"messages":         `"max_tokens":8,"system":` + marked + `,"messages":[{"role":"user","content":"hi"}]`,
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", path, stream), onTestClock(func(t *testing.T) {
				var mu sync.Mutex
				var called time.Time
				router := withoutNetwork(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					if called.IsZero() {
						called = time.Now()
						if path != "responses" { // which has no estimate
							time.Sleep(1200 * time.Millisecond)
						}
					}
					mu.Unlock()
					var billed struct{ Tags map[string]string }
					_ = json.NewDecoder(r.Body).Decode(&billed)
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
						"authorization_id": "auth", "workspace_id": "workspace", "api_key_hash": "key", "model": model, "provider": "anthropic", "endpoint_id": model + "@anthropic/prepaid",
						"usage_type": "Credits", "limit_usage_type": "Credits", "request_metadata_version": 1, "tags": billed.Tags, "settled": true, "cost_microdollars": 12,
					}})
				}))
				// A safety identifier is bound to its key before the handler starts.
				body := fmt.Sprintf(`{"model":%q,"stream":%t,%s%s}`, model, stream, map[bool]string{true: `"safety_identifier":"account",`}[path != "messages"], fields)
				if !stream {
					body = strings.Replace(body, `"stream_options":{"include_usage":true},`, "", 1)
				}
				conn := newScriptedConn(fmt.Sprintf("POST /v1/%s HTTP/1.1\r\nAuthorization: Bearer sk-%s-%t\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", path, strings.ReplaceAll(path, "/", "-"), stream, len(body), body), nil)
				sent := time.Now()
				serveOne(context.Background(), conn, auth.New(nil), rawMessagesStream(anthropicCacheWire), nil, nil, trustedrouter.New("http://127.0.0.1:18080", "test", router), nil)
				response, raw := readRawHTTPResponse(t, conn.writes.Bytes())
				_, found, _ := withoutCache(t, string(raw), path == "chat/completions")
				cache, _ := found.(map[string]any)
				expires, _ := cache["estimated_expires_at"].(string)
				mu.Lock()
				low, high := sent.Truncate(time.Second).Add(5*time.Minute), called.Add(5*time.Minute)
				mu.Unlock()
				if path == "responses" {
					if cache["status"] != "hit_and_write" || cache["estimated_expires_at"] != nil {
						t.Fatalf("status %d, usage.cache = %v: %s", response.StatusCode, cache, raw)
					}
				} else if got, err := time.Parse(time.RFC3339, expires); err != nil || got.Before(low) || got.After(high) {
					t.Fatalf("status %d, estimated_expires_at = %q, want within [%s, %s]: %s", response.StatusCode, expires, low, high, raw)
				}
			}))
		}
	}
}
