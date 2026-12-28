package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type tierStreamProvider struct {
	tier    string
	missing bool
	fail    bool
}

func (p tierStreamProvider) InvokeStreaming(_ context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	if p.fail {
		return fmt.Errorf("provider failure")
	}
	usage := map[string]any{"input_tokens": 2, "output_tokens": 2}
	if p.tier != "" {
		usage["service_tier"] = p.tier
	}
	if p.missing {
		usage = nil
	}
	for _, event := range []map[string]any{
		{"type": "message_start", "message": map[string]any{"id": "msg_shadow", "type": "message", "role": "assistant", "model": "fixture", "content": []any{}, "usage": usage}},
		{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": "Hello world"}},
		{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn"}, "usage": usage},
		{"type": "message_stop"},
	} {
		raw, _ := json.Marshal(event)
		if _, err := fmt.Fprintf(out, "event: %s\ndata: %s\n\n", event["type"], raw); err != nil {
			return err
		}
	}
	return nil
}

// Only nondeterministic clock fields and random ID suffixes are normalized; every frame, usage,
// settlement field, ordering and terminator remains part of the frozen oracle.
var transcriptClockFields = regexp.MustCompile(`"(?:created|created_at|completed_at)":\d+|"(?:elapsed_seconds|first_token_seconds)":(?:\d+\.?\d*(?:[eE][+-]?\d+)?)`)

var transcriptRandomIDs = regexp.MustCompile(`(chatcmpl-|resp_|msg_)[0-9a-f]{32}`)

func normalizeTranscriptClocks(s string) string {
	s = transcriptRandomIDs.ReplaceAllString(s, "${1}00000000000000000000000000000000")
	return transcriptClockFields.ReplaceAllStringFunc(s, func(v string) string { return strings.SplitN(v, ":", 2)[0] + ":0" })
}

// TestStreamTranscriptsMatchFrozenMain compares every byte of a streamed reply,
// and the settle or refund that follows it, with transcripts captured from an
// earlier main (testdata/stream_main/provenance.json), for each service tier a
// provider can report.
func TestStreamTranscriptsMatchFrozenMain(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	t.Setenv("QUILL_TERMINATE_AT_CAP", "off")
	t.Setenv("TR_ASYNC_SETTLE_NEGOTIATE", "off")
	for _, route := range []string{"chat.completions", "responses"} {
		for _, requested := range []string{"default", "priority"} {
			for _, tier := range []string{"absent", "default", "standard", "priority", "flex", "batch", "scale", "unknown", "oversized", "missing", "failure"} {
				t.Run(route+"/"+requested+"/"+tier, func(t *testing.T) {
					reported := tier
					if tier == "absent" || tier == "missing" || tier == "failure" {
						reported = ""
					}
					if tier == "oversized" {
						reported = strings.Repeat("x", 10000)
					}
					response := map[string]any{"authorization_id": "auth-v1", "generation_id": "gen-c7a73498dd8a5d59a705f482070c9e56", "invocation_nonce": "nonce-v1", "workspace_id": "ws-v1", "api_key_hash": "key-v1", "credit_reservation_id": "res-v1", "model": "openai/billing-v1", "provider": "openai", "endpoint_id": "openai/billing-v1@openai/prepaid", "usage_type": "Credits", "settlement_ticket": "opaque", "async_eligible": true}
					var settleBody string
					settles := 0
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == "/internal/gateway/authorize" {
							_ = json.NewEncoder(w).Encode(map[string]any{"data": response})
							return
						}
						expectedPath := "/internal/gateway/settle"
						if tier == "failure" {
							expectedPath = "/internal/gateway/refund"
						}
						if r.URL.Path != expectedPath {
							t.Errorf("unexpected %s", r.URL.Path)
							w.WriteHeader(500)
							return
						}
						settles++
						raw, _ := io.ReadAll(r.Body)
						settleBody = normalizeTranscriptClocks(string(raw))
						if r.Header.Get("X-TR-Settlement-Mode") != "" {
							t.Error("settlement mode header while negotiation is off")
						}
						_, _ = io.WriteString(w, `{"data":{"settled":true,"cost_microdollars":4,"generation_id":"gen-c7a73498dd8a5d59a705f482070c9e56"}}`)
					}))
					defer server.Close()
					gateway := trustedrouter.New(server.URL, "test", server.Client())
					req := &types.OpenAIChatRequest{Model: "openai/billing-v1", Stream: true, IdempotencyKey: "stream-shadow", ServiceTier: requested, StreamOptions: &types.ChatStreamOptions{IncludeUsage: true}}
					auth, err := gateway.AuthorizeWithRoute(t.Context(), "key", req, route)
					if err != nil {
						t.Fatal(err)
					}
					if gateway.AsyncSettlementNegotiated(auth) {
						t.Fatal("bound an asynchronous settlement while negotiation is off")
					}
					var out bytes.Buffer
					serveStreaming(withRequestReceived(t.Context(), time.Now()), &out, tierStreamProvider{tier: reported, missing: tier == "missing", fail: tier == "failure"}, req, &types.AnthropicMessagesRequest{}, []llm.InvokeOptions{{Model: auth.Model, Provider: auth.Provider, EndpointID: auth.EndpointID}}, gateway, auth, nil, time.Now(), nil, route, "shadow-stream", auth.Model)
					server.Close()
					if settles != 1 {
						t.Fatalf("settles=%d", settles)
					}
					transcript := normalizeTranscriptClocks(out.String()) + "\nLEGACY SETTLE\n" + settleBody
					frozen, err := os.ReadFile(filepath.Join("testdata", "stream_main", route+"_"+requested+"_"+tier+".txt"))
					if err != nil {
						t.Fatal(err)
					}
					want := string(frozen)
					if route == "chat.completions" && tier != "failure" {
						want = transcriptWithRouting(t, want)
					}
					if tier != "failure" {
						want = transcriptWithFinalCostStatus(t, want)
					}
					// A provider that reported no usage leaves main's bytes.
					if tier != "failure" && tier != "missing" {
						want = transcriptWithUsageCache(t, want)
					}
					if transcript != want {
						t.Fatalf("stream or settle body differs from frozen main\ngot %s\nwant %s", transcript, want)
					}
				})
			}
		}
	}
}

// Keep the pinned main transcripts intact. Only the explicitly expected
// routing extension and its HTTP chunk length may differ from those bytes.
func transcriptWithRouting(t *testing.T, frozen string) string {
	t.Helper()
	// Clock normalization shortened JSON values without rewriting chunk lengths,
	// so these frozen transcripts are not directly HTTP-decodable. Retain that
	// offset and increase only the usage chunk's length by the exact addition.
	framePattern := regexp.MustCompile(`(?m)^([0-9a-f]+)\r\ndata: (\{[^\r\n]*\})\n\n\r\n`)
	usageChunks := 0
	updated := framePattern.ReplaceAllStringFunc(frozen, func(frame string) string {
		parts := framePattern.FindStringSubmatch(frame)
		var payload map[string]any
		if err := json.Unmarshal([]byte(parts[2]), &payload); err != nil {
			t.Fatal(err)
		}
		usage, ok := payload["usage"].(map[string]any)
		if !ok {
			return frame
		}
		roundTrip, err := json.Marshal(payload)
		if err != nil || string(roundTrip) != parts[2] {
			t.Fatal("JSON round trip changed frozen usage bytes")
		}
		if _, exists := usage["provider_usage"]; exists {
			t.Fatal("frozen transcript already has routing metadata")
		}
		usage["provider_usage"] = map[string]any{
			"router": "direct", "selected_model": "openai/billing-v1", "selected_provider": "openai",
			"selected_endpoint": "openai/billing-v1@openai/prepaid", "fallback_candidate_count": 1,
			"upstream_attempt_count": 1, "fallback_attempt_count": 0, "contains_prompt_or_completion": false,
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		length, err := strconv.ParseInt(parts[1], 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		usageChunks++
		return fmt.Sprintf("%x\r\ndata: %s\n\n\r\n", length+int64(len(encoded)-len(parts[2])), encoded)
	})
	if usageChunks != 1 {
		t.Fatal("frozen usage is not unique")
	}
	return updated
}

// Keep historical oracle bytes pinned. These fixtures return a finalized
// settlement; assert only the deliberate additive cost-status extension.
func transcriptWithFinalCostStatus(t *testing.T, frozen string) string {
	t.Helper()
	pattern := regexp.MustCompile(`(?m)^([0-9a-f]+)\r\n((?:event: [^\n]+\n)?data: )?(\{[^\r\n]*\})(\n\n)?\r\n`)
	changed := 0
	updated := pattern.ReplaceAllStringFunc(frozen, func(frame string) string {
		parts := pattern.FindStringSubmatch(frame)
		var payload map[string]any
		if err := json.Unmarshal([]byte(parts[3]), &payload); err != nil {
			t.Fatal(err)
		}
		container := payload
		if response, ok := payload["response"].(map[string]any); ok {
			container = response
		}
		usage, ok := container["usage"].(map[string]any)
		if !ok || usage["cost_microdollars"] == nil {
			return frame
		}
		if _, exists := usage["cost_status"]; exists {
			t.Fatal("frozen transcript already has cost status")
		}
		usage["cost_status"] = "final"
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		length, err := strconv.ParseInt(parts[1], 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		changed++
		return fmt.Sprintf("%x\r\n%s%s%s\r\n", length+int64(len(encoded)-len(parts[3])), parts[2], encoded, parts[4])
	})
	if changed != 1 {
		t.Fatalf("expected one finalized usage extension, got %d", changed)
	}
	return updated
}

// usage.cache is the one addition to the frozen frames: a Messages-wire
// provider that was sent no marker and cached nothing. It goes first in its
// usage object, whose keys are sorted, so it is put in as text: no other byte
// of the frame passes through JSON. The LEGACY SETTLE body has no such frame.
func transcriptWithUsageCache(t *testing.T, frozen string) string {
	t.Helper()
	const cache = `"cache":{"cache_write_tokens":0,"cached_tokens":0,"estimated_expires_at":null,"mode":"none","status":"none","ttl_seconds":null,"ttl_source":null},`
	pattern := regexp.MustCompile(`(?m)^([0-9a-f]+)(\r\n(?:data: )?\{[^\r\n]*"usage":\{)`)
	frames := pattern.FindAllStringSubmatch(frozen, -1)
	if len(frames) != 1 || strings.Contains(frozen, `"cache":`) {
		t.Fatalf("want one usage frame without cache metadata, got %d", len(frames))
	}
	length, err := strconv.ParseInt(frames[0][1], 16, 64)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Replace(frozen, frames[0][0], fmt.Sprintf("%x%s%s", length+int64(len(cache)), frames[0][2], cache), 1)
}

func TestStreamTranscriptPins(t *testing.T) {
	raw, err := os.ReadFile("testdata/stream_main/provenance.json")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "37c89837a8a4a50d9a64fb8facd6dda34905c988d68847ed9a773ac4f24bbc51" {
		t.Fatal("frozen provenance changed")
	}
	var manifest struct {
		Files map[string]string `json:"files"`
	}
	if err = json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Files) != 44 {
		t.Fatal("stream oracle coverage changed")
	}
	for name, want := range manifest.Files {
		raw, err = os.ReadFile(filepath.Join("testdata", "stream_main", name))
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(raw)) != want {
			t.Fatal(name)
		}
	}
}
