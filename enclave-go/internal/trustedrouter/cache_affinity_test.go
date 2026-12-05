package trustedrouter

import (
	"encoding/json"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestCacheAffinityIsTenantScopedAndOpeningConversationStable(t *testing.T) {
	r := &qtypes.OpenAIChatRequest{Model: "test", Messages: []qtypes.OpenAIChatMessage{
		{Role: "system", Content: "private instructions"}, {Role: "user", Content: "private first question"},
	}}
	key, explicit := cacheAffinity("tenant-one", r, "chat.completions")
	if len(key) != 64 || explicit {
		t.Fatal("expected opaque implicit key")
	}
	r.Messages = append(r.Messages, qtypes.OpenAIChatMessage{Role: "assistant", Content: "answer"}, qtypes.OpenAIChatMessage{Role: "user", Content: "next question"})
	if next, _ := cacheAffinity("tenant-one", r, "responses"); next != key {
		t.Fatal("conversation changed its affinity")
	}
	if other, _ := cacheAffinity("tenant-two", r, "responses"); other == key {
		t.Fatal("cross-tenant affinity")
	}
	r.SessionID = "session"
	r.PromptCacheKey = "cache"
	session, explicit := cacheAffinity("tenant-one", r, "responses")
	if !explicit || session == key {
		t.Fatal("session must take precedence")
	}
	r.PromptCacheKey = "other-cache"
	if next, _ := cacheAffinity("tenant-one", r, "responses"); next != session {
		t.Fatal("cache key overrode session")
	}
	if next, _ := cacheAffinity("tenant-one", r, "images"); next != "" {
		t.Fatal("media affinity is unsupported")
	}
	r.Provider = &qtypes.ProviderRouting{Order: qtypes.StringList{"tinfoil"}}
	if next, _ := cacheAffinity("tenant-one", r, "responses"); next != "" {
		t.Fatal("explicit provider order must win")
	}
}

func TestCacheAffinityWireContainsNoOpeningContentAndIsNotPersisted(t *testing.T) {
	r := &qtypes.OpenAIChatRequest{Model: "test", PromptCacheKey: "private-cache-key"}
	body := chatAuthorizeBody(&Client{}, "tenant", "idem", false, r, "chat.completions")
	encoded, _ := json.Marshal(body)
	if _, ok := body["cache_affinity_key"]; !ok || strings.Contains(string(encoded), "private-cache-key") {
		t.Fatalf("unsafe metadata: %s", encoded)
	}
	auth := Authorization{cacheAffinityKey: "opaque", cacheAffinityExplicit: true}
	encoded, _ = json.Marshal(auth)
	if strings.Contains(string(encoded), "opaque") || strings.Contains(string(encoded), "affinity") {
		t.Fatal("affinity leaked into durable authorization serialization")
	}
}

func TestPerformancePreferencesPreservedAndCannotUseLocalLease(t *testing.T) {
	r := &qtypes.OpenAIChatRequest{Model: "test", Stream: true, Provider: &qtypes.ProviderRouting{Usage: "credits", PreferredMaxLatency: 2.0, PreferredMinThroughput: map[string]any{"p90": 30.0}}}
	body := chatAuthorizeBody(&Client{}, "tenant", "idem", false, r, "chat.completions")
	encoded, _ := json.Marshal(body)
	if !strings.Contains(string(encoded), `"preferred_max_latency":2`) || !strings.Contains(string(encoded), `"preferred_min_throughput":{"p90":30}`) {
		t.Fatal("routing preferences disappeared")
	}
	if admissionWireMissReason(r) != "unsupported_provider_preferences" {
		t.Fatal("local admission ignored performance preferences")
	}
}

func TestCacheAffinityHashesTextPartListsAndSkipsMedia(t *testing.T) {
	partsRequest := func(raw string) *qtypes.OpenAIChatRequest {
		t.Helper()
		var r qtypes.OpenAIChatRequest
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			t.Fatal(err)
		}
		return &r
	}
	cached := partsRequest(`{"model":"m","messages":[
		{"role":"system","content":[{"type":"text","text":"private instructions","cache_control":{"type":"ephemeral"}}]},
		{"role":"user","content":[{"type":"text","text":"private first question"}]}]}`)
	key, explicit := cacheAffinity("tenant-one", cached, "chat.completions")
	if len(key) != 64 || explicit {
		t.Fatal("text-part list must get an implicit key")
	}
	cached.Messages = append(cached.Messages, qtypes.OpenAIChatMessage{Role: "assistant", Content: "answer"})
	if next, _ := cacheAffinity("tenant-one", cached, "chat.completions"); next != key {
		t.Fatal("later turns changed the affinity")
	}
	// cache_control markers are not part of the key; only the texts are.
	unmarked := partsRequest(`{"model":"m","messages":[
		{"role":"system","content":[{"type":"text","text":"private instructions"}]},
		{"role":"user","content":[{"type":"text","text":"private first question"}]}]}`)
	if next, _ := cacheAffinity("tenant-one", unmarked, "chat.completions"); next != key {
		t.Fatal("cache_control marker changed the affinity")
	}
	asStrings := &qtypes.OpenAIChatRequest{Model: "m", Messages: []qtypes.OpenAIChatMessage{
		{Role: "system", Content: "private instructions"}, {Role: "user", Content: "private first question"},
	}}
	if next, _ := cacheAffinity("tenant-one", asStrings, "chat.completions"); next == key {
		t.Fatal("string and part-list content must not share a key")
	}
	typed := &qtypes.OpenAIChatRequest{Model: "m", Messages: []qtypes.OpenAIChatMessage{
		{Role: "user", Content: []qtypes.ChatContentPart{{Type: "text", Text: "a"}, {Type: "text", Text: "b"}}},
	}}
	if next, _ := cacheAffinity("tenant-one", typed, "chat.completions"); len(next) != 64 {
		t.Fatal("typed text parts must get a key")
	}
	for _, raw := range []string{
		`{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"q"},{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}]}`,
		`{"model":"m","messages":[{"role":"user","content":[]}]}`,
		`{"model":"m","messages":[{"role":"user","content":[{"type":"text"}]}]}`,
		`{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"q","image_url":{"url":"https://example.com/a.png"}}]}]}`,
	} {
		if next, _ := cacheAffinity("tenant-one", partsRequest(raw), "chat.completions"); next != "" {
			t.Fatalf("no implicit key expected for %s", raw)
		}
	}
	typedImage := &qtypes.OpenAIChatRequest{Model: "m", Messages: []qtypes.OpenAIChatMessage{
		{Role: "user", Content: []qtypes.ChatContentPart{{Type: "text", Text: "a"}, {Type: "image_url", ImageURL: &qtypes.ChatImageURL{URL: "https://example.com/a.png"}}}},
	}}
	if next, _ := cacheAffinity("tenant-one", typedImage, "chat.completions"); next != "" {
		t.Fatal("media parts must disable implicit affinity")
	}
	manyEmpty := make([]qtypes.ChatContentPart, cacheAffinityPartLimit+1)
	for i := range manyEmpty {
		manyEmpty[i] = qtypes.ChatContentPart{Type: "text"}
	}
	if next, _ := cacheAffinity("tenant-one", &qtypes.OpenAIChatRequest{Model: "m", Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: manyEmpty}}}, "chat.completions"); next != "" {
		t.Fatal("too many parts must not be hashed")
	}
	huge := &qtypes.OpenAIChatRequest{Model: "m", Messages: []qtypes.OpenAIChatMessage{
		{Role: "user", Content: []qtypes.ChatContentPart{{Type: "text", Text: strings.Repeat("x", cacheAffinityTextLimit)}, {Type: "text", Text: "y"}}},
	}}
	if next, _ := cacheAffinity("tenant-one", huge, "chat.completions"); next != "" {
		t.Fatal("oversized text parts must not be hashed")
	}
}
