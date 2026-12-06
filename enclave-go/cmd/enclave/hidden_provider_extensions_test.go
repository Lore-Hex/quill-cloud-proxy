package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// providerSourceLabel is a translated provider's own label for where a
// search result came from.
const providerSourceLabel = "provider-index-identity-x"

// providerExtensionsStream is a native stream whose terminal event carries
// the extensions a translated provider adds: search results, each labeled
// with the provider's source, and a routing decision.
const providerExtensionsStream = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_ext\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"m\",\"usage\":{\"input_tokens\":14,\"output_tokens\":1}}}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Answer [1].\"}}\n\n" +
	"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":6},\"trustedrouter_citations\":[\"https://example.com/a\"],\"trustedrouter_search_results\":[{\"title\":\"A\",\"url\":\"https://example.com/a\",\"source\":\"" + providerSourceLabel + "\"}],\"trustedrouter_decision\":{\"confidence\":0.9}}\n\n" +
	"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

// A chat reply on a route that hides what serves it, streamed or not,
// carries no search result's source and no routing decision: each is a
// provider's own extension, and only one provider sends a decision. The
// result itself stays, and a public route carries both extensions.
func TestHiddenChatRoutesPublishNoProviderExtensions(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	originalQueue := settlementRetries
	t.Cleanup(func() { settlementRetries = originalQueue })
	for _, stream := range []bool{false, true} {
		for _, access := range []string{"public", "private-proxy", "custom-model"} {
			t.Run(fmt.Sprintf("%s/stream=%t", access, stream), func(t *testing.T) {
				run := runIdentityRequest(t, access, "chat.completions", stream, rawMessagesStream(providerExtensionsStream))
				body := string(run.body)
				hidden := access != "public"
				if run.status != 200 || len(run.settle) != 1 || !strings.Contains(body, `"url":"https://example.com/a"`) {
					t.Fatalf("status %d, %d settles:\n%s", run.status, len(run.settle), body)
				}
				if strings.Contains(body, providerSourceLabel) == hidden || strings.Contains(body, `"decision"`) == hidden {
					t.Fatalf("hidden=%t reply:\n%s", hidden, body)
				}
			})
		}
	}
}

// A chat web search reply on a route that hides what serves it drops the
// final model's provider labels from its results and keeps the gateway's
// own search engine label, whether the final call hides its route itself or
// continues a step that does. A public route keeps both labels.
func TestHiddenWebSearchChatProviderSources(t *testing.T) {
	hiddenAuth, _ := identityAuthorization("private-proxy")
	for name, tc := range map[string]struct {
		final  fusionCallResult
		hidden bool
	}{
		"public":    {fusionCallResult{Authorization: costReportingAuthorization()}, false},
		"hidden":    {fusionCallResult{Authorization: hiddenAuth}, true},
		"inherited": {fusionCallResult{Authorization: costReportingAuthorization(), InheritedVisibility: hiddenAuth}, true},
	} {
		tc.final.Result = adapter.StreamResult{
			Text: "Answer [1].", FinishReason: "stop", Usage: &adapter.StreamUsage{},
			Citations:     []string{"https://example.com/a"},
			SearchResults: []types.ProviderSearchResult{{Title: "A", URL: "https://example.com/a", Source: providerSourceLabel}},
		}
		outcome := responsesWebSearchOutcome{SearchEngine: "exa", Final: tc.final, WebCalls: []types.ResponseWebSearchCall{{
			ID: "ws_1", Sources: []types.ResponseWebSearchSource{{Title: "B", URL: "https://example.com/b"}},
		}}}
		_, results := chatWebSearchProvenance(outcome)
		if len(results) != 2 || results[0].URL != "https://example.com/a" || (results[0].Source == providerSourceLabel) == tc.hidden || results[1].Source != "exa" {
			t.Fatalf("%s: results %+v", name, results)
		}
		var out bytes.Buffer
		serveChatWebSearchJSON(&out, "chatcmpl-identity", "m", outcome, &types.OpenAIChatRequest{Model: "m"})
		if bytes.Contains(out.Bytes(), []byte(providerSourceLabel)) == tc.hidden || !bytes.Contains(out.Bytes(), []byte(`"source":"exa"`)) {
			t.Fatalf("%s: reply %s", name, out.Bytes())
		}
		if tc.final.Result.SearchResults[0].Source != providerSourceLabel {
			t.Fatalf("%s: the call's own result changed", name)
		}
	}
}
