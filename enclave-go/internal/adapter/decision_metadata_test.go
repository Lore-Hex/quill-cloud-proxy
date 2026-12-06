package adapter

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestChatWithoutProviderMetadataIsByteIdentical(t *testing.T) {
	var base, extended bytes.Buffer
	usage := &StreamUsage{InputTokens: 100, OutputTokens: 10, CacheReadInputTokens: 80}
	if err := WriteChatCompletionResponse(&base, "id", "model", "answer", "thinking", nil, 100, 10, usage, 123, "stop"); err != nil {
		t.Fatal(err)
	}
	if err := WriteChatCompletionResponseWithProviderMetadata(&extended, "id", "model", "answer", "thinking", nil, 100, 10, usage, 123, "stop", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(base.Bytes(), extended.Bytes()) {
		t.Fatal("ordinary response changed")
	}
}

func TestDecisionChunkWaitsForTerminalGate(t *testing.T) {
	native := "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"answer\"}}\n\n" +
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"trustedrouter_decision\":{\"confidence\":0.9}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	blocked := errors.New("terminal gate blocked")
	var out bytes.Buffer
	_, err := TransformStreamCaptureControlled(strings.NewReader(native), &out, "id", "model", false, nil, nil, &StreamControl{
		BeforeTerminal: func(terminal StreamTerminal) error {
			if terminal.Result.Decision["confidence"] != 0.9 {
				t.Fatal("terminal result lost decision")
			}
			return blocked
		},
	})
	if !errors.Is(err, blocked) || strings.Contains(out.String(), `"decision"`) || strings.Contains(out.String(), "[DONE]") {
		t.Fatalf("metadata bypassed terminal gate: %v %s", err, out.String())
	}
}

// A chat stream for a route that hides what serves it publishes no search
// result's source, the provider's own label for it, and no routing decision,
// which only one provider sends; the result keeps both for the caller, and a
// public route publishes both.
func TestChatStreamHiddenRouteDropsProviderExtensions(t *testing.T) {
	native := "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"answer [1]\"}}\n\n" +
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"trustedrouter_citations\":[\"https://example.com/a\"],\"trustedrouter_search_results\":[{\"title\":\"A\",\"url\":\"https://example.com/a\",\"source\":\"provider-index-x\"}],\"trustedrouter_decision\":{\"confidence\":0.9}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	for _, hide := range []bool{false, true} {
		var out bytes.Buffer
		result, err := TransformStreamCaptureControlled(strings.NewReader(native), &out, "id", "model", false, nil, nil, &StreamControl{HideUpstreamIdentity: hide})
		if err != nil {
			t.Fatal(err)
		}
		published := out.String()
		if strings.Contains(published, "provider-index-x") == hide || strings.Contains(published, `"decision"`) == hide ||
			!strings.Contains(published, `"url":"https://example.com/a"`) || !strings.Contains(published, `"title":"A"`) {
			t.Fatalf("hide=%t published:\n%s", hide, published)
		}
		if len(result.SearchResults) != 1 || result.SearchResults[0].Source != "provider-index-x" || result.Decision["confidence"] != 0.9 {
			t.Fatalf("hide=%t result lost provider values: %+v %v", hide, result.SearchResults, result.Decision)
		}
	}
}
