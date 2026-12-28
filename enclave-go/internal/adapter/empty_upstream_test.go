package adapter

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestCollectAnthropicTextRejectsEmptyEOF(t *testing.T) {
	_, err := CollectAnthropicText(strings.NewReader(""))
	if !errors.Is(err, errEmptyUpstreamResponse) {
		t.Fatalf("error = %v, want empty upstream response", err)
	}
}

// A provider that closes the connection in the middle of its answer has not given a
// whole one: the collector that bills such answers says so, with what was used by
// then. The one for a single model takes what there is, as it always did.
func TestCollectAnthropicTextOfAProviderThatHangsUp(t *testing.T) {
	const begun = "event: message_start\ndata: {\"message\":{\"usage\":{\"input_tokens\":20}}}\n\n" +
		"event: content_block_delta\ndata: {\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"half an \"}}\n\n"
	const ended = "event: message_stop\ndata: {}\n\n"
	hangsUp := fmt.Errorf("provider: %w", io.EOF)
	for _, tt := range []struct {
		name, sent string
		collect    func(io.Reader) (StreamResult, error)
		text       string
		err        error
	}{
		{"in the middle", begun, func(r io.Reader) (StreamResult, error) { return CollectAnthropicTextRetainingUsage(r, nil) }, "", hangsUp},
		{"after the end", begun + ended, func(r io.Reader) (StreamResult, error) { return CollectAnthropicTextRetainingUsage(r, nil) }, "half an ", nil},
		{"before anything", "", func(r io.Reader) (StreamResult, error) { return CollectAnthropicTextRetainingUsage(r, nil) }, "", errEmptyUpstreamResponse},
		{"in the middle, single model", begun, CollectAnthropicText, "half an ", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.collect(io.MultiReader(strings.NewReader(tt.sent), iotest.ErrReader(hangsUp)))
			if !errors.Is(err, tt.err) || got.Text != tt.text {
				t.Fatalf("got %q and %v, want %q and %v", got.Text, err, tt.text, tt.err)
			}
			if tt.sent != "" && (got.Usage == nil || got.Usage.InputTokens != 20) {
				t.Fatalf("the usage is %+v", got.Usage)
			}
		})
	}
}

func TestTransformStreamCaptureRejectsEmptyEOFWithoutOutput(t *testing.T) {
	var out bytes.Buffer
	_, err := TransformStreamCapture(strings.NewReader(""), &out, "id", "model")
	if !errors.Is(err, errEmptyUpstreamResponse) {
		t.Fatalf("error = %v, want empty upstream response", err)
	}
	if out.Len() != 0 {
		t.Fatalf("output = %q, want no client-visible stream", out.String())
	}
}

func TestTransformResponsesStreamRejectsEmptyEOFWithoutOutput(t *testing.T) {
	var out bytes.Buffer
	_, err := TransformResponsesStream(strings.NewReader(""), &out, "resp_id", "model", 1, nil, nil)
	if !errors.Is(err, errEmptyUpstreamResponse) {
		t.Fatalf("error = %v, want empty upstream response", err)
	}
	if out.Len() != 0 {
		t.Fatalf("output = %q, want no client-visible stream", out.String())
	}
}

func TestRelayAnthropicStreamRejectsEmptyEOFWithoutOutput(t *testing.T) {
	var out bytes.Buffer
	_, err := RelayAnthropicStream(strings.NewReader(""), &out, "msg_id", "model")
	if !errors.Is(err, errEmptyUpstreamResponse) {
		t.Fatalf("error = %v, want empty upstream response", err)
	}
	if out.Len() != 0 {
		t.Fatalf("output = %q, want no client-visible stream", out.String())
	}
}
