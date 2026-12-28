package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

var (
	thinkBegins = regexp.MustCompile(`<[Tt][Hh][Ii][Nn][Kk]>`)
	thinkEnds   = regexp.MustCompile(`</[Tt][Hh][Ii][Nn][Kk]>`)
)

// splitThinking is what fusionSplitLiteralThinking has to return.
func splitThinking(text string) (visible, thinking string) {
	for {
		begin := thinkBegins.FindStringIndex(text)
		if begin == nil {
			return visible + text, thinking
		}
		visible += text[:begin[0]]
		text = text[begin[1]:]
		end := thinkEnds.FindStringIndex(text)
		if end == nil {
			return visible, thinking + text
		}
		thinking += text[:end[0]]
		text = text[end[1]:]
	}
}

// answerWithoutThinking is what fusionVisibleAnswer has to return.
func answerWithoutThinking(text string) string {
	for {
		begin := thinkBegins.FindStringIndex(text)
		if begin == nil {
			return strings.TrimSpace(text)
		}
		end := thinkEnds.FindStringIndex(text[begin[0]:])
		if end == nil {
			return strings.TrimSpace(text[:begin[0]])
		}
		text = text[:begin[0]] + text[begin[0]+end[1]:]
	}
}

// filterThinking passes parts through the filter of a stream. Each piece that comes
// out has to be whole letters.
func filterThinking(t *testing.T, parts []string) (visible, thinking string) {
	t.Helper()
	take := func(to *string) func(string) {
		return func(piece string) {
			if !utf8.ValidString(piece) {
				t.Errorf("%q goes out as %q", parts, piece)
			}
			*to += piece
		}
	}
	filter := newFusionVisibleStreamFilter(take(&visible), take(&thinking))
	for _, part := range parts {
		filter.Write(part)
	}
	filter.Flush()
	return visible, thinking
}

// Every sequence of up to five of these pieces is split at its tags and nowhere else:
// as a whole text, and as a stream that comes whole, by piece and by letter. In lower case Ⱥ takes three bytes instead of two, and İ and
// the Kelvin sign take one instead of two and three.
func TestThinkTagsSplitTextWithAnyLetters(t *testing.T) {
	pieces := []string{"<thINk>", "</THink>", "<thi", "nk>", "<", "abc", "é", "Ⱥ", "İ", "\u212A", "🎉"}
	var try func(parts []string)
	try = func(parts []string) {
		text := strings.Join(parts, "")
		wantVisible, wantThinking := splitThinking(text)
		if visible, thinking := fusionSplitLiteralThinking(text); visible != wantVisible || thinking != wantThinking {
			t.Fatalf("%q is split into %q and %q, want %q and %q", text, visible, thinking, wantVisible, wantThinking)
		}
		if got, want := fusionVisibleAnswer(text), answerWithoutThinking(text); got != want {
			t.Fatalf("%q reads %q, want %q", text, got, want)
		}
		for _, stream := range [][]string{{text}, parts, strings.Split(text, "")} {
			if visible, thinking := filterThinking(t, stream); visible != wantVisible || thinking != wantThinking {
				t.Fatalf("a stream of %q is split into %q and %q, want %q and %q", stream, visible, thinking, wantVisible, wantThinking)
			}
		}
		if len(parts) == 5 {
			return
		}
		for _, piece := range pieces {
			try(append(parts[:len(parts):len(parts)], piece))
		}
	}
	try(nil)
}

// A stream holds back only the bytes that may be the beginning of a tag: six of an
// answer, and seven of a thought, which begins with - here.
func TestAStreamHoldsBackOnlyWhatMayBeATag(t *testing.T) {
	var out []string
	filter := newFusionVisibleStreamFilter(
		func(piece string) { out = append(out, piece) },
		func(piece string) { out = append(out, "-"+piece) },
	)
	comesOut := func(want ...string) {
		t.Helper()
		if !slices.Equal(out, want) {
			t.Errorf("%q comes out, want %q", out, want)
		}
		out = nil
	}
	filter.Write("abcdef")
	comesOut()
	filter.Write("g")
	comesOut("a")
	filter.Write("hi<ThInK")
	comesOut("bcdefghi")
	filter.Write(">xyz</tHiNk")
	comesOut("-xyz")
	filter.Write(">ok")
	comesOut()
	filter.Write("<think>12345678")
	comesOut("ok", "-1")
	filter.Flush()
	comesOut("-2345678")
}

// finalInPieces lets the final model say its answer in these pieces.
type finalInPieces struct {
	fusionEchoLLM
	pieces []string
}

func (l *finalInPieces) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, body *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	if req.Model != "model/final" {
		return l.fusionEchoLLM.InvokeStreaming(ctx, req, body, out, options...)
	}
	events := []string{
		`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"model/final","content":[],"usage":{"input_tokens":9,"output_tokens":0}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
	}
	for _, piece := range l.pieces {
		text, err := json.Marshal(piece)
		if err != nil {
			return err
		}
		events = append(events, `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":`+string(text)+`}}`)
	}
	events = append(events,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":9}}`,
		`{"type":"message_stop"}`,
	)
	for _, event := range events {
		var kind struct{ Type string }
		if err := json.Unmarshal([]byte(event), &kind); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(out, "event: %s\ndata: %s\n\n", kind.Type, event); err != nil {
			return err
		}
	}
	return nil
}

func TestSynthStreamsKeepLettersWhole(t *testing.T) {
	gateway, _, closeGateway := newFusionGatewayRecorder(t)
	defer closeGateway()
	final := &finalInPieces{pieces: []string{
		"<think>", "Der Nutzer möchte ", "wissen, welche ", "Straße über ", "die Brücke führt. ", "Ⱥ? ", "Ich prüfe ", "das für ihn.", "</think>",
		"Schöne ", "Grüße ", "aus ", "München ", "🎉, ", "für ", "alle ", "über ", "die ", "Brücke.",
	}}
	server, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), server, auth.New(nil), final, nil, nil, gateway, nil)
	body := `{"model":"trustedrouter/synth","stream":true,"messages":[{"role":"user","content":"Hallo"}],"plugins":[{"id":"synth","analysis_models":["model/panel"],"judge_models":["model/judge"],"final_models":["model/final"]}]}`
	if _, err := fmt.Fprintf(client, "POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer test-key\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	reply, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	visible, thinking := fusionStreamVisibleAndReasoning(t, string(reply))
	if want := "Schöne Grüße aus München 🎉, für alle über die Brücke."; visible != want {
		t.Errorf("the answer reads %q, want %q", visible, want)
	}
	if want := "Der Nutzer möchte wissen, welche Straße über die Brücke führt. Ⱥ? Ich prüfe das für ihn."; thinking != want {
		t.Errorf("the thinking reads %q, want %q", thinking, want)
	}
	if strings.Count(string(reply), "data: [DONE]\n\n") != 1 {
		t.Errorf("the stream does not end once: %s", reply)
	}
}
