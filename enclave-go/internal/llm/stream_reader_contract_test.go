package llm

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// These contracts belong to the provider readers, formerly internal/sse.
func TestOpenAIReaderLineEndingsAndQueuedEvents(t *testing.T) {
	for _, separator := range []string{"\n", "\n\n"} {
		for _, end := range []string{"", "\n", "\n\n"} {
			for _, newline := range []string{"\n", "\r\n"} {
				t.Run(strings.NewReplacer("\r", "CR", "\n", "LF").Replace(separator+"/"+end+"/"+newline), func(t *testing.T) {
					data := []string{`{"choices":[{"delta":{"content":"first"}}]}`, `{"choices":[{"delta":{"content":"second"}}]}`, `{"usage":{"prompt_tokens":5,"completion_tokens":2}}`, `[DONE]`}
					wire := "event: ignored\nid: 7\n: comment\nretry: 42\ndata: " + strings.Join(data, separator+"data: ") + end
					var out bytes.Buffer
					err := translateOpenAIStreamToAnthropic(strings.NewReader(strings.ReplaceAll(wire, "\n", newline)), &out)
					if err != nil || strings.Count(out.String(), `"text":"first"`) != 1 || strings.Count(out.String(), `"text":"second"`) != 1 || strings.Count(out.String(), "event: message_stop") != 1 {
						t.Fatalf("queued content: err=%v out=%s", err, &out)
					}
				})
			}
		}
	}
	for _, end := range []string{"", "\n", "\n\n"} {
		var out bytes.Buffer
		wire := "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\ndata: {\"error\":{\"code\":403,\"message\":\"refusal\"}}\ndata: [DONE]" + end
		err := translateOpenAIStreamToAnthropic(strings.NewReader(wire), &out)
		d := upstreamerror.Parse(err)
		if err == nil || d.Status != 403 || d.Message != "refusal" || !strings.Contains(out.String(), "partial") || strings.Contains(out.String(), "refusal") || strings.Contains(out.String(), "message_stop") {
			t.Fatalf("queued failure: err=%v out=%s", err, &out)
		}
	}
}

func TestNativeReaderPreservesBlocks(t *testing.T) {
	large := "data: [\n" + strings.Repeat("data:         1,\n", 100000) + "data:         1]"
	for _, block := range []string{
		"event: old\ndata: {\"type\":\"content_block_delta\"}\n: comment\nid: 7\nevent: new\nretry: 42", // the last name wins
		"event: new\ndata: plain\ndata: text\nid: 7", "data: [\ndata: 1,\ndata: 2\ndata: ]\nevent: new", "data: [DONE]", "data: {}",
		"event: ping", ": comment", "id: 7\nretry: 42", "event: new\ndata: {\"a\":1}\ndata: {\"a\":2}", large,
	} {
		for _, end := range []string{"\n\n", "\n", ""} {
			var out bytes.Buffer
			if err := RelayAnthropicStream(strings.NewReader(block+end), &out); err != nil || out.String() != block+"\n\n" {
				t.Fatalf("block changed: err=%v got=%q want=%q", err, out.String(), block)
			}
		}
	}
}

// However an upstream frames its events, the relays get them in one way, and as
// soon as they are complete.
func TestNativeReaderFramesEventsAlike(t *testing.T) {
	events := []string{
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg\",\"usage\":{\"input_tokens\":12345678901234567890}}}\n\n",
		"event: content_block_delta\n: comment\nid: 7\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"a\\nb  <&>\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":42}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	}
	want := strings.Join(events, "")
	replace := func(edits ...string) func(string) string { return strings.NewReplacer(edits...).Replace }
	for name, frame := range map[string]func(string) string{
		"usual":            replace(),
		"no space":         replace("event: ", "event:", "data: ", "data:"),
		"no names":         replace("event: message_start\n", "", "event: content_block_delta\n", "", "event: message_delta\n", "", "event: message_stop\n", ""),
		"empty names":      replace("event: message_start\n", "event\n", "event: content_block_delta\n", "event:\n", "event: message_delta\n", "event: \n"),
		"more names":       replace("event: ", "event: ping\nevent:"),
		"crlf":             replace("\n", "\r\n"),
		"cr":               replace("\n", "\r"),
		"crlf, then lf":    replace("}\n\n", "}\r\n\n"),
		"lf, then crlf":    replace("}\n\n", "}\n\r\n"),
		"cr, then lf":      replace("}\n\n", "}\r\n\r"),
		"more blank lines": replace("}\n\n", "}\n\n\n\r\n\r\r\n"),
		"data in pieces":   replace("data: {", "data: {\ndata:", ":{", ":\ndata: {", "}}", "}\ndata: }"),
		"all of it":        replace("event: ", "event:", "data: {", "data:{\r\ndata: ", "\n", "\r\n"),
		"one crlf, one lf": func(s string) string {
			return strings.Replace(strings.Replace(s, "\n", "\r\n", 6), "event: message_delta", "event:message_delta", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var wire string
			for _, event := range events {
				wire += frame(event)
			}
			for how, reader := range map[string]io.Reader{"at once": strings.NewReader(wire), "byte by byte": iotest.OneByteReader(strings.NewReader(wire))} {
				var out bytes.Buffer
				if err := RelayAnthropicStream(reader, &out); err != nil || out.String() != want {
					t.Errorf("%s: err=%v\n got %q\nwant %q", how, err, out.String(), want)
				}
			}

			// Each event comes alone, and the next one only if this one is through.
			var out bytes.Buffer
			sent := 0
			reader := readerFunc(func(p []byte) (int, error) {
				if got := out.String(); got != strings.Join(events[:sent], "") {
					t.Fatalf("%d events were sent, but these came through: %q", sent, got)
				}
				if sent == len(events) {
					return 0, io.EOF
				}
				sent++
				return copy(p, frame(events[sent-1])), nil
			})
			if err := RelayAnthropicStream(reader, &out); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestNativeReaderEventFieldRules(t *testing.T) {
	for _, wire := range []string{
		"event: error\ndata: broken\n\n", "event: response.failed\n\n",
		"event: error\ndata: {}\ndata: {}\n\n", "event: response.failed\ndata: {}\ndata: {}\n\n",
		"data: {\"error\":\ndata: {\"code\":NaN}}\n\n",
		"data: {\"error\":{", "data: {\"error\":\ndata: {}\ndata: [DONE]\n\n",
		"event: old\ndata: {}\nevent: error", // last name wins, also at EOF
		"event:error\ndata: {}\n\n", "event:error\n\n", "data:{\"error\":{}}\n\n", "data: {\"type\":\"error\"}\n\n",
		"data: {}\r\n\r\nevent: error\r\ndata: {}\r\n\r\n",
	} {
		var out bytes.Buffer
		err := RelayAnthropicStream(strings.NewReader(wire), &out)
		if err == nil || upstreamerror.Parse(err).Status != 502 || strings.Contains(out.String(), "error") {
			t.Fatalf("named/malformed error escaped: %q: err=%v out=%q", wire, err, &out)
		}
	}
	for wire, want := range map[string]string{
		"event\ndata: {}\n\n": "data: {}\n\n", "data\n\n": "data: \n\n", "\r\n\n\r": "", // no name, no data, no event
		"data: {\"type\":\"a\\nb\"}\n\n":                    "data: {\"type\":\"a\\nb\"}\n\n", // not a name
		"event: error\nevent: ordinary\ndata: {}\n\n":       "event: error\nevent: ordinary\ndata: {}\n\n",
		"data: {\"a\":1}\r\ndata: {\"a\":2}\r\nevent:x\r\n": "event: x\ndata: {\"a\":1}\ndata: {\"a\":2}\n\n",
	} {
		var out bytes.Buffer
		if err := RelayAnthropicStream(strings.NewReader(wire), &out); err != nil || out.String() != want {
			t.Fatalf("field rule changed: err=%v got=%q want=%q", err, &out, want)
		}
	}
}

func TestResponsesReaderJoinedDataAndBounds(t *testing.T) {
	for _, newline := range []string{"\n", "\r\n"} {
		wire := "\n: comment\nid: 7\n\nevent: ignored\ndata: {\"type\":\"response.output_text.delta\",\n: keepalive\ndata: \"delta\":\"joined\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":2,\"total_tokens\":7}}}\n\n"
		var out bytes.Buffer
		err := translateOpenAIResponsesStream(strings.NewReader(strings.ReplaceAll(wire, "\n", newline)), &out)
		if err != nil || !strings.Contains(out.String(), "joined") || !strings.Contains(out.String(), "message_stop") {
			t.Fatalf("joined response: err=%v out=%s", err, &out)
		}
	}
	for _, wire := range []string{"data: " + strings.Repeat("x", 1<<20) + "\n\n", strings.Repeat("data: "+strings.Repeat("x", 1000)+"\n", 1100) + "\n"} {
		if err := translateOpenAIResponsesStream(strings.NewReader(wire), io.Discard); err == nil {
			t.Fatal("oversized Responses event accepted")
		}
	}
	if err := translateOpenAIStreamToAnthropic(strings.NewReader("data: "+strings.Repeat("x", 1<<20)+"\n"), io.Discard); err == nil {
		t.Fatal("oversized OpenAI line accepted")
	}
}

type readerContractFailure struct{}

func (readerContractFailure) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

type readerContractWriterFailure struct{}

func (readerContractWriterFailure) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestProviderReadersPropagateIOErrors(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		translate     func(io.Reader, io.Writer) error
	}{
		{"openai", "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n", translateOpenAIStreamToAnthropic},
		{"responses", "data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n", translateOpenAIResponsesStream},
		{"native", "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"partial\"}}\n\n", RelayAnthropicStream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := tc.translate(io.MultiReader(strings.NewReader(tc.content+"data: {"), readerContractFailure{}), &out)
			if !errors.Is(err, io.ErrUnexpectedEOF) || !strings.Contains(out.String(), "partial") {
				t.Fatalf("read error lost: err=%v out=%s", err, &out)
			}
			if err := tc.translate(strings.NewReader(tc.content), readerContractWriterFailure{}); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("write error lost: %v", err)
			}
		})
	}
}

func TestOpenAINestedErrorsBeforeTypedDecode(t *testing.T) {
	for _, location := range []string{"choice", "delta"} {
		choice := `{"error":{"code":403,"message":"refused"}}`
		if location == "delta" {
			choice = `{"delta":` + choice + `}`
		}
		payload := `{"choices":[` + choice + `],"usage":{"prompt_tokens":` + strings.Repeat("9", 400) + `}}`
		for _, provider := range []string{"openai", "privatemode", "tencent"} {
			err := translateOpenAIStreamToAnthropicForProvider(strings.NewReader("data: "+payload+"\n"), io.Discard, provider)
			d := upstreamerror.Parse(err)
			want, message := 403, "refused"
			if provider == "tencent" {
				want, message = 502, "Tencent TokenHub stream failed"
			}
			if err == nil || d.Status != want || d.Message != message {
				t.Fatalf("%s/%s: nested error lost: %+v", provider, location, d)
			}
		}
	}
}

func TestResponsesErrorTextIsClientOnly(t *testing.T) {
	const payload = `{"type":"response.failed","response":{"error":{"code":403,"message":"ECHOED PRIVATE PROMPT"}}}`
	err := translateOpenAIResponsesStream(strings.NewReader("data: "+payload+"\n\n"), io.Discard)
	if err == nil || strings.Contains(err.Error(), "PRIVATE") || upstreamerror.Parse(err).Message != "ECHOED PRIVATE PROMPT" {
		t.Fatalf("error rendering: %v", err)
	}
}
