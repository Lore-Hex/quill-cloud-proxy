package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// rawMessagesStream is a provider whose native Messages stream is exactly
// these bytes.
type rawMessagesStream string

func (s rawMessagesStream) InvokeStreaming(_ context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	_, err := io.WriteString(out, string(s))
	return err
}

// messagesSettleOracleStreams are native Messages streams whose settlement
// main recorded: well-formed ones, and ones whose event lines lack the
// space after "event:", or are missing, which main's reading of a stream
// does not take for frames.
func messagesSettleOracleStreams() map[string]string {
	event := func(name, data string) string { return "event: " + name + "\ndata: " + data + "\n\n" }
	spaceless := func(name, data string) string { return "event:" + name + "\ndata: " + data + "\n\n" }
	unnamed := func(data string) string { return "data: " + data + "\n\n" }
	startData := `{"type":"message_start","message":{"id":"msg_oracle","type":"message","role":"assistant","content":[],"model":"claude-oracle","stop_reason":null,"usage":{"input_tokens":14,"cache_read_input_tokens":6034,"cache_creation_input_tokens":12,"output_tokens":1,"service_tier":"standard"}}}`
	start := event("message_start", startData)
	text := event("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`) +
		event("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello there"}}`) +
		event("content_block_stop", `{"type":"content_block_stop","index":0}`)
	tool := event("content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_oracle","name":"get_weather","input":{}}}`) +
		event("content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"city\":\"Paris\"}"}}`) +
		event("content_block_stop", `{"type":"content_block_stop","index":1}`)
	deltaData := `{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":42}}`
	delta := event("message_delta", deltaData)
	laterData := `{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":99}}`
	stopData := `{"type":"message_stop"}`
	stop := event("message_stop", stopData)
	tierData := `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":42,"price_tier_input_tokens":250000}}`
	syntheticText := event("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}`)
	syntheticDelta := `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":9,"output_tokens":3}}`
	canonical := start + text + tool + delta + stop
	// split is a message_delta of data after a data line no client can join
	// with it: the relay reads data, and a client nothing.
	split := func(data string) string {
		return "event: message_delta\ndata: {\"type\":\"message_delta\",\ndata: " + data + "\n\n"
	}
	// splitStop is the same for a message_stop: the relay reads a stop that
	// ends the stream, and a client nothing.
	splitStop := "event: message_stop\ndata: {\"type\":\"message_stop\",\ndata: " + stopData + "\n\n"
	return map[string]string{
		"canonical":            canonical,
		"leading_ping":         event("ping", `{"type":"ping"}`) + canonical,
		"spaceless_start":      spaceless("message_start", startData) + text + tool + delta + stop,
		"unnamed_start":        unnamed(startData) + text + tool + delta + stop,
		"spaceless_delta":      start + text + spaceless("message_delta", deltaData) + stop,
		"unnamed_delta":        start + text + unnamed(deltaData) + stop,
		"spaceless_delta_eof":  start + text + spaceless("message_delta", deltaData),
		"spaceless_stop":       start + text + delta + spaceless("message_stop", stopData) + event("message_delta", laterData),
		"unnamed_stop":         start + text + delta + unnamed(stopData) + event("message_delta", laterData),
		"later_terminal":       start + text + delta + event("message_delta", laterData) + stop,
		"nonterminal_delta":    start + text + event("message_delta", `{"type":"message_delta","delta":{},"usage":{"output_tokens":5}}`) + delta + stop,
		"spaceless_nonterm":    start + text + spaceless("message_delta", `{"type":"message_delta","delta":{},"usage":{"output_tokens":5}}`) + delta + stop,
		"price_tier":           start + text + event("message_delta", tierData) + stop,
		"spaceless_price_tier": start + text + spaceless("message_delta", tierData) + stop,
		"synthetic":            syntheticText + event("message_delta", syntheticDelta) + stop,
		"synthetic_spaceless":  syntheticText + spaceless("message_delta", syntheticDelta) + stop,
		"synthetic_unnamed":    syntheticText + unnamed(syntheticDelta) + unnamed(stopData),
		"error_after_terminal": start + text + delta + event("error", `{"type":"error","error":{"type":"overloaded_error","message":"busy"}}`),
		"renamed_terminal":     start + text + "event: message_delta\nevent:ping\ndata: " + deltaData + "\n\n" + stop,
		"split_data":           start + text + split(deltaData) + stop,
		"split_data_eof":       start + text + split(deltaData),
		"synthetic_split_data": syntheticText + split(syntheticDelta) + stop,
		"split_stop_trailing":  start + text + delta + splitStop + tool + event("message_delta", laterData) + stop,
		"synthetic_split_stop": syntheticText + event("message_delta", syntheticDelta) + splitStop,
		"synthetic_split_stop_trailing": syntheticText + event("message_delta", syntheticDelta) + splitStop + tool +
			event("message_delta", laterData) + stop,
		"synthetic_split_stop_unheld": syntheticText + splitStop + event("message_delta", laterData),
		"crlf":                        strings.ReplaceAll(canonical, "\n", "\r\n"),
		"repeated_keys":               start + text + event("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5,"output_tokens":9}}`) + stop,
		"unknown_block": start + event("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"provider_trace","trace":"x"}}`) +
			event("content_block_stop", `{"type":"content_block_stop","index":0}`) + strings.ReplaceAll(text, `"index":0`, `"index":1`) + delta + stop,
		"cache_1h": strings.Replace(start, `"output_tokens":1,`, `"output_tokens":1,"cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":10},`, 1) + text + delta + stop,
	}
}

// messagesSettleOracleVarying are the settle body fields that differ
// between any two runs: the request ID, timings, and the cache affinity
// key, keyed by a secret each process draws.
var messagesSettleOracleVarying = regexp.MustCompile(`"(request_id|elapsed_seconds|first_token_seconds|cache_affinity_key)":("[^"]*"|[0-9.e+-]+)`)

// runMessagesSettleOracle streams provider through serveMessages for a
// public route or a private-proxy one, and returns what the gateway was
// sent after authorization, each body without its varying fields, and the
// stream the client was sent.
func runMessagesSettleOracle(t *testing.T, provider rawMessagesStream, access string) (record, stream string) {
	t.Helper()
	settlementRetries = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 100)}
	auth := costReportingAuthorization()
	requested := "anthropic/claude-oracle"
	auth.RequestedModel = requested
	if access == "private-proxy" {
		requested = "private/oracle-model"
		auth.RequestedModel, auth.HidePublicMetadata, auth.ResponseModel = requested, true, requested
	}
	var calls []string
	gateway := trustedrouter.New("http://127.0.0.1:18080", "test", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := `{"data":{}}`
		if r.URL.Path == "/internal/gateway/authorize" {
			encoded, _ := json.Marshal(map[string]any{"data": auth})
			body = string(encoded)
		} else {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			calls = append(calls, r.URL.Path+" "+messagesSettleOracleVarying.ReplaceAllString(string(raw), `"$1":""`))
			if r.URL.Path == "/internal/gateway/settle" {
				body = `{"data":{"cost_microdollars":21,"disposition":"finalized"}}`
			}
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})})
	var out bytes.Buffer
	request := []byte(fmt.Sprintf(`{"model":%q,"max_tokens":32,"stream":true,"messages":[{"role":"user","content":"hi"}]}`, requested))
	serveMessages(context.Background(), &out, provider, request, gateway, nil, "test-key", "", "settle-oracle", requestAttributionHeaders{})
	response, err := http.ReadResponse(bufio.NewReader(&out), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return fmt.Sprintf("access=%s status=%d calls=%d\n%s\n", access, response.StatusCode, len(calls), strings.Join(calls, "\n")), string(body)
}

// messagesOracleEvents counts a client stream's events by name, as a client
// reads them: the last "event" field names an event, and an event without
// one is named by its data's "type".
func messagesOracleEvents(stream string) map[string]int {
	counts := map[string]int{}
	stream = strings.ReplaceAll(strings.ReplaceAll(stream, "\r\n", "\n"), "\r", "\n")
	for _, block := range strings.Split(stream, "\n\n") {
		name := ""
		var data []string
		for _, line := range strings.Split(block, "\n") {
			field, value, _ := strings.Cut(line, ":")
			switch field {
			case "event":
				name = strings.TrimPrefix(value, " ")
			case "data":
				data = append(data, strings.TrimPrefix(value, " "))
			}
		}
		if len(data) == 0 {
			continue
		}
		if name == "" {
			var payload struct {
				Type string `json:"type"`
			}
			if json.Unmarshal([]byte(strings.Join(data, "\n")), &payload) != nil {
				continue
			}
			name = payload.Type
		}
		counts[name]++
	}
	return counts
}

// A native Messages stream settles exactly as main settled it, on a public
// route and on a private-proxy one that hides what serves it: the same
// settle (or refund) calls with the same bodies, from the same reading of
// the stream. The oracle files were recorded by running this test with
// GENERATE_MESSAGES_SETTLE_MAIN_ORACLE=1 on main. Three were recorded again when
// the settlement moved before the last event that a client reads: crlf, all of
// which is that event, lost its first_token_seconds, and spaceless_stop and
// unnamed_stop the usage that came after it. On main an event line
// without the space after "event:", or none at all, is not a frame for
// settlement, the terminal hold or the end of the stream; publication's own
// reading of event names must not change that.
func TestMessagesStreamSettlementMatchesMain(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	originalQueue := settlementRetries
	t.Cleanup(func() { settlementRetries = originalQueue })
	streams := messagesSettleOracleStreams()
	names := make([]string, 0, len(streams))
	for name := range streams {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			var got strings.Builder
			events := map[string]map[string]int{}
			for _, access := range []string{"public", "private-proxy"} {
				record, stream := runMessagesSettleOracle(t, rawMessagesStream(streams[name]), access)
				got.WriteString(record)
				events[access] = messagesOracleEvents(stream)
			}
			// Hiding what serves a stream never adds a terminal event or a
			// stop: a private-proxy client gets each at most as often as a
			// public one.
			for _, event := range []string{"message_delta", "message_stop"} {
				if public, private := events["public"][event], events["private-proxy"][event]; private > public {
					t.Fatalf("private-proxy stream has %d %s events, public %d", private, event, public)
				}
			}
			path := filepath.Join("testdata", "messages_settle_main", name+".txt")
			if os.Getenv("GENERATE_MESSAGES_SETTLE_MAIN_ORACLE") == "1" {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got.String()), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got.String() != string(want) {
				t.Fatalf("settlement differs from main:\n got: %s\nwant: %s", got.String(), want)
			}
		})
	}
}
