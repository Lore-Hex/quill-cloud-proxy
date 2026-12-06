package adapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/iotest"
)

// bigInteger is an integer a float64 cannot hold: the relay's own reading
// of it is one less.
const bigInteger, bigIntegerRounded = "9007199254740993", "9007199254740992"

// A hidden route that re-encodes an event keeps the digits of every number
// in it, as a public route relays them: a tool's input in a block start or
// in message_start's content, whether a provider field, an id line, a
// repeated key, renumbering or CRLF framing is what makes it re-encode;
// and every event synthetic framing publishes, and the terminal event the
// settlement hook emits, plain or renamed, where a public route's own
// re-encoding rounds, as it always has. Settlement keeps the relay's own
// reading.
func TestRelayAnthropicStreamHiddenKeepsNumberDigits(t *testing.T) {
	var reading map[string]any
	if err := json.Unmarshal([]byte(`{"n":`+bigInteger+`}`), &reading); err != nil {
		t.Fatal(err)
	}
	if encoded, _ := json.Marshal(reading); string(encoded) != `{"n":`+bigIntegerRounded+`}` {
		t.Fatalf("the relay's reading re-encodes as %s, so this proves nothing", encoded)
	}
	server := `{"type":"server_tool_use","id":"srvtoolu_01","name":"web_search","input":{"query":"q","n":` + bigInteger + `,"list":[` + bigInteger + `,1.5e3]}}`
	mcp := `{"type":"mcp_tool_use","id":"mcptoolu_01","name":"echo","server_name":"example","input":{"n":` + bigInteger + `}}`
	start := func(index, block string) string {
		return canonicalEvent("content_block_start", `{"type":"content_block_start","index":`+index+`,"content_block":`+block+`}`)
	}
	stop := func(index string) string {
		return canonicalEvent("content_block_stop", `{"type":"content_block_stop","index":`+index+`}`)
	}
	tail := start("0", server) + stop("0") + hiddenTestStop
	for name, tc := range map[string]struct {
		stream string
		raw    bool // a public route relays the stream byte for byte
	}{
		"provider field":  {hiddenTestStart + strings.Replace(start("0", server), `"id"`, `"region":"bedrock-us-east-1","id"`, 1) + stop("0") + hiddenTestStop, true},
		"id line":         {hiddenTestStart + "id: 7\n" + start("0", mcp) + stop("0") + hiddenTestStop, true},
		"repeated key":    {hiddenTestStart + strings.Replace(start("0", mcp), `"index":0`, `"index":0,"index":0`, 1) + stop("0") + hiddenTestStop, true},
		"renumbered":      {hiddenTestStart + start("0", `{"type":"bedrock_trace"}`) + stop("0") + start("1", server) + stop("1") + hiddenTestStop, true},
		"message content": {strings.Replace(hiddenTestStart, `"content":[]`, `"content":[`+mcp+`]`, 1) + hiddenTestStop, true},
		"crlf":            {hiddenTestStart + toLineEnding(tail, "\r\n"), false},
	} {
		t.Run(name, func(t *testing.T) {
			public, publicResult := relayHidden(t, strings.NewReader(tc.stream), false)
			if tc.raw && public != tc.stream || !strings.Contains(public, bigInteger) {
				t.Fatalf("public stream changed:\n%q", public)
			}
			hidden, hiddenResult := relayHidden(t, strings.NewReader(tc.stream), true)
			assertCanonicalSSE(t, hidden)
			if !strings.Contains(hidden, bigInteger) || strings.Contains(hidden, bigIntegerRounded) || strings.Contains(hidden, "bedrock") {
				t.Fatalf("hidden stream lost the digits or leaked:\n%s", hidden)
			}
			if strings.Contains(tc.stream, "1.5e3") && !strings.Contains(hidden, "1.5e3") {
				t.Fatalf("hidden stream rewrote a number:\n%s", hidden)
			}
			assertSameSettlementOrNone(t, hiddenResult, publicResult)
			split, _ := relayHidden(t, iotest.OneByteReader(strings.NewReader(tc.stream)), true)
			if split != hidden {
				t.Fatalf("one-byte reads changed the hidden stream:\n%s", split)
			}
		})
	}

	terminal := `{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":` + bigInteger + `}}`
	// A block of three events, split by CRLF blank lines: an unreadable one
	// holding an earlier terminal on one of its lines, the terminal the
	// relay reads (its last data line that parses), and a readable event SSE
	// names ping, whose data lines do not parse alone. The relay reads a
	// message_delta that SSE renames.
	renamedLast := "event: message_delta\ndata: " + strings.Replace(terminal, `"output_tokens":`+bigInteger, `"output_tokens":1`, 1) +
		"\ndata: {\n\r\ndata: " + terminal + "\n\r\ndata: {\ndata: }\nevent:ping\n\n"
	for name, tc := range map[string]struct {
		stream string
		hooked []bool // the runs whose hidden stream re-encodes every number
	}{
		"synthetic":                   {start("0", server) + stop("0") + canonicalEvent("message_delta", terminal) + hiddenTestStop, []bool{false, true}},
		"hooked terminal":             {hiddenTestStart + canonicalEvent("message_delta", terminal) + hiddenTestStop, []bool{true}},
		"hooked renamed terminal":     {hiddenTestStart + "event: message_delta\nevent:ping\ndata: " + terminal + "\n\n" + hiddenTestStop, []bool{true}},
		"hooked renamed among events": {hiddenTestStart + renamedLast + hiddenTestStop, []bool{true}},
	} {
		for _, hooked := range tc.hooked {
			t.Run(fmt.Sprintf("%s hook=%t", name, hooked), func(t *testing.T) {
				relay := func(hide bool) (string, StreamResult) {
					if !hooked {
						return relayHidden(t, strings.NewReader(tc.stream), hide)
					}
					out, result, terminals := relayWithHook(t, tc.stream, hide)
					if len(terminals) != 1 {
						t.Fatalf("hide=%t: hook ran %d times", hide, len(terminals))
					}
					return out, result
				}
				public, publicResult := relay(false)
				if !strings.Contains(public, bigIntegerRounded) {
					t.Fatalf("public stream does not re-encode the number, so this proves nothing:\n%s", public)
				}
				hidden, hiddenResult := relay(true)
				assertCanonicalSSE(t, hidden)
				if !strings.Contains(hidden, `"output_tokens":`+bigInteger) || strings.Contains(hidden, bigIntegerRounded) {
					t.Fatalf("hidden stream lost the digits:\n%s", hidden)
				}
				if strings.Contains(tc.stream, "1.5e3") && (!strings.Contains(hidden, `"n":`+bigInteger) || !strings.Contains(hidden, "1.5e3")) {
					t.Fatalf("hidden stream rewrote a tool's input:\n%s", hidden)
				}
				assertSameSettlementOrNone(t, hiddenResult, publicResult)
			})
		}
	}
}

// invalidIndexEvents are the events of blocks whose index no client can
// place: negative, fractional, beyond any real block count, or not a number
// at all, and events with no index.
func invalidIndexEvents() string {
	var events strings.Builder
	for _, index := range []string{`-1`, `0.5`, `1e20`, `2147483648`, `"0"`, `null`, `true`, `{"n":0}`} {
		events.WriteString(canonicalEvent("content_block_start", `{"type":"content_block_start","index":`+index+`,"content_block":{"type":"text","text":""}}`))
		events.WriteString(canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":`+index+`,"delta":{"type":"text_delta","text":"x"}}`))
		events.WriteString(canonicalEvent("content_block_stop", `{"type":"content_block_stop","index":`+index+`}`))
	}
	events.WriteString(canonicalEvent("content_block_start", `{"type":"content_block_start","content_block":{"type":"text","text":""}}`))
	events.WriteString(canonicalEvent("content_block_delta", `{"type":"content_block_delta","delta":{"type":"text_delta","text":"x"}}`))
	events.WriteString(canonicalEvent("content_block_stop", `{"type":"content_block_stop"}`))
	return events.String()
}

// A hidden route publishes a content block event only when its index is a
// non-negative integer a client can place, and numbers the blocks it
// publishes from 0 in the order they first appear, so each event of a block
// carries the one index, whatever order its events, or a dropped block's,
// come in. An invalid index drops just that event and changes no other
// block's number. A public route relays every event as sent, and
// settlement is the same on both.
func TestRelayAnthropicStreamHiddenBlockIndexes(t *testing.T) {
	block := func(index, text string) []string {
		return []string{
			`{"type":"content_block_start","index":` + index + `,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":` + index + `,"delta":{"type":"text_delta","text":"` + text + `"}}`,
			`{"type":"content_block_stop","index":` + index + `}`,
		}
	}
	events := func(list ...[]string) (stream string, payloads []string) {
		for _, events := range list {
			for _, e := range events {
				var payload map[string]any
				if err := json.Unmarshal([]byte(e), &payload); err != nil {
					t.Fatal(err)
				}
				stream += canonicalEvent(getString(payload, "type"), e)
				payloads = append(payloads, e)
			}
		}
		return stream, payloads
	}
	valid, _ := events(block("0", "a"), block("1", "b"), block("2147483647", "c"))
	_, want := events(block("0", "a"), block("1", "b"), block("2", "c"))
	want = append(want, `{"type":"message_stop"}`)
	t.Run("invalid", func(t *testing.T) {
		stream := hiddenTestStart + invalidIndexEvents() + valid + hiddenTestStop
		hidden := assertHiddenPublishes(t, "invalid indexes", stream)
		assertHiddenEvents(t, "invalid indexes", hidden, want, 1)
		hooked, hookedResult, _ := relayWithHook(t, stream, true)
		_, publicHookedResult, _ := relayWithHook(t, stream, false)
		assertHiddenEvents(t, "hooked", hooked, want, 1)
		assertSameSettlement(t, hookedResult, publicHookedResult)
		// CRLF framing: the same events, read again by the SSE rules.
		// An index beyond float64's range, which only the SSE reading of a
		// CRLF block decodes (as digits), is dropped too.
		huge := canonicalEvent("content_block_start", `{"type":"content_block_start","index":1e400,"content_block":{"type":"text","text":""}}`)
		crlf := hiddenTestStart + toLineEnding(huge+invalidIndexEvents()+valid+hiddenTestStop, "\r\n")
		crlfHidden, crlfResult := relayHidden(t, strings.NewReader(crlf), true)
		_, crlfPublicResult := relayHidden(t, strings.NewReader(crlf), false)
		assertHiddenEvents(t, "crlf", crlfHidden, want, 1)
		assertSameSettlementOrNone(t, crlfResult, crlfPublicResult)
	})

	unknownStart := `{"type":"content_block_start","index":0,"content_block":{"type":"bedrock_trace","trace":"bedrock-us-east-1"}}`
	for name, tc := range map[string]struct{ events, want []string }{
		// Block 1's events come first, then block 0's start, of an unknown
		// type: block 1 is numbered 0 throughout, and block 0 is dropped.
		"unknown start after a later block": {
			[]string{block("1", "b")[0], block("1", "b")[1], unknownStart, block("0", "x")[1], block("0", "x")[2], block("1", "b")[2]},
			block("0", "b"),
		},
		// A block whose delta comes before its start keeps one number.
		"start after its delta": {
			[]string{block("0", "a")[1], block("1", "b")[0], block("0", "a")[0], block("1", "b")[1], block("0", "a")[2], block("1", "b")[2]},
			[]string{block("0", "a")[1], block("1", "b")[0], block("0", "a")[0], block("1", "b")[1], block("0", "a")[2], block("1", "b")[2]},
		},
		// An unknown start for a block already published drops only itself.
		"unknown start after its delta": {
			[]string{block("0", "a")[1], unknownStart, block("0", "a")[2], block("1", "b")[0], block("1", "b")[2]},
			[]string{block("0", "a")[1], block("0", "a")[2], block("1", "b")[0], block("1", "b")[2]},
		},
		// Indexes that skip numbers are closed up in order of appearance.
		"gaps": {
			append(block("5", "a"), block("3", "b")...),
			append(block("0", "a"), block("1", "b")...),
		},
		"interleaved gaps": {
			[]string{block("5", "a")[0], block("3", "b")[0], block("5", "a")[1], block("3", "b")[1], block("5", "a")[2], block("3", "b")[2]},
			[]string{block("0", "a")[0], block("1", "b")[0], block("0", "a")[1], block("1", "b")[1], block("0", "a")[2], block("1", "b")[2]},
		},
		// Two dropped blocks, whose later events interleave, stay dropped.
		"two unknown blocks": {
			append([]string{unknownStart, strings.Replace(unknownStart, `"index":0`, `"index":1`, 1), block("0", "x")[1], block("1", "y")[1], block("0", "x")[2], block("1", "y")[2]}, block("2", "c")...),
			block("0", "c"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			stream, _ := events(tc.events)
			hidden := assertHiddenPublishes(t, name, hiddenTestStart+stream+hiddenTestStop)
			assertHiddenEvents(t, name, hidden, append(append([]string(nil), tc.want...), `{"type":"message_stop"}`), 1)
		})
	}

	// A synthetic stream, which the relay numbers itself, drops the same
	// events, and publishes the rest as a public route publishes them.
	t.Run("synthetic", func(t *testing.T) {
		synthetic := invalidIndexEvents() + valid + canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}`) + hiddenTestStop
		knownOnly := strings.Replace(synthetic, invalidIndexEvents(), "", 1)
		publicSynthetic, _ := relayHidden(t, strings.NewReader(synthetic), false)
		publicKnown, _ := relayHidden(t, strings.NewReader(knownOnly), false)
		if publicSynthetic == publicKnown {
			t.Fatal("a public route publishes nothing of the invalid events, so this proves nothing")
		}
		assertSyntheticPublishes(t, "synthetic", synthetic, knownOnly)
	})
}

// A hidden route keeps no block map for a stream that numbers its blocks
// as it publishes them, and allocates one once it drops a block.
func TestHiddenRelayBlockMapsStayNilOnNormalStreams(t *testing.T) {
	run := func(stream string) hiddenRelay {
		h := hiddenRelay{messageID: "msg_gateway", model: "private/proxy-model"}
		for _, block := range strings.Split(strings.TrimSuffix(stream, "\n\n"), "\n\n") {
			raw := []byte(block)
			name, data := parseSSEBlock(raw)
			if _, _, err := h.block(raw, anthropicEventName(raw, name, data), data, false, true, false); err != nil {
				t.Fatal(err)
			}
		}
		return h
	}
	if h := run(leadingPingStream); h.remap != nil || h.dropped != nil || h.numbered != 1 {
		t.Fatalf("normal stream: remap %v dropped %v numbered %d", h.remap, h.dropped, h.numbered)
	}
	if h := run(unknownBlocksStream(false)); h.remap == nil || h.dropped == nil || h.numbered != 3 {
		t.Fatalf("stream with an unknown block: remap %v dropped %v numbered %d", h.remap, h.dropped, h.numbered)
	}
}

// A hidden route publishes a non-terminal message_delta as it publishes any
// event, with or without the settlement hook: as SSE reads the block, or not
// at all when no client can read it. A public route with the hook
// re-encodes the event the relay read, as it always has.
func TestRelayAnthropicStreamHiddenNonTerminalMessageDelta(t *testing.T) {
	nonTerminal := `{"type":"message_delta","delta":{},"usage":{"output_tokens":5}}`
	terminal := `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10}}`
	hookedTerminal := `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10,"cost":0.5}}`
	for name, tc := range map[string]struct {
		block string
		want  []string // what the hidden route publishes of the block
	}{
		"unreadable": {"event: message_delta\ndata: " + nonTerminal + "\ndata: " + nonTerminal + "\n\n", nil},
		"renamed":    {"event: message_delta\nevent:ping\ndata: " + nonTerminal + "\n\n", []string{`{"type":"ping"}`}},
		"plain":      {canonicalEvent("message_delta", nonTerminal), []string{nonTerminal}},
	} {
		t.Run(name, func(t *testing.T) {
			stream := hiddenTestStart + tc.block + canonicalEvent("message_delta", terminal) + hiddenTestStop
			publicHooked, publicHookedResult, _ := relayWithHook(t, stream, false)
			if !strings.Contains(publicHooked, "event: message_delta\ndata: {\"delta\":{},\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}") {
				t.Fatalf("%s: public hooked stream:\n%s", name, publicHooked)
			}
			hidden, hiddenResult := relayHidden(t, strings.NewReader(stream), true)
			hooked, hookedResult, terminals := relayWithHook(t, stream, true)
			assertHiddenEvents(t, name, hidden, append(append([]string(nil), tc.want...), terminal, `{"type":"message_stop"}`), 1)
			assertHiddenEvents(t, name+" hooked", hooked, append(append([]string(nil), tc.want...), hookedTerminal, `{"type":"message_stop"}`), 1)
			if len(terminals) != 1 {
				t.Fatalf("%s: hook ran %d times", name, len(terminals))
			}
			_, publicResult := relayHidden(t, strings.NewReader(stream), false)
			assertSameSettlement(t, hiddenResult, publicResult)
			assertSameSettlement(t, hookedResult, publicHookedResult)
		})
	}
}

// A hidden route writes <, > and & as themselves in every event it
// re-encodes, the terminal a settlement hook emits and synthetic framing
// included. A public route keeps encoding/json's escapes there, as it
// always has.
func TestRelayAnthropicStreamHiddenWritesHTMLCharacters(t *testing.T) {
	terminal := canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"stop_sequence","stop_sequence":"</tool>&"},"usage":{"output_tokens":10}}`)
	native := hiddenTestStart + terminal + hiddenTestStop
	synthetic := canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"<b>&"}}`) + terminal + hiddenTestStop
	hooked, _, _ := relayWithHook(t, native, true)
	publicHooked, _, _ := relayWithHook(t, native, false)
	hidden, _ := relayHidden(t, strings.NewReader(synthetic), true)
	public, _ := relayHidden(t, strings.NewReader(synthetic), false)
	for name, run := range map[string]struct {
		hidden, public string
		want, escaped  []string
	}{
		"hooked terminal": {hooked, publicHooked, []string{`"stop_sequence":"</tool>&"`}, []string{`"stop_sequence":"\u003c/tool\u003e\u0026"`}},
		"synthetic":       {hidden, public, []string{`"text":"<b>&"`, `"stop_sequence":"</tool>&"`}, []string{`"text":"\u003cb\u003e\u0026"`, `"stop_sequence":"\u003c/tool\u003e\u0026"`}},
	} {
		t.Run(name, func(t *testing.T) {
			assertCanonicalSSE(t, run.hidden)
			for i := range run.want {
				if !strings.Contains(run.hidden, run.want[i]) || !strings.Contains(run.public, run.escaped[i]) {
					t.Fatalf("%s: hidden lacks %s or public lacks %s:\nhidden\n%s\npublic\n%s", name, run.want[i], run.escaped[i], run.hidden, run.public)
				}
			}
			if strings.Contains(run.hidden, `\u00`) {
				t.Fatalf("%s: hidden stream escaped a character:\n%s", name, run.hidden)
			}
		})
	}
}

// failOnWrite fails the one write that holds marker.
type failOnWrite struct {
	out    strings.Builder
	marker string
}

func (w *failOnWrite) Write(p []byte) (int, error) {
	if strings.Contains(string(p), w.marker) {
		return 0, errWriteFailed
	}
	return w.out.Write(p)
}

var errWriteFailed = errors.New("write failed")

// A public route with the settlement hook re-encodes a message_delta only
// when the relay reads the block as one, by its "event: " line, as main
// does: a block whose event line lacks the space, or that has none, is
// relayed as sent. A failed write of a re-encoded event ends the relay.
func TestRelayAnthropicStreamPublicHookReadsEventsAsMain(t *testing.T) {
	spaceless := "event:message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{},\"usage\":{\"output_tokens\":3}}\n\n"
	unnamed := "data: {\"type\":\"message_delta\",\"delta\":{},\"usage\":{\"output_tokens\":4}}\n\n"
	spaced := canonicalEvent("message_delta", `{"type":"message_delta","delta":{},"usage":{"output_tokens":5}}`)
	terminal := canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10}}`)
	stream := hiddenTestStart + spaceless + unnamed + spaced + terminal + hiddenTestStop
	public, _, terminals := relayWithHook(t, stream, false)
	if !strings.Contains(public, spaceless) || !strings.Contains(public, unnamed) || strings.Contains(public, spaced) ||
		!strings.Contains(public, `{"delta":{},"type":"message_delta","usage":{"output_tokens":5}}`) || len(terminals) != 1 {
		t.Fatalf("public hooked stream:\n%s", public)
	}
	w := &failOnWrite{marker: `"output_tokens":5}`}
	_, err := RelayAnthropicStreamWithOptions(strings.NewReader(stream), w, "msg_gateway", "private/proxy-model", AnthropicRelayOptions{
		BeforeTerminal: func(terminal StreamTerminal) error { return terminal.Emit() },
	})
	if !errors.Is(err, errWriteFailed) {
		t.Fatalf("relay returned %v after a failed write:\n%s", err, w.out.String())
	}
}

// A hidden route leaves a message's type and role out when the provider
// does, as a public route relays them, and sets them when present.
func TestRelayAnthropicStreamHiddenMessageTypeAndRole(t *testing.T) {
	stream := strings.Replace(hiddenTestStart, `"type":"message","role":"assistant",`, "", 1) + hiddenTestStop
	hidden := assertHiddenPublishes(t, "no type or role", stream)
	_, payloads := sseEventsForTest(t, hidden)
	message := getMap(payloads[0], "message")
	if _, ok := message["type"]; ok || message["role"] != nil || message["id"] != "msg_gateway" {
		t.Fatalf("message published as %v", message)
	}
}
