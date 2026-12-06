//go:build !race

package adapter

import (
	"io"
	"strings"
	"testing"
)

// Hiding adds no allocation per relayed event, with or without the
// settlement hook: a canonical block with nothing to remove is written as
// received. Whole streams are measured only without
// the race detector, which drops sync.Pool entries at random and so makes the
// JSON encoder's pooled allocations vary from run to run;
// TestHiddenRelayBlockAllocatesNothingForCanonicalBlocks measures the hidden
// work itself under every build.
func TestRelayAnthropicStreamHiddenAddsNoPerEventAllocations(t *testing.T) {
	blocks := strings.SplitAfter(upstreamIdentityStream, "\n\n")
	stream := func(deltas int) string {
		return blocks[0] + strings.Repeat(blocks[1], deltas) + strings.Join(blocks[2:], "")
	}
	for _, hooked := range []bool{false, true} {
		var hook func(StreamTerminal) error
		if hooked {
			hook = func(terminal StreamTerminal) error { return terminal.Emit() }
		}
		allocs := func(s string, hide bool) float64 {
			return testing.AllocsPerRun(20, func() {
				if _, err := RelayAnthropicStreamWithOptions(strings.NewReader(s), io.Discard, "msg_gateway", "private/proxy-model", AnthropicRelayOptions{
					BeforeTerminal: hook, HideUpstreamIdentity: hide,
				}); err != nil {
					t.Fatal(err)
				}
			})
		}
		extra := func(deltas int) float64 { return allocs(stream(deltas), true) - allocs(stream(deltas), false) }
		if few, many := extra(20), extra(220); many-few > 2 {
			t.Fatalf("hook=%t: hiding costs %.0f allocations over 20 events and %.0f over 220", hooked, few, many)
		}
	}
}
