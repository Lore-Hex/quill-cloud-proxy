package proxyproto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
)

const (
	tcp4Line = "PROXY TCP4 203.0.113.7 198.51.100.1 56324 443\r\n"
	tcp6Line = "PROXY TCP6 2001:db8::7 2001:db8::1 56324 443\r\n"
	// The longest line the specification describes: exactly 107 bytes.
	longestLine = "PROXY UNKNOWN ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n"
	// The 12 byte signature that starts every binary version 2 header,
	// followed by a version 2 PROXY command over TCP4 and its addresses.
	v2Header = "\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\xcb\x00\x71\x07\xc6\x33\x64\x01\xdc\x04\x01\xbb"
	// The first bytes of a TLS 1.3 ClientHello record.
	clientHello = "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03"
)

func tcp4Header() Header {
	return Header{
		Source:      netip.MustParseAddrPort("203.0.113.7:56324"),
		Destination: netip.MustParseAddrPort("198.51.100.1:443"),
	}
}

func tcp6Header() Header {
	return Header{
		Source:      netip.MustParseAddrPort("[2001:db8::7]:56324"),
		Destination: netip.MustParseAddrPort("[2001:db8::1]:443"),
	}
}

func TestParseValidLines(t *testing.T) {
	if len(longestLine) != MaxV1Len {
		t.Fatalf("longest line fixture is %d bytes, want %d", len(longestLine), MaxV1Len)
	}
	tests := []struct {
		name  string
		input string
		want  Header
		n     int
	}{
		{"TCP4", tcp4Line, tcp4Header(), len(tcp4Line)},
		{"TCP4 followed by a ClientHello", tcp4Line + clientHello, tcp4Header(), len(tcp4Line)},
		{"TCP4 followed by a second line", tcp4Line + tcp6Line, tcp4Header(), len(tcp4Line)},
		{"TCP6", tcp6Line, tcp6Header(), len(tcp6Line)},
		{
			"TCP6 at full width",
			"PROXY TCP6 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe 65535 65534\r\n",
			Header{
				Source:      netip.MustParseAddrPort("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535"),
				Destination: netip.MustParseAddrPort("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe]:65534"),
			},
			104,
		},
		{
			"port zero",
			"PROXY TCP4 203.0.113.7 198.51.100.1 0 0\r\n",
			Header{
				Source:      netip.MustParseAddrPort("203.0.113.7:0"),
				Destination: netip.MustParseAddrPort("198.51.100.1:0"),
			},
			41,
		},
		{"UNKNOWN", "PROXY UNKNOWN\r\n", Header{Unknown: true}, 15},
		{"UNKNOWN followed by a ClientHello", "PROXY UNKNOWN\r\n" + clientHello, Header{Unknown: true}, 15},
		{"UNKNOWN with ignored fields at 107 bytes", longestLine, Header{Unknown: true}, MaxV1Len},
		{"UNKNOWN with ignored text", "PROXY UNKNOWN anything at all\r\n", Header{Unknown: true}, 31},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, n, err := Parse([]byte(test.input))
			if err != nil {
				t.Fatalf("Parse error = %v, want a valid line", err)
			}
			if got != test.want {
				t.Fatalf("header = %+v, want %+v", got, test.want)
			}
			if n != test.n {
				t.Fatalf("n = %d, want %d", n, test.n)
			}
		})
	}
}

func TestParseRejectsInvalidLines(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  error
	}{
		// The address must be a literal of the stated family.
		{"IPv6 source on TCP4", "PROXY TCP4 2001:db8::7 198.51.100.1 56324 443\r\n", errSourceAddr},
		{"IPv6 destination on TCP4", "PROXY TCP4 203.0.113.7 2001:db8::1 56324 443\r\n", errDestinationAddr},
		{"IPv4 source on TCP6", "PROXY TCP6 203.0.113.7 2001:db8::1 56324 443\r\n", errSourceAddr},
		{"IPv4 destination on TCP6", "PROXY TCP6 2001:db8::7 198.51.100.1 56324 443\r\n", errDestinationAddr},
		{"IPv4-mapped source on TCP4", "PROXY TCP4 ::ffff:203.0.113.7 198.51.100.1 56324 443\r\n", errSourceAddr},
		{"zoned source", "PROXY TCP6 fe80::7%eth0 2001:db8::1 56324 443\r\n", errSourceAddr},
		{"octet with a leading zero", "PROXY TCP4 203.0.113.07 198.51.100.1 56324 443\r\n", errSourceAddr},
		{"three octets", "PROXY TCP4 203.0.113 198.51.100.1 56324 443\r\n", errSourceAddr},
		{"hostname", "PROXY TCP4 localhost 198.51.100.1 56324 443\r\n", errSourceAddr},
		{"address with a port", "PROXY TCP4 203.0.113.7:80 198.51.100.1 56324 443\r\n", errSourceAddr},
		{"bracketed IPv6", "PROXY TCP6 [2001:db8::7] 2001:db8::1 56324 443\r\n", errSourceAddr},
		{"NUL in the address", "PROXY TCP4 203.0.113.7\x00 198.51.100.1 56324 443\r\n", errSourceAddr},

		// Ports are 0 to 65535, digits only, no leading zero.
		{"source port above range", "PROXY TCP4 203.0.113.7 198.51.100.1 65536 443\r\n", errSourcePort},
		{"destination port above range", "PROXY TCP4 203.0.113.7 198.51.100.1 56324 65536\r\n", errDestinationPort},
		{"five digit port above range", "PROXY TCP4 203.0.113.7 198.51.100.1 99999 443\r\n", errSourcePort},
		{"six digit port", "PROXY TCP4 203.0.113.7 198.51.100.1 100000 443\r\n", errSourcePort},
		{"port with a leading zero", "PROXY TCP4 203.0.113.7 198.51.100.1 056324 443\r\n", errSourcePort},
		{"short port with a leading zero", "PROXY TCP4 203.0.113.7 198.51.100.1 56324 0443\r\n", errDestinationPort},
		{"double zero port", "PROXY TCP4 203.0.113.7 198.51.100.1 00 443\r\n", errSourcePort},
		{"port with a plus sign", "PROXY TCP4 203.0.113.7 198.51.100.1 +5632 443\r\n", errSourcePort},
		{"port with a minus sign", "PROXY TCP4 203.0.113.7 198.51.100.1 56324 -443\r\n", errDestinationPort},
		{"hexadecimal port", "PROXY TCP4 203.0.113.7 198.51.100.1 0x1bb 443\r\n", errSourcePort},
		{"port with a tab", "PROXY TCP4 203.0.113.7 198.51.100.1 56324\t 443\r\n", errSourcePort},
		{"non-ASCII digits", "PROXY TCP4 203.0.113.7 198.51.100.1 56324 ４４３\r\n", errDestinationPort},

		// Line endings.
		{"LF only", "PROXY TCP4 203.0.113.7 198.51.100.1 56324 443\n", errBareLF},
		{"LF only on UNKNOWN", "PROXY UNKNOWN\n", errBareLF},
		{"LF before CRLF", "PROXY TCP4 203.0.113.7\n198.51.100.1 56324 443\r\n", errBareLF},
		{"CR without LF", "PROXY UNKNOWN\rPROXY UNKNOWN\r\n", errBareCR},
		{"CR CR LF", "PROXY UNKNOWN\r\r\n", errBareCR},

		// Length. The bound holds with or without a CRLF further on.
		{"108 bytes", "PROXY UNKNOWN " + strings.Repeat("x", 92) + "\r\n", errTooLong},
		{"108 bytes ending in LF only", "PROXY UNKNOWN " + strings.Repeat("x", 93) + "\n", errTooLong},
		{"no CRLF in 106 bytes", "PROXY UNKNOWN " + strings.Repeat("x", 92), errTooLong},
		{"no CRLF in 107 bytes", "PROXY UNKNOWN " + strings.Repeat("x", 93), errTooLong},
		{"CRLF far beyond the bound", "PROXY UNKNOWN " + strings.Repeat("x", 4096) + "\r\n", errTooLong},
		{"LF as the 107th byte", "PROXY UNKNOWN " + strings.Repeat("x", 92) + "\n", errTooLong},
		{"CR as the 107th byte", "PROXY UNKNOWN " + strings.Repeat("x", 92) + "\r", errTooLong},
		{"valid line padded past the bound", "PROXY TCP4 203.0.113.7 198.51.100.1 56324 443" + strings.Repeat(" ", 70) + "\r\n", errTooLong},

		// Case, families and field counts.
		{"lowercase family", "PROXY tcp4 203.0.113.7 198.51.100.1 56324 443\r\n", errFamily},
		{"lowercase unknown", "PROXY unknown\r\n", errFamily},
		{"UNKNOWN with a suffix", "PROXY UNKNOWNS\r\n", errFamily},
		{"UDP4", "PROXY UDP4 203.0.113.7 198.51.100.1 56324 443\r\n", errFamily},
		{"TCP5", "PROXY TCP5 203.0.113.7 198.51.100.1 56324 443\r\n", errFamily},
		{"no family", "PROXY \r\n", errFamily},
		{"two spaces after PROXY", "PROXY  TCP4 203.0.113.7 198.51.100.1 56324 443\r\n", errFamily},
		{"family only", "PROXY TCP4\r\n", errFieldCount},
		{"extra field", "PROXY TCP4 203.0.113.7 198.51.100.1 56324 443 extra\r\n", errFieldCount},
		{"missing field", "PROXY TCP4 203.0.113.7 198.51.100.1 56324\r\n", errFieldCount},
		{"doubled space", "PROXY TCP4 203.0.113.7  198.51.100.1 56324 443\r\n", errFieldCount},
		{"trailing space", "PROXY TCP4 203.0.113.7 198.51.100.1 56324 443 \r\n", errFieldCount},
		{"tab separators", "PROXY TCP4\t203.0.113.7\t198.51.100.1\t56324\t443\r\n", errFamily},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			header, n, err := Parse([]byte(test.input))
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Parse error = %v, want one matching ErrInvalid", err)
			}
			if err != test.want {
				t.Fatalf("Parse error = %v, want %v", err, test.want)
			}
			if n != 0 || header != (Header{}) {
				t.Fatalf("rejected line returned n=%d header=%+v, want zero values", n, header)
			}
		})
	}
}

func TestParseReportsStreamsWithoutALine(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"ClientHello", clientHello},
		{"ClientHello first byte", "\x16"},
		{"version 2 binary signature", v2Header},
		{"version 2 signature alone", "\r\n\r\n\x00\r\nQUIT\n"},
		{"lowercase signature", "proxy tcp4 203.0.113.7 198.51.100.1 56324 443\r\n"},
		{"mixed case signature", "Proxy TCP4 203.0.113.7 198.51.100.1 56324 443\r\n"},
		{"signature without the space", "PROXY\r\n"},
		{"tab after PROXY", "PROXY\tTCP4 203.0.113.7 198.51.100.1 56324 443\r\n"},
		{"leading space", " PROXY UNKNOWN\r\n"},
		{"HTTP request", "POST /v1/chat/completions HTTP/1.1\r\n"},
		{"near miss", "PROXZ"},
		{"NUL", "\x00"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			header, n, err := Parse([]byte(test.input))
			if err != ErrAbsent {
				t.Fatalf("Parse error = %v, want ErrAbsent", err)
			}
			if n != 0 || header != (Header{}) {
				t.Fatalf("absent line returned n=%d header=%+v, want zero values", n, header)
			}
		})
	}
}

func TestParseAsksForMoreOnlyWhileALineIsStillPossible(t *testing.T) {
	for _, line := range []string{tcp4Line, tcp6Line, "PROXY UNKNOWN\r\n", longestLine} {
		for cut := 0; cut < len(line); cut++ {
			header, n, err := Parse([]byte(line[:cut]))
			if err != ErrIncomplete {
				t.Fatalf("Parse(%q) error = %v, want ErrIncomplete", line[:cut], err)
			}
			if n != 0 || header != (Header{}) {
				t.Fatalf("Parse(%q) returned n=%d header=%+v, want zero values", line[:cut], n, header)
			}
		}
	}
	// Missing CRLF: the fields are complete but the line never ends.
	if _, _, err := Parse([]byte("PROXY TCP4 203.0.113.7 198.51.100.1 56324 443")); err != ErrIncomplete {
		t.Fatalf("line without CRLF: error = %v, want ErrIncomplete", err)
	}
	// From 107 bytes on the answer is always final.
	for _, input := range []string{
		strings.Repeat("P", MaxV1Len),
		"PROXY " + strings.Repeat("x", MaxV1Len-len("PROXY ")),
		"PROXY " + strings.Repeat("x", MaxV1Len-len("PROXY ")-1) + "\r",
		"PROXY " + strings.Repeat("x", MaxV1Len),
	} {
		if _, _, err := Parse([]byte(input)); errors.Is(err, ErrIncomplete) || err == nil {
			t.Fatalf("Parse of %d bytes error = %v, want a final answer", len(input), err)
		}
	}
}

func TestParseIgnoresEverythingAfterTheLine(t *testing.T) {
	want, n, err := Parse([]byte(tcp4Line))
	if err != nil {
		t.Fatal(err)
	}
	for _, tail := range []string{clientHello, "\r\n", "\n", "\x00", tcp6Line, strings.Repeat("x", 4096)} {
		got, gotN, err := Parse([]byte(tcp4Line + tail))
		if err != nil || got != want || gotN != n {
			t.Fatalf("with tail %q: header=%+v n=%d err=%v, want %+v %d nil", tail, got, gotN, err, want, n)
		}
	}
}

// scriptedReader returns one scripted step per Read call and records how the
// Reader used it.
type scriptedReader struct {
	steps  []readStep
	calls  int
	pulled int
}

type readStep struct {
	data string
	err  error
}

func (s *scriptedReader) Read(p []byte) (int, error) {
	s.calls++
	if len(s.steps) == 0 {
		return 0, io.EOF
	}
	step := &s.steps[0]
	n := copy(p, step.data)
	step.data = step.data[n:]
	s.pulled += n
	if step.data != "" {
		return n, nil
	}
	err := step.err
	s.steps = s.steps[1:]
	return n, err
}

func chunks(parts ...string) *scriptedReader {
	source := &scriptedReader{}
	for _, part := range parts {
		source.steps = append(source.steps, readStep{data: part})
	}
	return source
}

func everyByte(stream string) *scriptedReader {
	parts := make([]string, 0, len(stream))
	for i := range len(stream) {
		parts = append(parts, stream[i:i+1])
	}
	return chunks(parts...)
}

func TestReaderConsumesTheLineAndNothingElse(t *testing.T) {
	payload := clientHello + strings.Repeat("\x17payload", 64)
	tests := []struct {
		name   string
		source *scriptedReader
		want   Header
	}{
		{"line and payload in one read", chunks(tcp4Line + payload), tcp4Header()},
		{"line alone, then payload", chunks(tcp4Line, payload), tcp4Header()},
		{"line split across several reads", chunks("PRO", "XY TCP4 203.0.", "113.7 198.51.100.1 5632", "4 443\r", "\n"+payload), tcp4Header()},
		{"line split between CR and LF", chunks(tcp6Line[:len(tcp6Line)-1], "\n", payload), tcp6Header()},
		{"one byte per read", everyByte(tcp4Line + payload), tcp4Header()},
		{"empty reads between the pieces", chunks("", "PROXY ", "", "", "UNKNOWN\r\n", "", payload), Header{Unknown: true}},
		{"107 byte line", chunks(longestLine + payload), Header{Unknown: true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := NewReader(test.source)
			if _, ok := reader.Header(); ok {
				t.Fatal("Header reported a line before any Read")
			}
			got, err := io.ReadAll(reader)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if string(got) != payload {
				t.Fatalf("stream after the line = %q, want the payload unchanged", got)
			}
			header, ok := reader.Header()
			if !ok || header != test.want {
				t.Fatalf("Header = %+v, %v; want %+v, true", header, ok, test.want)
			}
			if !reader.Done() {
				t.Fatal("Done = false after the stream was drained")
			}
		})
	}
}

func TestReaderReadsOnlyTheFirstLine(t *testing.T) {
	// A second line is part of the relayed stream. Whoever wrote it, it is
	// not the proxy's statement and must reach the caller as data.
	rest := tcp6Line + "PROXY UNKNOWN\r\n" + clientHello
	for _, source := range []*scriptedReader{chunks(tcp4Line + rest), chunks(tcp4Line, rest), everyByte(tcp4Line + rest)} {
		reader := NewReader(source)
		got, err := io.ReadAll(reader)
		if err != nil || string(got) != rest {
			t.Fatalf("stream after the first line = %q, %v; want the later lines left in place", got, err)
		}
		if header, ok := reader.Header(); !ok || header != tcp4Header() {
			t.Fatalf("Header = %+v, %v; want the first line's", header, ok)
		}
	}
}

// A stream that does not begin with a line is refused whole. None of it is
// handed on, whatever it is: the reader exists for connections on which the
// proxy always writes the line.
func TestReaderRefusesAStreamWithoutALine(t *testing.T) {
	tests := []struct {
		name   string
		stream string
	}{
		{"ClientHello", clientHello + strings.Repeat("\x17payload", 64)},
		{"ClientHello first byte", "\x16"},
		{"version 2 binary header", v2Header + clientHello},
		{"lowercase line", "proxy tcp4 203.0.113.7 198.51.100.1 56324 443\r\n" + clientHello},
		{"near miss", "PROXZ TCP4 203.0.113.7 198.51.100.1 56324 443\r\n"},
		{"line inside the stream", clientHello + tcp4Line},
		{"HTTP request", "POST /v1/chat/completions HTTP/1.1\r\nHost: example.test\r\n\r\n"},
	}
	for _, test := range tests {
		for _, source := range []*scriptedReader{chunks(test.stream), everyByte(test.stream)} {
			t.Run(test.name, func(t *testing.T) {
				reader := NewReader(source)
				buffer := make([]byte, 4096)
				for attempt := range 3 {
					n, err := reader.Read(buffer)
					if n != 0 || err != ErrAbsent {
						t.Fatalf("Read %d = %d, %v; want 0, ErrAbsent", attempt, n, err)
					}
				}
				if header, ok := reader.Header(); ok {
					t.Fatalf("Header = %+v, true; want no line", header)
				}
				if reader.Done() {
					t.Fatal("Done = true for a refused stream")
				}
				pulled := source.pulled
				if pulled > MaxV1Len {
					t.Fatalf("read %d bytes from the source to refuse the stream, want at most %d", pulled, MaxV1Len)
				}
				if _, err := reader.Read(buffer); err != ErrAbsent || source.pulled != pulled {
					t.Fatalf("a refused stream was read again: err=%v pulled %d then %d", err, pulled, source.pulled)
				}
			})
		}
	}
}

func TestReaderRefusesAClientHelloFromItsFirstByte(t *testing.T) {
	// The second step would block forever on a real socket. A TLS record must
	// be recognized as "no line" without waiting for it.
	source := chunks("\x16", "never read")
	reader := NewReader(source)
	n, err := reader.Read(make([]byte, 64))
	if n != 0 || err != ErrAbsent {
		t.Fatalf("Read = %d, %v; want 0, ErrAbsent", n, err)
	}
	if source.calls != 1 {
		t.Fatalf("source was read %d times before the stream was refused, want 1", source.calls)
	}
	if _, ok := reader.Header(); ok {
		t.Fatal("a ClientHello produced a header")
	}
}

func TestRefusedMatchesAbsentAndInvalidOnly(t *testing.T) {
	for _, err := range append([]error{ErrAbsent, ErrInvalid, fmt.Errorf("wrapped: %w", ErrAbsent), fmt.Errorf("wrapped: %w", errBareLF)}, invalidErrors...) {
		if !Refused(err) {
			t.Errorf("Refused(%v) = false, want true", err)
		}
	}
	for _, err := range []error{nil, ErrIncomplete, io.EOF, io.ErrUnexpectedEOF, io.ErrNoProgress, deadlineError{}, errors.New("proxyproto: no PROXY line")} {
		if Refused(err) {
			t.Errorf("Refused(%v) = true, want false", err)
		}
	}
}

func TestReaderReturnsNothingFromAStreamWithAnInvalidLine(t *testing.T) {
	tests := []struct {
		name   string
		source *scriptedReader
		want   error
	}{
		{"wrong family for the address", chunks("PROXY TCP4 2001:db8::7 198.51.100.1 56324 443\r\n" + clientHello), errSourceAddr},
		{"LF only", chunks("PROXY TCP4 203.0.113.7 198.51.100.1 56324 443\n" + clientHello), errBareLF},
		{"108 bytes", chunks("PROXY UNKNOWN " + strings.Repeat("x", 92) + "\r\n" + clientHello), errTooLong},
		{"108 bytes, one byte per read", everyByte("PROXY UNKNOWN " + strings.Repeat("x", 92) + "\r\n" + clientHello), errTooLong},
		{"never ending line", chunks("PROXY " + strings.Repeat("x", 1<<16)), errTooLong},
		{"extra field", chunks("PROXY TCP4 203.0.113.7 198.51.100.1 56324 443 extra\r\n"), errFieldCount},
		{"lowercase family", chunks("PROXY tcp4 203.0.113.7 198.51.100.1 56324 443\r\n"), errFamily},
		{"port out of range", chunks("PROXY TCP4 203.0.113.7 198.51.100.1 65536 443\r\n"), errSourcePort},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := NewReader(test.source)
			buffer := make([]byte, 4096)
			for attempt := range 3 {
				n, err := reader.Read(buffer)
				if n != 0 || err != test.want || !errors.Is(err, ErrInvalid) {
					t.Fatalf("Read %d = %d, %v; want 0, %v", attempt, n, err, test.want)
				}
			}
			if test.source.pulled > MaxV1Len {
				t.Fatalf("read %d bytes from the source to reject the line, want at most %d", test.source.pulled, MaxV1Len)
			}
			pulled := test.source.pulled
			if _, err := reader.Read(buffer); err != test.want || test.source.pulled != pulled {
				t.Fatalf("a rejected stream was read again: err=%v pulled %d then %d", err, pulled, test.source.pulled)
			}
			if _, ok := reader.Header(); ok {
				t.Fatal("an invalid line produced a header")
			}
			if reader.Done() {
				t.Fatal("Done = true for a rejected stream")
			}
			if !Refused(test.want) {
				t.Fatalf("Refused(%v) = false", test.want)
			}
		})
	}
}

func TestReaderEndOfStreamBeforeADecision(t *testing.T) {
	tests := []struct {
		name   string
		source *scriptedReader
	}{
		{"empty stream", chunks()},
		{"empty read then EOF", chunks("")},
		{"several empty reads then EOF", chunks("", "", "")},
		{"part of the signature", chunks("PRO")},
		{"missing CRLF", chunks("PROXY TCP4 203.0.113.7 198.51.100.1 56324 443")},
		{"CR then EOF", chunks("PROXY UNKNOWN\r")},
		{"EOF delivered with the last bytes", &scriptedReader{steps: []readStep{{data: "PROXY UNKNOWN", err: io.EOF}}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := NewReader(test.source)
			got, err := io.ReadAll(reader)
			if err != nil || len(got) != 0 {
				t.Fatalf("ReadAll = %q, %v; want no bytes and a clean EOF", got, err)
			}
			if _, ok := reader.Header(); ok {
				t.Fatal("an unfinished line produced a header")
			}
		})
	}
}

func TestReaderGivesUpOnASourceThatMakesNoProgress(t *testing.T) {
	source := &scriptedReader{}
	for range maxEmptyReads + 10 {
		source.steps = append(source.steps, readStep{})
	}
	n, err := NewReader(source).Read(make([]byte, 64))
	if n != 0 || err != io.ErrNoProgress {
		t.Fatalf("Read = %d, %v; want 0, io.ErrNoProgress", n, err)
	}
	if source.calls != maxEmptyReads {
		t.Fatalf("source was read %d times, want %d", source.calls, maxEmptyReads)
	}
}

type deadlineError struct{}

func (deadlineError) Error() string   { return "deadline exceeded" }
func (deadlineError) Timeout() bool   { return true }
func (deadlineError) Temporary() bool { return true }

func TestReaderPassesSourceErrorsThroughAndResumes(t *testing.T) {
	payload := clientHello
	source := &scriptedReader{steps: []readStep{
		{data: "PROXY TCP4 203.0.113.7 ", err: deadlineError{}},
		{data: "198.51.100.1 56324 443\r\n" + payload},
	}}
	reader := NewReader(source)
	buffer := make([]byte, 4096)
	n, err := reader.Read(buffer)
	if n != 0 || err != (deadlineError{}) {
		t.Fatalf("Read = %d, %v; want the source's deadline error and no bytes", n, err)
	}
	if errors.Is(err, ErrInvalid) {
		t.Fatal("a deadline was reported as an invalid line")
	}
	if _, ok := reader.Header(); ok {
		t.Fatal("half a line produced a header")
	}
	got, err := io.ReadAll(reader)
	if err != nil || string(got) != payload {
		t.Fatalf("after the deadline: %q, %v; want the payload", got, err)
	}
	if header, ok := reader.Header(); !ok || header != tcp4Header() {
		t.Fatalf("Header = %+v, %v; want the resumed line", header, ok)
	}
}

func TestReaderKeepsAnErrorThatArrivesWithTheLine(t *testing.T) {
	sentinel := errors.New("connection reset")
	source := &scriptedReader{steps: []readStep{{data: tcp4Line + "ab", err: sentinel}}}
	reader := NewReader(source)
	buffer := make([]byte, 1)
	var got []byte
	for {
		n, err := reader.Read(buffer)
		got = append(got, buffer[:n]...)
		if err != nil {
			if err != sentinel {
				t.Fatalf("error = %v, want the source's error", err)
			}
			break
		}
	}
	if string(got) != "ab" {
		t.Fatalf("stream = %q, want the two bytes after the line", got)
	}
	if !reader.Done() {
		t.Fatal("Done = false after the stream and its error were returned")
	}
}

func TestReaderZeroLengthReadDoesNotTouchTheSource(t *testing.T) {
	source := chunks(tcp4Line)
	reader := NewReader(source)
	if n, err := reader.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(nil) = %d, %v; want 0, nil", n, err)
	}
	if source.calls != 0 {
		t.Fatalf("a zero length Read read the source %d times", source.calls)
	}
}

func TestReaderNeverBuffersMoreThanTheLongestLine(t *testing.T) {
	// The stream offers far more than a line at once. The Reader may take at
	// most MaxV1Len bytes of it before handing bytes to the caller.
	stream := tcp4Line + strings.Repeat("z", 1<<16)
	source := chunks(stream)
	reader := NewReader(source)
	buffer := make([]byte, 1)
	if _, err := reader.Read(buffer); err != nil {
		t.Fatal(err)
	}
	if source.pulled > MaxV1Len {
		t.Fatalf("pulled %d bytes before the first byte was returned, want at most %d", source.pulled, MaxV1Len)
	}
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buffer) + string(rest); got != stream[len(tcp4Line):] {
		t.Fatalf("stream after the line has %d bytes, want %d unchanged", len(got), len(stream)-len(tcp4Line))
	}
}

func TestInvalidErrorsNeverRepeatInput(t *testing.T) {
	for _, err := range invalidErrors {
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%v does not match ErrInvalid", err)
		}
	}
	_, _, err := Parse([]byte("PROXY TCP4 secret-marker 198.51.100.1 1 2\r\n"))
	if err == nil || strings.Contains(err.Error(), "secret-marker") {
		t.Fatalf("error %q repeats the peer's bytes", err)
	}
}

var invalidErrors = []error{
	errTooLong, errBareLF, errBareCR, errFamily, errFieldCount,
	errSourceAddr, errDestinationAddr, errSourcePort, errDestinationPort,
}

func isFixedInvalidError(err error) bool {
	for _, known := range invalidErrors {
		if err == known {
			return true
		}
	}
	return false
}

// checkParse asserts everything Parse promises about one input and returns
// its result.
func checkParse(t *testing.T, data []byte) (Header, int, error) {
	t.Helper()
	header, n, err := Parse(data)
	switch {
	case err == nil:
		if n < len("PROXY UNKNOWN\r\n") || n > MaxV1Len || n > len(data) {
			t.Fatalf("valid line of %d bytes in %d bytes of input", n, len(data))
		}
		line := data[:n]
		if !bytes.HasPrefix(line, []byte(signature)) || !bytes.HasSuffix(line, []byte("\r\n")) {
			t.Fatalf("accepted %q, which is not PROXY ... CRLF", line)
		}
		if bytes.ContainsAny(line[:n-2], "\r\n") {
			t.Fatalf("accepted %q, which has a line ending inside it", line)
		}
		// The result depends on the line alone, not on what follows it.
		alone, aloneN, aloneErr := Parse(line)
		if aloneErr != nil || alone != header || aloneN != n {
			t.Fatalf("Parse(line) = %+v, %d, %v; want %+v, %d, nil", alone, aloneN, aloneErr, header, n)
		}
		if header.Unknown {
			if header.Source.IsValid() || header.Destination.IsValid() {
				t.Fatalf("UNKNOWN line carried addresses: %+v", header)
			}
			break
		}
		source, destination := header.Source.Addr(), header.Destination.Addr()
		if !source.IsValid() || !destination.IsValid() || source.Zone() != "" || destination.Zone() != "" {
			t.Fatalf("accepted addresses %v and %v", source, destination)
		}
		if source.Is4() != destination.Is4() {
			t.Fatalf("accepted mixed families %v and %v", source, destination)
		}
		family := "TCP6"
		if source.Is4() {
			family = "TCP4"
		}
		if !bytes.HasPrefix(line, []byte(signature+family+" ")) {
			t.Fatalf("%q yielded %v, which is not a %s address", line, source, family)
		}
		// Writing the header back out and reading it again changes nothing.
		canonical := fmt.Sprintf("PROXY %s %s %s %d %d\r\n", family, source, destination, header.Source.Port(), header.Destination.Port())
		again, _, againErr := Parse([]byte(canonical))
		if againErr != nil || again != header {
			t.Fatalf("canonical form %q parsed as %+v, %v; want %+v", canonical, again, againErr, header)
		}
	case err == ErrAbsent:
		if bytes.HasPrefix(data, []byte(signature)) {
			t.Fatalf("ErrAbsent for input that begins with the signature: %q", data)
		}
	case err == ErrIncomplete:
		if len(data) >= MaxV1Len {
			t.Fatalf("ErrIncomplete for %d bytes", len(data))
		}
	case isFixedInvalidError(err):
		if !bytes.HasPrefix(data, []byte(signature)) {
			t.Fatalf("%v for input that does not begin with the signature: %q", err, data)
		}
	default:
		t.Fatalf("unexpected error %v", err)
	}
	if err != nil && (n != 0 || header != (Header{})) {
		t.Fatalf("error %v came with n=%d header=%+v", err, n, header)
	}
	// An answer given for the first bytes alone is final: it is the answer
	// for the whole input too. A reader may therefore decide as soon as
	// Parse stops asking for more.
	for cut := 0; cut < len(data) && cut <= MaxV1Len; cut++ {
		early, earlyN, earlyErr := Parse(data[:cut])
		if earlyErr == ErrIncomplete {
			continue
		}
		if earlyErr != err || early != header || earlyN != n {
			t.Fatalf("first %d bytes gave %+v, %d, %v but the whole input gave %+v, %d, %v", cut, early, earlyN, earlyErr, header, n, err)
		}
	}
	return header, n, err
}

var fuzzSeeds = []string{
	tcp4Line,
	tcp6Line,
	tcp4Line + clientHello,
	"PROXY UNKNOWN\r\n" + clientHello,
	longestLine + clientHello,
	"PROXY UNKNOWN " + strings.Repeat("x", 92) + "\r\n",
	"PROXY TCP4 203.0.113.7 198.51.100.1 56324 443\n",
	"PROXY TCP4 2001:db8::7 198.51.100.1 56324 443\r\n",
	"PROXY TCP4 203.0.113.7 198.51.100.1 056324 65536\r\n",
	"PROXY TCP4 203.0.113.7 198.51.100.1 56324 443",
	"proxy tcp4 203.0.113.7 198.51.100.1 56324 443\r\n",
	v2Header + clientHello,
	clientHello,
	"PRO",
	"",
}

func FuzzParse(f *testing.F) {
	for _, seed := range fuzzSeeds {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		header, n, err := checkParse(t, data)
		if err != nil {
			return
		}
		// Nothing after the line's LF is looked at: any other tail gives the
		// same answer.
		for _, tail := range [][]byte{nil, []byte("\r\n"), []byte(tcp4Line), bytes.Repeat([]byte{0}, MaxV1Len)} {
			swapped := append(append([]byte(nil), data[:n]...), tail...)
			got, gotN, gotErr := Parse(swapped)
			if gotErr != nil || got != header || gotN != n {
				t.Fatalf("with another tail: %+v, %d, %v; want %+v, %d, nil", got, gotN, gotErr, header, n)
			}
		}
	})
}

// FuzzReader feeds an arbitrary stream to a Reader in arbitrary pieces and
// checks that the Reader never panics and never reads past the line: it
// returns exactly the stream after a valid line, and nothing at all when the
// stream begins with anything else or ends before the line does.
func FuzzReader(f *testing.F) {
	var chunk uint8
	for _, seed := range fuzzSeeds {
		f.Add([]byte(seed), chunk, 3*chunk+1)
		chunk++
	}
	f.Fuzz(func(t *testing.T, data []byte, sourceChunk, callerChunk uint8) {
		header, n, parseErr := checkParse(t, data)

		source := &scriptedReader{}
		step := int(sourceChunk)
		for rest := string(data); rest != ""; {
			size := min(fuzzChunkSizes[step%len(fuzzChunkSizes)], len(rest))
			source.steps = append(source.steps, readStep{data: rest[:size]})
			rest = rest[size:]
			step++
		}
		reader := NewReader(source)
		buffer := make([]byte, int(callerChunk)+1)
		var got []byte
		var readErr error
		for readErr == nil {
			var count int
			count, readErr = reader.Read(buffer)
			if count < 0 || count > len(buffer) {
				t.Fatalf("Read returned %d for a %d byte buffer", count, len(buffer))
			}
			got = append(got, buffer[:count]...)
			// Whatever the Reader has taken from the source and not handed
			// on is the line or its small buffer, never more.
			if held := source.pulled - len(got); held < 0 || held > MaxV1Len {
				t.Fatalf("holding %d bytes of the stream, want 0 to %d", held, MaxV1Len)
			}
		}

		gotHeader, present := reader.Header()
		switch {
		case parseErr == nil:
			if readErr != io.EOF || !bytes.Equal(got, data[n:]) {
				t.Fatalf("after a %d byte line: %q, %v; want %q, EOF", n, got, readErr, data[n:])
			}
			if consumed := source.pulled - len(got); consumed != n {
				t.Fatalf("consumed %d bytes for a %d byte line", consumed, n)
			}
			if !present || gotHeader != header {
				t.Fatalf("Header = %+v, %v; want %+v, true", gotHeader, present, header)
			}
		case parseErr == ErrIncomplete:
			if readErr != io.EOF || len(got) != 0 {
				t.Fatalf("unfinished line: %q, %v; want no bytes and EOF", got, readErr)
			}
		default:
			// No line, or an invalid one: refused with Parse's own answer.
			if readErr != parseErr || !Refused(readErr) || len(got) != 0 {
				t.Fatalf("stream without a valid line: %q, %v; want no bytes and %v", got, readErr, parseErr)
			}
			if source.pulled > MaxV1Len {
				t.Fatalf("pulled %d bytes to refuse a stream, want at most %d", source.pulled, MaxV1Len)
			}
			if reader.Done() {
				t.Fatal("Done = true for a refused stream")
			}
		}
		if parseErr != nil && present {
			t.Fatalf("Header reported %+v for a stream without a valid line", gotHeader)
		}
	})
}

var fuzzChunkSizes = []int{1, 2, 3, 5, 6, 7, 16, 64, 106, 107, 108, 4096}
