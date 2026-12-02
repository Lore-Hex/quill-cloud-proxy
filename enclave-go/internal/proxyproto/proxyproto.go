// Package proxyproto reads the PROXY protocol version 1 line that a TCP proxy
// can send ahead of a relayed connection to name the client it is relaying.
//
// The line is specified in section 2.1 of
// https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt. It is at most
// 107 bytes, ends in CRLF, and has one of these shapes:
//
//	PROXY TCP4 <source ip> <destination ip> <source port> <destination port>\r\n
//	PROXY TCP6 <source ip> <destination ip> <source port> <destination port>\r\n
//	PROXY UNKNOWN\r\n
//	PROXY UNKNOWN <ignored>\r\n
//
// Only version 1 is read. The binary version 2 header is never parsed.
//
// This package does not decide whom to believe. The line is a claim made by
// whoever wrote the first bytes of the stream, and anyone who can open a
// connection can write one. Use it only on connections whose peer is a proxy
// that is trusted to state the client's address and that writes the line
// itself on every connection.
//
// The package depends on the standard library only.
package proxyproto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// MaxV1Len is the longest version 1 line the specification allows, with its
// CRLF.
const MaxV1Len = 107

// signature starts every version 1 line. A stream that does not begin with
// these six bytes has no line.
const signature = "PROXY "

// maxEmptyReads bounds a source that keeps returning no bytes and no error.
const maxEmptyReads = 100

var (
	// ErrAbsent reports bytes that do not begin with the version 1 signature.
	// No line is present and none of the bytes belong to one.
	ErrAbsent = errors.New("proxyproto: no PROXY line")
	// ErrIncomplete reports bytes that could still become a valid line. More
	// bytes are needed to decide.
	ErrIncomplete = errors.New("proxyproto: incomplete PROXY line")
	// ErrInvalid reports bytes that begin with the version 1 signature but
	// are not a valid line of at most MaxV1Len bytes. Every such error
	// matches ErrInvalid with errors.Is, and its text is one of a fixed set
	// of strings: it never repeats bytes received from the peer.
	ErrInvalid = errors.New("proxyproto: invalid PROXY line")
)

var (
	errTooLong         = invalid("longer than 107 bytes")
	errBareLF          = invalid("line feed without carriage return")
	errBareCR          = invalid("carriage return without line feed")
	errFamily          = invalid("unknown address family")
	errFieldCount      = invalid("wrong number of fields")
	errSourceAddr      = invalid("source address")
	errDestinationAddr = invalid("destination address")
	errSourcePort      = invalid("source port")
	errDestinationPort = invalid("destination port")
)

func invalid(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalid, reason)
}

// Refused reports whether err says that a stream does not begin with a valid
// line and never will: ErrAbsent, or any error that matches ErrInvalid.
func Refused(err error) bool {
	return errors.Is(err, ErrAbsent) || errors.Is(err, ErrInvalid)
}

// Header is the content of one version 1 line.
type Header struct {
	// Unknown is true for "PROXY UNKNOWN": the proxy did not state the
	// client. Source and Destination are then the zero value.
	Unknown bool
	// Source is the client's address and port as the proxy saw them.
	Source netip.AddrPort
	// Destination is the proxy's address and port that the client reached.
	Destination netip.AddrPort
}

// Parse examines the first bytes of a stream.
//
//   - A nil error means b begins with a valid line. n is its length with the
//     CRLF, and b[n:] is the relayed stream.
//   - ErrAbsent means b does not begin with "PROXY ". n is 0.
//   - ErrIncomplete means b is a prefix of something that could still be a
//     valid line. n is 0. It is never returned for MaxV1Len bytes or more.
//   - An error matching ErrInvalid means b begins with "PROXY " and what
//     follows is malformed or too long. n is 0.
//
// Parse looks at no byte after the line's LF and at no byte past MaxV1Len, so
// its result does not depend on what follows the line. Any answer other than
// ErrIncomplete is final: more bytes after b never change it.
func Parse(b []byte) (header Header, n int, err error) {
	prefix := b
	if len(prefix) > len(signature) {
		prefix = prefix[:len(signature)]
	}
	if string(prefix) != signature[:len(prefix)] {
		return Header{}, 0, ErrAbsent
	}
	if len(b) < len(signature) {
		return Header{}, 0, ErrIncomplete
	}

	// The CR of the longest legal line is its 106th byte, so a line ending
	// is looked for there and no further.
	window := b
	if len(window) > MaxV1Len-1 {
		window = window[:MaxV1Len-1]
	}
	end := bytes.IndexAny(window, "\r\n")
	switch {
	case end < 0:
		if len(window) == MaxV1Len-1 {
			return Header{}, 0, errTooLong
		}
		return Header{}, 0, ErrIncomplete
	case b[end] == '\n':
		return Header{}, 0, errBareLF
	case end+1 == len(b):
		return Header{}, 0, ErrIncomplete
	case b[end+1] != '\n':
		return Header{}, 0, errBareCR
	}

	header, err = parseFields(string(b[len(signature):end]))
	if err != nil {
		return Header{}, 0, err
	}
	return header, end + 2, nil
}

// parseFields parses what lies between "PROXY " and the CRLF.
func parseFields(rest string) (Header, error) {
	// The specification tells a receiver to ignore the rest of an UNKNOWN
	// line. The word itself must still be exact.
	if rest == "UNKNOWN" || strings.HasPrefix(rest, "UNKNOWN ") {
		return Header{Unknown: true}, nil
	}
	family, rest, found := strings.Cut(rest, " ")
	var wantIPv4 bool
	switch family {
	case "TCP4":
		wantIPv4 = true
	case "TCP6":
	default:
		return Header{}, errFamily
	}
	if !found {
		return Header{}, errFieldCount
	}
	// Exactly four more fields, separated by exactly one space each. An extra
	// field, a doubled space or a trailing space changes the count.
	fields := strings.Split(rest, " ")
	if len(fields) != 4 {
		return Header{}, errFieldCount
	}
	source, ok := parseAddr(fields[0], wantIPv4)
	if !ok {
		return Header{}, errSourceAddr
	}
	destination, ok := parseAddr(fields[1], wantIPv4)
	if !ok {
		return Header{}, errDestinationAddr
	}
	sourcePort, ok := parsePort(fields[2])
	if !ok {
		return Header{}, errSourcePort
	}
	destinationPort, ok := parsePort(fields[3])
	if !ok {
		return Header{}, errDestinationPort
	}
	return Header{
		Source:      netip.AddrPortFrom(source, sourcePort),
		Destination: netip.AddrPortFrom(destination, destinationPort),
	}, nil
}

// parseAddr accepts an IP literal of the stated family and nothing else: no
// zone, no IPv4 literal on a TCP6 line, no IPv6 literal (IPv4-mapped
// included) on a TCP4 line.
func parseAddr(field string, wantIPv4 bool) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(field)
	if err != nil || addr.Zone() != "" || addr.Is4() != wantIPv4 {
		return netip.Addr{}, false
	}
	return addr, true
}

// parsePort accepts a decimal port from 0 to 65535 written with digits only
// and no leading zero.
func parsePort(field string) (uint16, bool) {
	if len(field) == 0 || len(field) > 5 || (len(field) > 1 && field[0] == '0') {
		return 0, false
	}
	value := 0
	for i := 0; i < len(field); i++ {
		digit := field[i]
		if digit < '0' || digit > '9' {
			return 0, false
		}
		value = value*10 + int(digit-'0')
	}
	if value > 65535 {
		return 0, false
	}
	return uint16(value), true // #nosec G115 -- bounded to 65535 above.
}

// Reader reads the version 1 line that a stream must begin with, and then
// passes the rest of the stream through.
//
// The first Read decides, from at most MaxV1Len bytes of the source, what the
// stream begins with:
//
//   - A valid line: the line is consumed, Header reports it, and Read returns
//     the bytes after it unchanged. Only this first line is ever read.
//   - Anything else, whether bytes that are not a line at all (ErrAbsent) or a
//     line that is malformed or too long (an error matching ErrInvalid): every
//     Read returns that same error and no byte of the stream is ever
//     returned. Refused reports such an error.
//
// While the decision is pending, an error from the source (a read deadline,
// EOF) is returned unchanged with no data, and the next Read resumes. A
// stream that ends before the decision yields only the source's error.
//
// A Reader is not safe for concurrent use.
type Reader struct {
	source io.Reader
	// buffer[start:end] holds bytes read from source while deciding that
	// belong to the relayed stream and have not been returned yet.
	buffer     [MaxV1Len]byte
	start, end int
	decided    bool
	header     Header
	present    bool
	// refused is set once the stream is known not to begin with a valid line.
	refused error
	// sourceErr is an error the source returned together with bytes. It is
	// returned once those bytes have been dealt with.
	sourceErr error
}

// NewReader returns a Reader over source. It reads nothing until Read.
func NewReader(source io.Reader) *Reader {
	return &Reader{source: source}
}

// Header returns the line the stream began with. ok stays false until a Read
// has consumed a valid line, and for a stream that is refused.
func (r *Reader) Header() (header Header, ok bool) {
	return r.header, r.present
}

// Done reports whether the Reader has nothing left to do: the line has been
// consumed and every byte read along with it has been returned. From then on
// Read is the source's Read. It is never true for a refused stream.
func (r *Reader) Done() bool {
	return r.decided && r.refused == nil && r.start == r.end && r.sourceErr == nil
}

func (r *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !r.decided {
		if err := r.decide(); err != nil {
			return 0, err
		}
	}
	if r.refused != nil {
		return 0, r.refused
	}
	if r.start < r.end {
		n := copy(p, r.buffer[r.start:r.end])
		r.start += n
		return n, nil
	}
	if r.sourceErr != nil {
		err := r.sourceErr
		r.sourceErr = nil
		return 0, err
	}
	return r.source.Read(p)
}

// decide reads from the source until Parse can tell what the stream begins
// with. It returns an error only when the source failed first; the decision
// then stays pending.
func (r *Reader) decide() error {
	empty := 0
	for {
		header, n, err := Parse(r.buffer[:r.end])
		switch {
		case err == nil:
			r.header, r.present = header, true
			r.start = n
			r.decided = true
			return nil
		case !errors.Is(err, ErrIncomplete):
			// No line, or a bad one. Nothing read so far is ever returned.
			r.refused = err
			r.start, r.end = 0, 0
			r.sourceErr = nil
			r.decided = true
			return nil
		}
		if r.sourceErr != nil {
			err := r.sourceErr
			r.sourceErr = nil
			return err
		}
		// Parse never asks for more once MaxV1Len bytes are buffered, so
		// there is always room here.
		n, err = r.source.Read(r.buffer[r.end:])
		r.end += n
		r.sourceErr = err
		if n == 0 && err == nil {
			if empty++; empty >= maxEmptyReads {
				return io.ErrNoProgress
			}
			continue
		}
		empty = 0
	}
}
