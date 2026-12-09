package format3

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strconv"
)

// A stored object of this package is written as fixed text with values in
// between: {"version":3,"epoch":" then 32 hex digits then ","wrapped_dek":"
// and so on. This file holds the two halves of that: the functions that
// append a value, and the reader that takes the same values back out and
// accepts no other spelling of them.

// textByte reports whether c may appear in a text value: a printable ASCII
// character other than the quotation mark and the backslash. A text made of
// these needs no escape in JSON, so it is stored exactly as it is.
func textByte(c byte) bool {
	return c >= 0x20 && c <= 0x7e && c != '"' && c != '\\'
}

// validText reports whether s is a text value of 1 to limit bytes.
func validText(s string, limit int) bool {
	if len(s) == 0 || len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !textByte(s[i]) {
			return false
		}
	}
	return true
}

// validInteger reports whether v is a whole number from 0 to 2^53.
func validInteger(v int64) bool {
	return v >= 0 && v <= maxInteger
}

// appendInteger appends v in decimal. The caller has checked validInteger.
func appendInteger(dst []byte, v int64) []byte {
	return strconv.AppendInt(dst, v, 10)
}

// appendBoolean appends true or false.
func appendBoolean(dst []byte, v bool) []byte {
	return strconv.AppendBool(dst, v)
}

// appendHex appends raw as lowercase hex.
func appendHex(dst, raw []byte) []byte {
	return hex.AppendEncode(dst, raw)
}

// appendBase64 appends raw in standard base64 with padding.
func appendBase64(dst, raw []byte) []byte {
	return base64.StdEncoding.AppendEncode(dst, raw)
}

// hasLineBreak reports whether text holds a line feed or a carriage return,
// the two characters the standard base64 decoder skips.
func hasLineBreak(text []byte) bool {
	return bytes.IndexByte(text, '\n') >= 0 || bytes.IndexByte(text, '\r') >= 0
}

// maxFixedBase64Bytes is the most bytes that the longest fixed-length base64
// text of the formats, a wrapped data key's, can hold.
const maxFixedBase64Bytes = WrappedDEKSize

// decodeBase64 fills dst from text, which must be the one standard base64
// spelling, with padding, of exactly len(dst) bytes. It refuses a line break
// (which the standard decoder would skip), missing padding, and padding bits
// that are not zero.
func decodeBase64(dst, text []byte) bool {
	if len(text) != base64.StdEncoding.EncodedLen(len(dst)) || hasLineBreak(text) {
		return false
	}
	// A text of the right length with less padding than the right spelling
	// has holds more bytes than dst. The decoder writes as many bytes as the
	// text can hold at most, so it is given room for that many, never dst.
	var room [maxFixedBase64Bytes]byte
	most := base64.StdEncoding.DecodedLen(len(text))
	if most > len(room) {
		return false
	}
	n, err := base64.StdEncoding.Strict().Decode(room[:most], text)
	if err != nil || n != len(dst) {
		return false
	}
	copy(dst, room[:n])
	return true
}

// decodeBase64Any returns the bytes that text spells in standard base64 with
// padding, of whatever length. It refuses what decodeBase64 refuses.
func decodeBase64Any(text []byte) ([]byte, bool) {
	if len(text)%4 != 0 || hasLineBreak(text) {
		return nil, false
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(text)))
	n, err := base64.StdEncoding.Strict().Decode(decoded, text)
	if err != nil {
		return nil, false
	}
	return decoded[:n], true
}

// reader walks stored bytes against an object's one spelling, from left to
// right. The first mismatch sticks: after it every call does nothing and
// returns a zero value, and end reports false.
type reader struct {
	rest []byte
	bad  bool
}

func newReader(data []byte) *reader {
	return &reader{rest: data}
}

// literal takes exactly the bytes of s.
func (r *reader) literal(s string) {
	if r.bad {
		return
	}
	if len(r.rest) < len(s) || string(r.rest[:len(s)]) != s {
		r.bad = true
		return
	}
	r.rest = r.rest[len(s):]
}

// fixed takes exactly n bytes.
func (r *reader) fixed(n int) []byte {
	if r.bad {
		return nil
	}
	if len(r.rest) < n {
		r.bad = true
		return nil
	}
	taken := r.rest[:n]
	r.rest = r.rest[n:]
	return taken
}

// hex fills dst from exactly 2*len(dst) lowercase hex digits.
func (r *reader) hex(dst []byte) {
	text := r.fixed(hex.EncodedLen(len(dst)))
	if r.bad {
		return
	}
	if !parseHex(dst, text) {
		r.bad = true
	}
}

// base64 fills dst from the one base64 spelling of exactly len(dst) bytes.
func (r *reader) base64(dst []byte) {
	text := r.fixed(base64.StdEncoding.EncodedLen(len(dst)))
	if r.bad {
		return
	}
	if !decodeBase64(dst, text) {
		r.bad = true
	}
}

// text takes a text value of 1 to limit bytes, up to the quotation mark that
// ends it. The mark itself is left for the literal that follows.
func (r *reader) text(limit int) string {
	if r.bad {
		return ""
	}
	end := bytes.IndexByte(r.rest, '"')
	if end < 0 || !validText(string(r.rest[:end]), limit) {
		r.bad = true
		return ""
	}
	value := string(r.rest[:end])
	r.rest = r.rest[end:]
	return value
}

// integer takes a whole number from 0 to 2^53 in decimal: digits only, and no
// leading zero on a number other than zero itself.
func (r *reader) integer() int64 {
	if r.bad {
		return 0
	}
	digits := 0
	for digits < len(r.rest) && r.rest[digits] >= '0' && r.rest[digits] <= '9' {
		digits++
	}
	if digits == 0 || digits > maxIntegerDigits || (digits > 1 && r.rest[0] == '0') {
		r.bad = true
		return 0
	}
	value, err := strconv.ParseInt(string(r.rest[:digits]), 10, 64)
	if err != nil || !validInteger(value) {
		r.bad = true
		return 0
	}
	r.rest = r.rest[digits:]
	return value
}

// boolean takes true or false, spelled so.
func (r *reader) boolean() bool {
	if r.bad {
		return false
	}
	switch {
	case bytes.HasPrefix(r.rest, []byte("true")):
		r.rest = r.rest[len("true"):]
		return true
	case bytes.HasPrefix(r.rest, []byte("false")):
		r.rest = r.rest[len("false"):]
		return false
	default:
		r.bad = true
		return false
	}
}

// tail takes everything that is left except the last n bytes, and leaves
// those n bytes to be read next.
func (r *reader) tail(n int) []byte {
	if r.bad {
		return nil
	}
	if len(r.rest) < n {
		r.bad = true
		return nil
	}
	return r.fixed(len(r.rest) - n)
}

// end reports whether the walk met no mismatch and used every byte.
func (r *reader) end() bool {
	return !r.bad && len(r.rest) == 0
}
