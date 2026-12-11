package sealedfmt

import (
	"encoding/json"
	"strconv"
	"unicode/utf8"
)

// The plaintext of a validation error's detail:
//
//	{"index":<i>,"rule":"duplicate_custom_id","message":".."}
//
// It is JSON in UTF-8 as a JSON parser reads it, not in one spelling. index
// is the position of the first request that is not valid; rule is a short
// word for the rule it broke, 1 to 64 of a-z, 0-9 and _; message is today's
// error text, cut at a character boundary to at most 4096 bytes and to a
// plaintext of at most 8 KiB. Both are for people to read: a client shows
// them and decides nothing by them.

// DetailPlaintext is what a validation error's detail says.
type DetailPlaintext struct {
	Index   int64
	Rule    string
	Message string
}

const (
	detailIndexOpen   = `{"index":`
	detailRuleOpen    = `,"rule":"`
	detailMessageOpen = `","message":"`
	detailEnd         = `"}`
	maxRuleBytes      = 64
)

// validRule reports whether rule is 1 to 64 of the characters a to z, 0 to 9
// and the underscore.
func validRule(rule string) bool {
	if rule == "" || len(rule) > maxRuleBytes {
		return false
	}
	for i := 0; i < len(rule); i++ {
		c := rule[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// escapedLen returns how many bytes rune r takes in a JSON string as this
// package writes it: the quotation mark, the backslash and the control
// characters escaped, everything else as its UTF-8.
func escapedLen(r rune) int {
	switch {
	case r == '"' || r == '\\' || r == '\b' || r == '\f' || r == '\n' || r == '\r' || r == '\t':
		return 2
	case r < 0x20:
		return 6
	default:
		return utf8.RuneLen(r)
	}
}

// appendEscaped appends rune r as escapedLen counts it.
func appendEscaped(out []byte, r rune) []byte {
	switch r {
	case '"':
		return append(out, '\\', '"')
	case '\\':
		return append(out, '\\', '\\')
	case '\b':
		return append(out, '\\', 'b')
	case '\f':
		return append(out, '\\', 'f')
	case '\n':
		return append(out, '\\', 'n')
	case '\r':
		return append(out, '\\', 'r')
	case '\t':
		return append(out, '\\', 't')
	}
	if r < 0x20 {
		const digits = "0123456789abcdef"
		return append(out, '\\', 'u', '0', '0', digits[r>>4], digits[r&0xf])
	}
	return utf8.AppendRune(out, r)
}

// EncodeDetailPlaintext writes the plaintext of a validation error's detail.
// A byte of message that is not UTF-8 is written as U+FFFD. message is cut at
// a character boundary to at most 4096 bytes, and further until the whole
// plaintext is at most 8 KiB; where the cut falls is not fixed.
func EncodeDetailPlaintext(index int64, rule, message string) ([]byte, error) {
	if index < 0 || index >= MaxRequests || !validRule(rule) {
		return nil, ErrValue
	}
	out := make([]byte, 0, MaxDetailPlaintextBytes)
	out = append(out, detailIndexOpen...)
	out = strconv.AppendInt(out, index, 10)
	out = append(out, detailRuleOpen...)
	out = append(out, rule...)
	out = append(out, detailMessageOpen...)
	room := MaxDetailPlaintextBytes - len(out) - len(detailEnd)
	kept := 0
	for i := 0; i < len(message); {
		r, size := utf8.DecodeRuneInString(message[i:])
		if r == utf8.RuneError && size <= 1 {
			r, size = utf8.RuneError, 1
		}
		i += size
		if kept+utf8.RuneLen(r) > MaxDetailMessageBytes || escapedLen(r) > room {
			break
		}
		kept += utf8.RuneLen(r)
		room -= escapedLen(r)
		out = appendEscaped(out, r)
	}
	return append(out, detailEnd...), nil
}

// ParseDetailPlaintext reads the plaintext of a validation error's detail for
// a batch of count requests, as a JSON parser reads it. Its bytes are checked
// to be valid UTF-8 first, and a byte order mark is refused. Member names are
// compared exactly, after JSON's escapes are read; of a member given twice
// the last counts; any other member is ignored. index is judged by its IEEE
// 754 binary64 value, and has to be a whole number from 0 to count minus 1
// (1.0 and 1e0 are 1, 1e-400 is 0; 1.5, 1e400, true and "1" are refused). An
// escape of a lone surrogate in message is read as U+FFFD and counts as its
// 3 bytes, as Go's JSON parser reads it.
func ParseDetailPlaintext(raw []byte, count int64) (DetailPlaintext, error) {
	if len(raw) > MaxDetailPlaintextBytes {
		return DetailPlaintext{}, ErrTooLarge
	}
	if !utf8.Valid(raw) {
		return DetailPlaintext{}, ErrNotUTF8
	}
	if len(raw) >= len(byteOrderMark) && string(raw[:len(byteOrderMark)]) == byteOrderMark {
		return DetailPlaintext{}, ErrByteOrderMark
	}
	if !json.Valid(raw) {
		return DetailPlaintext{}, ErrNotJSON
	}
	members, err := objectMembers(raw, false)
	if err != nil {
		return DetailPlaintext{}, ErrValue
	}
	rawIndex, hasIndex := members["index"]
	rawRule, hasRule := members["rule"]
	rawMessage, hasMessage := members["message"]
	if !hasIndex || !hasRule || !hasMessage {
		return DetailPlaintext{}, ErrFields
	}
	index, ok := binary64Integer(rawIndex)
	if !ok || index < 0 || index >= count {
		return DetailPlaintext{}, ErrValue
	}
	var rule, message string
	if rawRule[0] != '"' || json.Unmarshal(rawRule, &rule) != nil || !validRule(rule) {
		return DetailPlaintext{}, ErrValue
	}
	if rawMessage[0] != '"' || json.Unmarshal(rawMessage, &message) != nil || len(message) > MaxDetailMessageBytes {
		return DetailPlaintext{}, ErrValue
	}
	return DetailPlaintext{Index: index, Rule: rule, Message: message}, nil
}
