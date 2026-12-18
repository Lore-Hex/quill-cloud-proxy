package sealedfmt

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// Reading JSON that is not in a one spelling: a create, the pool object in
// it, an answer of the API and a validation error's plaintext. These are read
// with encoding/json into maps of raw values, or, a create, value by value
// where it stands, never into structs: encoding/json matches a struct's
// fields to member names ignoring case, and a name has to be compared
// exactly, after JSON's escapes are read.

// isWhiteSpace reports whether c is JSON's white space. A byte order mark is
// not.
func isWhiteSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// startsWith reports whether the JSON value raw, after white space, starts
// with c.
func startsWith(raw []byte, c byte) bool {
	for _, b := range raw {
		if !isWhiteSpace(b) {
			return b == c
		}
	}
	return false
}

// objectMembers reads a JSON object: each member's name, as decoded, to the
// raw bytes of its value. With strict, a member given twice is refused with
// ErrDuplicate; without, the last counts, as stock JSON parsers read it.
// Anything but one JSON object is refused.
func objectMembers(raw []byte, strict bool) (map[string]json.RawMessage, error) {
	if !startsWith(raw, '{') {
		return nil, ErrValue
	}
	names, values, err := orderedMembers(raw)
	if err != nil {
		return nil, err
	}
	members := make(map[string]json.RawMessage, len(names))
	for i, name := range names {
		if _, seen := members[name]; seen && strict {
			return nil, ErrDuplicate
		}
		members[name] = values[i]
	}
	return members, nil
}

// orderedMembers reads a JSON object's members in their order: their names,
// as decoded, and the raw bytes of their values. A name given twice is
// listed twice.
func orderedMembers(raw []byte) (names []string, values []json.RawMessage, err error) {
	if !startsWith(raw, '{') {
		return nil, nil, ErrFields
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, nil, ErrNotJSON
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, nil, ErrNotJSON
		}
		name, ok := token.(string)
		if !ok {
			return nil, nil, ErrNotJSON
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, nil, ErrNotJSON
		}
		names = append(names, name)
		values = append(values, value)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, nil, ErrNotJSON
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, nil, ErrNotJSON
	}
	return names, values, nil
}

// checkNoDuplicates refuses, with ErrDuplicate, a JSON document in which any
// object gives a member twice, at any depth: two names are the same when
// they decode to the same text, as encoding/json decodes them. A document
// that is not JSON is ErrNotJSON, and one over MaxCreateBytes ErrTooLarge.
// The document is of valid UTF-8.
//
// It reads the document byte by byte, and each name as it comes, against
// the names before it in its object: compared with each of them while the
// object has at most smallObject names, and looked up in a set of them
// after. Nothing is kept for an array or for any other value, and what is
// kept for an object goes when it closes: a long list of values keeps
// nothing, and a repeat is found where it stands.
func checkNoDuplicates(raw []byte) error {
	if len(raw) > MaxCreateBytes {
		return ErrTooLarge
	}
	if !json.Valid(raw) {
		return ErrNotJSON
	}
	var (
		open    []openValue
		names   []nameAt
		decoded []byte
	)
	for i := 0; i < len(raw); {
		switch raw[i] {
		case '{':
			open = append(open, openValue{object: true, name: true, first: len(names), decoded: len(decoded)})
			i++
		case '[':
			open = append(open, openValue{first: len(names), decoded: len(decoded)})
			i++
		case '}', ']':
			if len(open) == 0 {
				return ErrNotJSON
			}
			top := open[len(open)-1]
			names, decoded = names[:top.first], decoded[:top.decoded]
			open = open[:len(open)-1]
			i++
		case ',':
			if len(open) > 0 && open[len(open)-1].object {
				open[len(open)-1].name = true
			}
			i++
		case '"':
			end := jsonStringEnd(raw, i)
			if top := len(open) - 1; top >= 0 && open[top].name {
				open[top].name = false
				at := nameAt{from: int32(i + 1), to: int32(end - 1)} // #nosec G115 -- the document is at most MaxCreateBytes, checked above.
				if content := raw[i+1 : end-1]; bytes.IndexByte(content, '\\') >= 0 {
					from := len(decoded)
					decoded = appendUnquoted(decoded, content)
					at = nameAt{from: int32(from), to: int32(len(decoded)), decoded: true} // #nosec G115 -- decoded is never longer than the document.
				}
				var repeated bool
				if names, repeated = open[top].add(raw, decoded, names, at); repeated {
					return ErrDuplicate
				}
				if open[top].seen != nil {
					// The set holds its own copies of the names.
					decoded = decoded[:open[top].decoded]
				}
			}
			i = end
		default:
			i++
		}
	}
	return nil
}

// smallObject is how many names an object may have for checkNoDuplicates to
// compare a new name with each name before it.
const smallObject = 16

// openValue is an object or an array that checkNoDuplicates is in.
type openValue struct {
	// object: an object, not an array. name: the next string in it is a
	// member's name.
	object, name bool
	// first is how many names were kept when the value opened, and decoded
	// how many bytes of decoded names: what it keeps itself comes after
	// them, and goes when it closes.
	first, decoded int
	// seen, once the object has more than smallObject names, is the set of
	// them, and the object keeps no name in names.
	seen map[string]struct{}
}

// nameAt is where a member's name, as decoded, stands: in the document, or,
// for a name with an escape, among the decoded names.
type nameAt struct {
	from, to int32
	decoded  bool
}

// nameText is the text of a name, as decoded.
func nameText(raw, decoded []byte, n nameAt) []byte {
	if n.decoded {
		return decoded[n.from:n.to]
	}
	return raw[n.from:n.to]
}

// add takes the object's next name, n. It reports whether n repeats a name
// before it in the object, and returns the names kept.
func (o *openValue) add(raw, decoded []byte, names []nameAt, n nameAt) ([]nameAt, bool) {
	text := nameText(raw, decoded, n)
	if o.seen != nil {
		if _, ok := o.seen[string(text)]; ok {
			return names, true
		}
		o.seen[string(text)] = struct{}{}
		return names, false
	}
	for _, other := range names[o.first:] {
		if bytes.Equal(nameText(raw, decoded, other), text) {
			return names, true
		}
	}
	names = append(names, n)
	if len(names)-o.first <= smallObject {
		return names, false
	}
	o.seen = make(map[string]struct{}, 2*smallObject)
	for _, other := range names[o.first:] {
		o.seen[string(nameText(raw, decoded, other))] = struct{}{}
	}
	return names[:o.first], false
}

// UTF-16's surrogates, as JSON's escapes write a character beyond U+FFFF:
// a first half from U+D800, a second from U+DC00, both below U+E000.
const (
	surrogateFirst  = 0xd800
	surrogateSecond = 0xdc00
	surrogateEnd    = 0xe000
)

// appendUnquoted appends the text of a JSON string to dst, as encoding/json
// decodes it: content is what stands between the string's quotation marks,
// in a document that is valid JSON of valid UTF-8. An escaped surrogate
// that does not begin a pair with the escape after it is the replacement
// character, as encoding/json has it.
func appendUnquoted(dst, content []byte) []byte {
	for i := 0; i < len(content); {
		c := content[i]
		if c != '\\' {
			dst = append(dst, c)
			i++
			continue
		}
		switch content[i+1] {
		case 'b':
			dst = append(dst, '\b')
		case 'f':
			dst = append(dst, '\f')
		case 'n':
			dst = append(dst, '\n')
		case 'r':
			dst = append(dst, '\r')
		case 't':
			dst = append(dst, '\t')
		case 'u':
			r := hex4(content[i+2 : i+6])
			i += 6
			if surrogateFirst <= r && r < surrogateEnd {
				if r < surrogateSecond && i+6 <= len(content) && content[i] == '\\' && content[i+1] == 'u' {
					if second := hex4(content[i+2 : i+6]); surrogateSecond <= second && second < surrogateEnd {
						dst = utf8.AppendRune(dst, (r-surrogateFirst)<<10|(second-surrogateSecond)+0x10000)
						i += 6
						continue
					}
				}
				r = utf8.RuneError
			}
			dst = utf8.AppendRune(dst, r)
			continue
		default:
			// A quotation mark, a reverse solidus or a solidus.
			dst = append(dst, content[i+1])
		}
		i += 2
	}
	return dst
}

// hex4 reads four hexadecimal digits as a rune; -1 if they are not.
func hex4(digits []byte) rune {
	var r rune
	for _, c := range digits {
		switch {
		case '0' <= c && c <= '9':
			c -= '0'
		case 'a' <= c && c <= 'f':
			c -= 'a' - 10
		case 'A' <= c && c <= 'F':
			c -= 'A' - 10
		default:
			return -1
		}
		r = r*16 + rune(c)
	}
	return r
}

// jsonStringEnd returns the index just past the JSON string whose opening
// quotation mark is raw[i].
func jsonStringEnd(raw []byte, i int) int {
	for i++; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return len(raw)
}

// jsonValueEnd returns the index just past the JSON value whose first byte
// is raw[i].
func jsonValueEnd(raw []byte, i int) int {
	depth := 0
	for i < len(raw) {
		switch raw[i] {
		case '"':
			i = jsonStringEnd(raw, i)
			if depth == 0 {
				return i
			}
			continue
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth <= 0 {
				return i + 1
			}
		default:
			if depth == 0 {
				// A number or a literal ends where white space or a
				// delimiter begins.
				for i < len(raw) && !isWhiteSpace(raw[i]) && raw[i] != ',' && raw[i] != '}' && raw[i] != ']' {
					i++
				}
				return i
			}
		}
		i++
	}
	return i
}

// skipWhiteSpace returns the index of the first byte at or after i that is
// not white space.
func skipWhiteSpace(raw []byte, i int) int {
	for i < len(raw) && isWhiteSpace(raw[i]) {
		i++
	}
	return i
}

// eachValue calls each, in their order, for the values of the JSON object or
// array that raw is, white space around it aside: for a member, with its name
// as written (its JSON string, quotation marks included) and its value, and
// for an element, with a nil name. Each value is the bytes where it stands in
// raw. It stops at the first error that each returns, and returns it. raw is
// valid JSON; open is '{' or '[', and a value that does not open with it is
// ErrFields.
func eachValue(raw []byte, open byte, each func(name, value []byte) error) error {
	i := skipWhiteSpace(raw, 0)
	if i == len(raw) || raw[i] != open {
		return ErrFields
	}
	for i = skipWhiteSpace(raw, i+1); i < len(raw) && raw[i] != '}' && raw[i] != ']'; {
		var name []byte
		if open == '{' {
			end := jsonStringEnd(raw, i)
			name = raw[i:end]
			if i = skipWhiteSpace(raw, end); i == len(raw) || raw[i] != ':' {
				return ErrNotJSON
			}
			i = skipWhiteSpace(raw, i+1)
		}
		end := jsonValueEnd(raw, i)
		if end <= i {
			return ErrNotJSON
		}
		if err := each(name, raw[i:end]); err != nil {
			return err
		}
		if i = skipWhiteSpace(raw, end); i < len(raw) && raw[i] == ',' {
			i = skipWhiteSpace(raw, i+1)
		}
	}
	return nil
}
