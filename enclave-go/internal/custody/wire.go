package custody

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Errors of the strict decoder. Their text is fixed: nothing from a message
// is ever copied into an error.
var (
	errTooLarge     = errors.New("custody: message is over its size limit")
	errNotUTF8      = errors.New("custody: message is not valid UTF-8")
	errSyntax       = errors.New("custody: message is not valid JSON")
	errNotObject    = errors.New("custody: message is not a JSON object")
	errTrailingData = errors.New("custody: data follows the message")
	errNull         = errors.New("custody: null is not allowed in a message")
	errKeyForm      = errors.New("custody: an object key is not a lowercase ASCII name")
	errDuplicateKey = errors.New("custody: an object key appears twice")
	errMissingField = errors.New("custody: a field is missing")
	errTooDeep      = errors.New("custody: message is nested too deeply")
	errInteger      = errors.New("custody: a number is not a whole number from 0 to 2^53")
	errFieldOrType  = errors.New("custody: message has an unknown field or a value of the wrong type")
	errBase64       = errors.New("custody: a byte string is not canonical standard base64 with padding")
	errTokenText    = errors.New("custody: a token is not compact text within its size limit")
)

// decodeStrict is the one decoder of every message this package reads. It
// decodes a single JSON object into out, which must point to a struct whose
// fields all carry json tags, and it refuses:
//
//   - a message over limit, checked before anything is parsed;
//   - bytes that are not UTF-8, not JSON, or not an object;
//   - data after the object;
//   - a null, a number that is not a whole number from 0 to 2^53, nesting
//     deeper than maxJSONDepth;
//   - an object key that is not a lowercase ASCII name (so the standard
//     decoder's case-insensitive matching never applies), a duplicate key
//     at any depth, a missing field at any depth;
//   - an unknown field and a value of the wrong type.
func decodeStrict(data []byte, limit int, out any) error {
	if len(data) > limit {
		return errTooLarge
	}
	if !utf8.Valid(data) {
		return errNotUTF8
	}
	if err := checkShape(data, shapeOf(reflect.TypeOf(out))); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		for _, own := range []error{errBase64, errIDText, errTokenText} {
			if errors.Is(err, own) {
				return own
			}
		}
		return errFieldOrType
	}
	return nil
}

// shape names the keys an object must have. The shape under a key is that of
// the object found there, or of each object in the array found there; it is
// nil for any other value.
type shape map[string]shape

// shapeOf derives a message's shape from its struct type: every tagged field
// is a required key.
func shapeOf(t reflect.Type) shape {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	keys := shape{}
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		keys[name] = shapeOf(field.Type)
	}
	return keys
}

// checkShape walks the message's tokens once. It holds every rule that the
// standard decoder does not apply.
func checkShape(data []byte, root shape) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	type frame struct {
		object  bool
		seen    map[string]struct{}
		want    shape // the keys this object must have
		child   shape // the shape of the value expected next
		wantKey bool
	}
	first, err := decoder.Token()
	if err != nil {
		return errSyntax
	}
	if first != json.Delim('{') {
		return errNotObject
	}
	stack := []frame{{object: true, seen: map[string]struct{}{}, want: root, wantKey: true}}
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].wantKey = true
		}
	}

	for len(stack) > 0 {
		token, err := decoder.Token()
		if err != nil {
			return errSyntax
		}
		top := &stack[len(stack)-1]

		if top.object && top.wantKey {
			if token == json.Delim('}') {
				for key := range top.want {
					if _, ok := top.seen[key]; !ok {
						return errMissingField
					}
				}
				stack = stack[:len(stack)-1]
				valueDone()
				continue
			}
			key, ok := token.(string)
			if !ok {
				return errSyntax
			}
			if !plainKey(key) {
				return errKeyForm
			}
			if _, duplicate := top.seen[key]; duplicate {
				return errDuplicateKey
			}
			top.seen[key] = struct{}{}
			top.child = top.want[key]
			top.wantKey = false
			continue
		}

		switch value := token.(type) {
		case json.Delim:
			switch value {
			case '{':
				if len(stack) >= maxJSONDepth {
					return errTooDeep
				}
				stack = append(stack, frame{object: true, seen: map[string]struct{}{}, want: top.child, wantKey: true})
			case '[':
				if len(stack) >= maxJSONDepth {
					return errTooDeep
				}
				stack = append(stack, frame{child: top.child})
			case ']':
				stack = stack[:len(stack)-1]
				valueDone()
			default:
				return errSyntax
			}
		case nil:
			return errNull
		case json.Number:
			if !wholeNumber(string(value)) {
				return errInteger
			}
			valueDone()
		default:
			valueDone()
		}
	}

	if _, err := decoder.Token(); err != io.EOF {
		return errTrailingData
	}
	return nil
}

// plainKey reports whether an object key consists of a-z, 0-9 and underscore
// only. Every key of every format does.
func plainKey(key string) bool {
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// wholeNumber reports whether a JSON number is written as digits only and is
// at most 2^53. That refuses a sign, a fraction and an exponent.
func wholeNumber(literal string) bool {
	for i := 0; i < len(literal); i++ {
		if literal[i] < '0' || literal[i] > '9' {
			return false
		}
	}
	n, err := strconv.ParseInt(literal, 10, 64)
	return err == nil && n <= maxInteger
}

// b64 is a byte string in a message: standard base64 with padding, in its one
// canonical spelling.
type b64 []byte

// MarshalJSON writes the bytes as a base64 string.
func (b b64) MarshalJSON() ([]byte, error) {
	out := make([]byte, 0, base64.StdEncoding.EncodedLen(len(b))+2)
	out = append(out, '"')
	out = base64.StdEncoding.AppendEncode(out, b)
	out = append(out, '"')
	return out, nil
}

// UnmarshalJSON reads a base64 string. It refuses an escape, a line break,
// missing padding and padding bits that are not zero. If decoding fails
// part way, it clears the whole buffer before returning the error.
func (b *b64) UnmarshalJSON(data []byte) error {
	if len(data) < 2 || data[0] != '"' || data[len(data)-1] != '"' {
		return errBase64
	}
	text := data[1 : len(data)-1]
	if bytes.ContainsAny(text, "\r\n") {
		return errBase64
	}
	needed := base64.StdEncoding.DecodedLen(len(text))
	var decoded []byte
	if cap(*b) >= needed {
		decoded = (*b)[:needed]
	} else {
		decoded = make([]byte, needed)
	}
	n, err := base64.StdEncoding.Strict().Decode(decoded, text)
	if err != nil {
		clear(decoded)
		*b = nil
		return errBase64
	}
	*b = decoded[:n]
	return nil
}

// tokenText is an attestation token in a message: the compact text itself as
// a JSON string, not base64.
type tokenText []byte

// MarshalJSON writes the token as a JSON string. It is the one place that
// checks a token this package is given to send, so no caller can write a
// message with text in it that is not a token.
func (t tokenText) MarshalJSON() ([]byte, error) {
	if !validToken(t) {
		return nil, errTokenText
	}
	out := make([]byte, 0, len(t)+2)
	out = append(out, '"')
	out = append(out, t...)
	out = append(out, '"')
	return out, nil
}

// UnmarshalJSON reads a token. It refuses an escape and every character a
// compact token cannot hold.
func (t *tokenText) UnmarshalJSON(data []byte) error {
	if len(data) < 2 || data[0] != '"' || data[len(data)-1] != '"' {
		return errTokenText
	}
	text := data[1 : len(data)-1]
	if !validToken(text) {
		return errTokenText
	}
	*t = bytes.Clone(text)
	return nil
}

// validToken reports whether a token is 1 to maxTokenBytes characters of the
// base64url alphabet and dots, which is all a compact token holds. Whether it
// is a token that verifies is the token verifier's question.
func validToken(token []byte) bool {
	if len(token) == 0 || len(token) > maxTokenBytes {
		return false
	}
	for _, c := range token {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// validDigest reports whether s is an image digest: "sha256:" and 64
// lowercase hex digits.
func validDigest(s string) bool {
	const prefix = "sha256:"
	if len(s) != len(prefix)+64 || s[:len(prefix)] != prefix {
		return false
	}
	for i := len(prefix); i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
