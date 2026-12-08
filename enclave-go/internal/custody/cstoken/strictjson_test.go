package cstoken

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestDecodeObjectKeepsWhatItReadsExactly(t *testing.T) {
	got, err := decodeObject([]byte(" \n\t{\"iss\":\"a\",\"Iss\":\"b\",\"n\":12345678901234567890,\"f\":1e400,\"t\":true,\"z\":null," +
		"\"esc\":\"\\u0041\\/\",\"list\":[1,\"two\",[],{}],\"obj\":{\"deep\":{\"er\":[{\"k\":0.10}]}}}\r\n "))
	if err != nil {
		t.Fatalf("decodeObject: %v", err)
	}
	want := map[string]any{
		"iss":  "a",
		"Iss":  "b", // another key, not the same one in another case
		"n":    json.Number("12345678901234567890"),
		"f":    json.Number("1e400"),
		"t":    true,
		"z":    nil,
		"esc":  "A/",
		"list": []any{json.Number("1"), "two", []any{}, map[string]any{}},
		"obj":  map[string]any{"deep": map[string]any{"er": []any{map[string]any{"k": json.Number("0.10")}}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decodeObject = %#v\nwant %#v", got, want)
	}
	if empty, err := decodeObject([]byte("{}")); err != nil || len(empty) != 0 {
		t.Fatalf("decodeObject({}) = %v, %v", empty, err)
	}
}

func TestDecodeObjectNestingLimit(t *testing.T) {
	// The top-level object is at depth 0. A value may sit inside at most
	// maxJSONDepth objects and lists; one more is refused.
	nest := func(open, value, shut string, levels int) []byte {
		return []byte(`{"a":` + strings.Repeat(open, levels) + value + strings.Repeat(shut, levels) + `}`)
	}
	for _, tc := range []struct {
		name string
		at   func(levels int) []byte
	}{
		{"lists", func(levels int) []byte { return nest("[", "", "]", levels) }},
		{"objects", func(levels int) []byte { return nest(`{"a":`, "1", "}", levels) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeObject(tc.at(maxJSONDepth - 1)); err != nil {
				t.Fatalf("nesting at the limit was refused: %v", err)
			}
			if _, err := decodeObject(tc.at(maxJSONDepth)); err == nil {
				t.Fatal("nesting past the limit was accepted")
			}
			if _, err := decodeObject(tc.at(20000)); err == nil {
				t.Fatal("very deep nesting was accepted")
			}
		})
	}
}

func TestDecodeObjectRefuses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
	}{
		// not one object
		{"nothing", ""},
		{"only spaces", "  \n"},
		{"null", "null"},
		{"a list", `[{"a":1}]`},
		{"an empty list", "[]"},
		{"a string", `"a"`},
		{"a number", "1"},
		{"true", "true"},

		// a key given twice
		{"a key twice", `{"a":1,"a":2}`},
		{"a key twice with the same value", `{"a":1,"a":1}`},
		{"a key twice, far apart", `{"a":1,"b":2,"c":3,"a":4}`},
		{"a key twice in an inner object", `{"o":{"a":1,"a":2}}`},
		{"a key twice in an object in a list", `{"l":[1,{"a":1,"a":2}]}`},
		{"a key twice, three deep", `{"o":{"p":{"q":[{"a":1,"a":2}]}}}`},
		{"a key twice, once spelled by an escape", `{"a":1,"\u0061":2}`},
		{"a key twice, escaped spelling first", `{"\u0061":1,"a":2}`},
		{"an empty key twice", `{"":1,"":2}`},

		// data after the object
		{"a second object", `{"a":1}{}`},
		{"a second object after a space", `{"a":1} {}`},
		{"a second object after a newline", "{\"a\":1}\n{\"a\":1}"},
		{"a word", `{"a":1}x`},
		{"a comma", `{"a":1},`},
		{"a closing bracket", `{"a":1}]`},
		{"a closing brace", `{"a":1}}`},
		{"null after it", `{"a":1} null`},
		{"a zero byte", "{\"a\":1}\x00"},
		{"a comment", `{"a":1}//x`},

		// not JSON
		{"a comma before the closing brace", `{"a":1,}`},
		{"a comma before the closing bracket", `{"a":[1,]}`},
		{"no colon", `{"a" 1}`},
		{"no value", `{"a":}`},
		{"no comma in a list", `{"a":[1 2]}`},
		{"no comma in an object", `{"a":1 "b":2}`},
		{"a bare key", `{a:1}`},
		{"a number as a key", `{1:1}`},
		{"single quotes", `{'a':1}`},
		{"no closing brace", `{"a":1`},
		{"no closing bracket", `{"a":[1}`},
		{"a bracket closed by a brace", `{"a":[1}}`},
		{"a leading zero", `{"a":01}`},
		{"a plus sign", `{"a":+1}`},
		{"not a number", `{"a":NaN}`},
		{"a bad escape", `{"a":"\x"}`},
		{"a raw newline in a string", "{\"a\":\"\n\"}"},
		{"a comment in front", `/**/{"a":1}`},
		{"a byte order mark", "\xef\xbb\xbf{}"},

		// not UTF-8
		{"a value that is not UTF-8", "{\"a\":\"\xff\"}"},
		{"a key that is not UTF-8", "{\"\xc3\x28\":1}"},
		{"half a character at the end", "{\"a\":\"\xe2\x82\"}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := decodeObject([]byte(tc.input)); err == nil {
				t.Fatalf("decodeObject accepted %q as %v", tc.input, got)
			}
		})
	}
}

func TestDecodeSegment(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  string
	}{
		{"", ""},
		{"YQ", "a"},
		{"YWI", "ab"},
		{"YWJj", "abc"},
		{"-_-_", "\xfb\xff\xbf"},
	} {
		got, err := decodeSegment([]byte(tc.input))
		if err != nil || string(got) != tc.want {
			t.Fatalf("decodeSegment(%q) = %q, %v; want %q", tc.input, got, err, tc.want)
		}
	}
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"padding", "YQ=="},
		{"padding on a full group", "YWJj="},
		{"spare bits set, one byte", "YR"},
		{"spare bits set, two bytes", "YWJ"},
		{"a length no encoding has", "YWJjY"},
		{"a newline at the end", "YWJj\n"},
		{"a newline in the middle", "YW\nJj"},
		{"a carriage return", "YW\rJj"},
		{"a space", "YW Jj"},
		{"the other alphabet's plus", "+_-_"},
		{"the other alphabet's slash", "-/-_"},
		{"a dot", "YW.Jj"},
		{"a zero byte", "YWJj\x00"},
		{"a letter outside ASCII", "YWJ\xc3\xa9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := decodeSegment([]byte(tc.input)); err == nil {
				t.Fatalf("decodeSegment accepted %q as %q", tc.input, got)
			}
		})
	}
}
