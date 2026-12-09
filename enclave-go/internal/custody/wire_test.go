package custody

import (
	"errors"
	"strings"
	"testing"
)

// sample is a small message that uses every kind of field the formats have.
type sample struct {
	V     int64       `json:"v"`
	Name  string      `json:"name"`
	Inner sampleInner `json:"inner"`
	Items []sampleRow `json:"items"`
}

type sampleInner struct {
	Bytes b64 `json:"bytes"`
}

type sampleRow struct {
	ID EpochID `json:"id"`
}

// escapedEquals and escapedA are the JSON escapes of "=" and "a". A string
// written with an escape is the same string to a JSON reader, and is refused
// where one spelling is required.
const (
	escapedEquals = "\\u003d"
	escapedA      = "\\u0061"
)

const sampleOK = `{"v":1,"name":"a","inner":{"bytes":"AQI="},"items":[{"id":"000102030405060708090a0b0c0d0e0f"}]}`

func decodeSample(text string) error {
	var out sample
	return decodeStrict([]byte(text), 1<<10, &out)
}

func TestDecodeStrictAcceptsAWellFormedMessage(t *testing.T) {
	var out sample
	if err := decodeStrict([]byte(sampleOK), len(sampleOK), &out); err != nil {
		t.Fatalf("decodeStrict: %v", err)
	}
	if out.V != 1 || out.Name != "a" || string(out.Inner.Bytes) != "\x01\x02" || len(out.Items) != 1 || out.Items[0].ID[15] != 0x0f {
		t.Fatalf("decoded %+v", out)
	}
	// Space around the object is not data.
	if err := decodeSample(" \n" + sampleOK + "\n "); err != nil {
		t.Fatalf("space around the message was refused: %v", err)
	}
}

func TestDecodeStrictEnforcesTheSizeLimitBeforeParsing(t *testing.T) {
	var out sample
	if err := decodeStrict([]byte(sampleOK), len(sampleOK)-1, &out); !errors.Is(err, errTooLarge) {
		t.Fatalf("a message one byte over the limit: err = %v, want errTooLarge", err)
	}
	// Bytes that are not JSON at all are refused for their size first.
	if err := decodeStrict([]byte(strings.Repeat("x", 100)), 99, &out); !errors.Is(err, errTooLarge) {
		t.Fatalf("an oversized message that is not JSON: err = %v, want errTooLarge", err)
	}
}

func TestDecodeStrictRefusals(t *testing.T) {
	cases := []struct {
		name string
		text string
		want error
	}{
		{"not UTF-8", "{\"v\":1,\"name\":\"a\xff\",\"inner\":{\"bytes\":\"AQI=\"},\"items\":[]}", errNotUTF8},
		{"an array", `[1]`, errNotObject},
		{"a string", `"v"`, errNotObject},
		{"not JSON", `{"v":1,`, errSyntax},
		{"empty", ``, errSyntax},
		{"data after the message", sampleOK + `{"v":1}`, errTrailingData},
		{"a number after the message", sampleOK + ` 7`, errTrailingData},
		{"text after the message", sampleOK + ` x`, errTrailingData},
		{"a null", `{"v":1,"name":null,"inner":{"bytes":"AQI="},"items":[]}`, errNull},
		{"a nested null", `{"v":1,"name":"a","inner":{"bytes":null},"items":[]}`, errNull},
		{"a key in upper case", `{"V":1,"name":"a","inner":{"bytes":"AQI="},"items":[]}`, errKeyForm},
		{"a key in both cases", `{"v":1,"V":2,"name":"a","inner":{"bytes":"AQI="},"items":[]}`, errKeyForm},
		{"a nested key in both cases", `{"v":1,"name":"a","inner":{"bytes":"AQI=","BYTES":"AQI="},"items":[]}`, errKeyForm},
		{"a key in mixed case", `{"v":1,"Name":"a","inner":{"bytes":"AQI="},"items":[]}`, errKeyForm},
		{"a nested key in upper case", `{"v":1,"name":"a","inner":{"Bytes":"AQI="},"items":[]}`, errKeyForm},
		{"a key outside ASCII", `{"v":1,"name":"a","inner":{"bytes":"AQI="},"items":[],"ſ":1}`, errKeyForm},
		{"a duplicate key", `{"v":1,"v":1,"name":"a","inner":{"bytes":"AQI="},"items":[]}`, errDuplicateKey},
		{"a nested duplicate key", `{"v":1,"name":"a","inner":{"bytes":"AQI=","bytes":"AQI="},"items":[]}`, errDuplicateKey},
		{"a duplicate key in an array", `{"v":1,"name":"a","inner":{"bytes":"AQI="},"items":[{"id":"000102030405060708090a0b0c0d0e0f","id":"000102030405060708090a0b0c0d0e0f"}]}`, errDuplicateKey},
		{"a missing field", `{"v":1,"inner":{"bytes":"AQI="},"items":[]}`, errMissingField},
		{"a missing nested field", `{"v":1,"name":"a","inner":{},"items":[]}`, errMissingField},
		{"a missing field in an array", `{"v":1,"name":"a","inner":{"bytes":"AQI="},"items":[{}]}`, errMissingField},
		{"an unknown field", `{"v":1,"name":"a","inner":{"bytes":"AQI="},"items":[],"extra":1}`, errFieldOrType},
		{"a nested unknown field", `{"v":1,"name":"a","inner":{"bytes":"AQI=","extra":1},"items":[]}`, errFieldOrType},
		{"a value of the wrong type", `{"v":"1","name":"a","inner":{"bytes":"AQI="},"items":[]}`, errFieldOrType},
		{"a negative number", `{"v":-1,"name":"a","inner":{"bytes":"AQI="},"items":[]}`, errInteger},
		{"minus zero", `{"v":-0,"name":"a","inner":{"bytes":"AQI="},"items":[]}`, errInteger},
		{"a fraction", `{"v":1.0,"name":"a","inner":{"bytes":"AQI="},"items":[]}`, errInteger},
		{"an exponent", `{"v":1e0,"name":"a","inner":{"bytes":"AQI="},"items":[]}`, errInteger},
		{"a number over 2^53", `{"v":9007199254740993,"name":"a","inner":{"bytes":"AQI="},"items":[]}`, errInteger},
		{"base64 without padding", `{"v":1,"name":"a","inner":{"bytes":"AQI"},"items":[]}`, errBase64},
		{"base64 with stray padding bits", `{"v":1,"name":"a","inner":{"bytes":"AQJ="},"items":[]}`, errBase64},
		{"base64url", `{"v":1,"name":"a","inner":{"bytes":"-_8="},"items":[]}`, errBase64},
		{"base64 with an escape", `{"v":1,"name":"a","inner":{"bytes":"AQI` + escapedEquals + `"},"items":[]}`, errBase64},
		{"a number where bytes belong", `{"v":1,"name":"a","inner":{"bytes":12},"items":[]}`, errBase64},
		{"an id in upper case", `{"v":1,"name":"a","inner":{"bytes":"AQI="},"items":[{"id":"000102030405060708090A0B0C0D0E0F"}]}`, errIDText},
		{"an id that is short", `{"v":1,"name":"a","inner":{"bytes":"AQI="},"items":[{"id":"000102030405060708090a0b0c0d"}]}`, errIDText},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := decodeSample(tc.text); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDecodeStrictAcceptsTheLargestInteger(t *testing.T) {
	if err := decodeSample(`{"v":9007199254740992,"name":"a","inner":{"bytes":"AQI="},"items":[]}`); err != nil {
		t.Fatalf("2^53 was refused: %v", err)
	}
}

func TestDecodeStrictBoundsNesting(t *testing.T) {
	type open struct {
		A any `json:"a"`
	}
	nested := func(depth int) string {
		return `{"a":` + strings.Repeat("[", depth) + strings.Repeat("]", depth) + `}`
	}
	var out open
	// The object is one level; maxJSONDepth-1 arrays inside it reach the bound.
	if err := decodeStrict([]byte(nested(maxJSONDepth-1)), 1<<10, &out); err != nil {
		t.Fatalf("nesting at the bound was refused: %v", err)
	}
	if err := decodeStrict([]byte(nested(maxJSONDepth)), 1<<10, &out); !errors.Is(err, errTooDeep) {
		t.Fatalf("nesting over the bound: err = %v, want errTooDeep", err)
	}
	deepObjects := strings.Repeat(`{"a":`, maxJSONDepth+1) + `1` + strings.Repeat(`}`, maxJSONDepth+1)
	if err := decodeStrict([]byte(deepObjects), 1<<10, &out); !errors.Is(err, errTooDeep) {
		t.Fatalf("nested objects over the bound: err = %v, want errTooDeep", err)
	}
}

func TestBase64RefusesALineBreak(t *testing.T) {
	// The JSON decoder never hands a raw line break to UnmarshalJSON; the
	// rule is checked directly because the base64 decoder would skip one.
	var b b64
	if err := b.UnmarshalJSON([]byte("\"AQ\nI=\"")); !errors.Is(err, errBase64) {
		t.Fatalf("err = %v, want errBase64", err)
	}
	if err := b.UnmarshalJSON([]byte("\"AQ\rI=\"")); !errors.Is(err, errBase64) {
		t.Fatalf("err = %v, want errBase64", err)
	}
	if err := b.UnmarshalJSON([]byte(`"AQI="`)); err != nil || string(b) != "\x01\x02" {
		t.Fatalf("canonical base64: %q, %v", b, err)
	}
}

func TestTokenText(t *testing.T) {
	type holder struct {
		Token tokenText `json:"token"`
	}
	decode := func(text string) error {
		var out holder
		return decodeStrict([]byte(text), maxTokenBytes+100, &out)
	}
	if err := decode(`{"token":"abc.DEF.ghi-_"}`); err != nil {
		t.Fatalf("compact text was refused: %v", err)
	}
	refused := map[string]string{
		"empty":               `{"token":""}`,
		"a space":             `{"token":"a b"}`,
		"a plus sign":         `{"token":"a+b"}`,
		"padding":             `{"token":"ab=="}`,
		"an escape":           `{"token":"` + escapedA + `b"}`,
		"a quote":             `{"token":"a\"b"}`,
		"outside ASCII":       `{"token":"aé"}`,
		"a number":            `{"token":123}`,
		"one over the limit":  `{"token":"` + strings.Repeat("a", maxTokenBytes+1) + `"}`,
		"a line break escape": `{"token":"a\nb"}`,
	}
	for name, text := range refused {
		if err := decode(text); !errors.Is(err, errTokenText) {
			t.Errorf("%s: err = %v, want errTokenText", name, err)
		}
	}
	if err := decode(`{"token":"` + strings.Repeat("a", maxTokenBytes) + `"}`); err != nil {
		t.Fatalf("a token at the limit was refused: %v", err)
	}
	if _, err := (tokenText("a b")).MarshalJSON(); !errors.Is(err, errTokenText) {
		t.Fatalf("encoding text that is not a token: err = %v, want errTokenText", err)
	}
}

func TestValidDigest(t *testing.T) {
	good := testDigest("a")
	if !validDigest(good) {
		t.Fatalf("%q was refused", good)
	}
	bad := []string{
		"",
		good[:len(good)-1],
		good + "0",
		"sha512:" + good[7:],
		"SHA256:" + good[7:],
		"sha256:" + strings.ToUpper(good[7:]),
		"sha256:" + strings.Repeat("g", 64),
		good[7:],
	}
	for _, digest := range bad {
		if validDigest(digest) {
			t.Errorf("%q was accepted", digest)
		}
	}
}

func TestParseEpochID(t *testing.T) {
	id, err := ParseEpochID("000102030405060708090a0b0c0d0e0f")
	if err != nil || id.String() != "000102030405060708090a0b0c0d0e0f" {
		t.Fatalf("ParseEpochID: %v, %v", id, err)
	}
	for _, text := range []string{
		"",
		"000102030405060708090a0b0c0d0e",     // 30 digits
		"000102030405060708090a0b0c0d0e0",    // 31 digits
		"000102030405060708090A0B0C0D0E0F",   // upper case
		"000102030405060708090a0b0c0d0e0g",   // not hex
		" 00102030405060708090a0b0c0d0e0f",   // a space
		"000102030405060708090a0b0c0d0e0f00", // 34 digits
	} {
		if _, err := ParseEpochID(text); !errors.Is(err, errIDText) {
			t.Errorf("%q: err = %v, want errIDText", text, err)
		}
	}
}
