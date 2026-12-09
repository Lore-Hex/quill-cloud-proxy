package format3

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestTextByteIsPrintableASCIIWithoutQuoteAndBackslash(t *testing.T) {
	for c := 0; c < 256; c++ {
		want := c >= 0x20 && c <= 0x7e && c != 0x22 && c != 0x5c
		if textByte(byte(c)) != want {
			t.Errorf("textByte(0x%02x) = %v, want %v", c, !want, want)
		}
	}
	if validText("", 10) || !validText("a", 1) || validText("ab", 1) {
		t.Error("validText: length rules")
	}
}

func TestReaderInteger(t *testing.T) {
	cases := []struct {
		in   string
		ok   bool
		want int64
		rest string
	}{
		{"0", true, 0, ""},
		{"7", true, 7, ""},
		{"10,", true, 10, ","},
		{"1800000000}", true, 1800000000, "}"},
		{"9007199254740992", true, 1 << 53, ""},
		{"9007199254740993", false, 0, ""},  // 2^53 + 1
		{"99999999999999999", false, 0, ""}, // 17 digits
		{"00", false, 0, ""},
		{"01", false, 0, ""},
		{"", false, 0, ""},
		{"-1", false, 0, ""},
		{"+1", false, 0, ""},
		{" 1", false, 0, ""},
		{"x", false, 0, ""},
		{"1.0", true, 1, ".0"}, // the digits are a number; what follows is the caller's literal to refuse
		{"1e3", true, 1, "e3"},
	}
	for _, tc := range cases {
		r := newReader([]byte(tc.in))
		got := r.integer()
		if r.bad == tc.ok {
			t.Errorf("integer(%q): refused=%v, want refused=%v", tc.in, r.bad, !tc.ok)
			continue
		}
		if tc.ok && (got != tc.want || string(r.rest) != tc.rest) {
			t.Errorf("integer(%q) = %d, rest %q; want %d, rest %q", tc.in, got, r.rest, tc.want, tc.rest)
		}
		if !tc.ok && got != 0 {
			t.Errorf("integer(%q) returned %d with a refusal", tc.in, got)
		}
	}
	for v := int64(0); v < 2000; v++ {
		r := newReader(appendInteger(nil, v))
		if got := r.integer(); got != v || !r.end() {
			t.Fatalf("%d does not read back", v)
		}
	}
	if validInteger(-1) || !validInteger(0) || !validInteger(maxInteger) || validInteger(maxInteger+1) {
		t.Error("validInteger: range")
	}
}

func TestReaderText(t *testing.T) {
	good := []struct {
		in, want, rest string
		limit          int
	}{
		{`abc"`, "abc", `"`, 3},
		{`a b/c:d.e-f_g%"x`, "a b/c:d.e-f_g%", `"x`, 64},
		{"~!#$&'()*+,;<=>?@[]^`{|}\"", "~!#$&'()*+,;<=>?@[]^`{|}", `"`, 64},
	}
	for _, tc := range good {
		r := newReader([]byte(tc.in))
		if got := r.text(tc.limit); r.bad || got != tc.want || string(r.rest) != tc.rest {
			t.Errorf("text(%q) = %q, rest %q, refused %v", tc.in, got, r.rest, r.bad)
		}
	}
	bad := []string{
		`"`,        // empty
		`abcd"`,    // over the limit of 3
		`abc`,      // no end
		"a\x00c\"", // a control character
		"a\tc\"",   // a tab
		"a\nc\"",   // a line break
		"a\x7fc\"", // DEL
		"a\\c\"",   // a backslash, so no escape is ever read
		"aéc\"",    // not ASCII
		"a\xffc\"", // not UTF-8 either
	}
	for _, in := range bad {
		r := newReader([]byte(in))
		if got := r.text(3); !r.bad || got != "" {
			t.Errorf("text(%q) = %q, refused %v; want a refusal", in, got, r.bad)
		}
	}
}

func TestReaderLiteralFixedTailAndEnd(t *testing.T) {
	r := newReader([]byte(`{"a":1}`))
	r.literal(`{"a":`)
	if got := r.fixed(1); string(got) != "1" {
		t.Fatalf("fixed = %q", got)
	}
	r.literal("}")
	if !r.end() {
		t.Fatal("the walk used every byte and met no mismatch, and end says otherwise")
	}

	r = newReader([]byte(`{"a":1} `))
	r.literal(`{"a":1}`)
	if r.end() {
		t.Error("end accepts bytes that were not read")
	}

	r = newReader([]byte(`{"A":1}`))
	r.literal(`{"a":`)
	if !r.bad || r.end() {
		t.Error("literal accepted another spelling")
	}
	// A mismatch is remembered also when nothing is left to read.
	r = newReader(nil)
	r.literal("{")
	if r.end() {
		t.Error("end forgot a mismatch on an empty object")
	}
	r = newReader([]byte("ab"))
	r.literal("ab")
	r.literal("c")
	if r.end() {
		t.Error("end forgot a mismatch after the last byte")
	}

	r = newReader([]byte(`{"A":1}`))
	r.literal(`{"a":`)
	// After a mismatch nothing is read and nothing is returned.
	if r.fixed(1) != nil || r.text(8) != "" || r.integer() != 0 || r.boolean() || r.tail(0) != nil {
		t.Error("a reader went on after a mismatch")
	}

	r = newReader([]byte("ab"))
	if r.fixed(3) != nil || !r.bad {
		t.Error("fixed took more than there is")
	}

	r = newReader([]byte("content--"))
	if got := r.tail(2); string(got) != "content" || string(r.rest) != "--" {
		t.Errorf("tail = %q, rest %q", got, r.rest)
	}
	r = newReader([]byte("-"))
	if r.tail(2) != nil || !r.bad {
		t.Error("tail accepted an object shorter than its ending")
	}
}

func TestReaderBoolean(t *testing.T) {
	for in, want := range map[string]bool{"true": true, "false": false, "true}": true, "false,": false} {
		r := newReader([]byte(in))
		if got := r.boolean(); r.bad || got != want || len(r.rest) != len(in)-len(appendBoolean(nil, want)) {
			t.Errorf("boolean(%q) = %v, rest %q, refused %v", in, got, r.rest, r.bad)
		}
	}
	for _, in := range []string{"", "t", "tru", "True", "TRUE", "1", "0", "null", `"true"`, " true", "fals"} {
		r := newReader([]byte(in))
		if got := r.boolean(); !r.bad || got {
			t.Errorf("boolean(%q) = %v, refused %v; want a refusal", in, got, r.bad)
		}
	}
	if string(appendBoolean(nil, true)) != "true" || string(appendBoolean(nil, false)) != "false" {
		t.Error("appendBoolean")
	}
}

func TestReaderHex(t *testing.T) {
	var two [2]byte
	r := newReader([]byte("0aff"))
	r.hex(two[:])
	if r.bad || two != [2]byte{0x0a, 0xff} || !r.end() {
		t.Errorf("hex: %x refused=%v", two, r.bad)
	}
	for _, in := range []string{"0AFF", "0af", "0afg", "0a f", ""} {
		r := newReader([]byte(in))
		r.hex(two[:])
		if !r.bad {
			t.Errorf("hex(%q) accepted", in)
		}
	}
}

func TestBase64HasOneSpelling(t *testing.T) {
	// The fixed lengths in the formats are those of the standard encoding.
	for name, pair := range map[string][2]int{
		"a wrapped data key": {wrappedDEKText, WrappedDEKSize},
		"a nonce":            {nonceText, NonceSize},
		"a MAC":              {macText, MACSize},
	} {
		if pair[0] != base64.StdEncoding.EncodedLen(pair[1]) {
			t.Errorf("the base64 length of %s is %d, not %d", name, base64.StdEncoding.EncodedLen(pair[1]), pair[0])
		}
	}

	raw := []byte{0xfb, 0xff, 0x01, 0x02}
	good := base64.StdEncoding.EncodeToString(raw) // "+/8BAg=="
	if good != "+/8BAg==" {
		t.Fatalf("the test's own value changed: %q", good)
	}
	var four [4]byte
	if !decodeBase64(four[:], []byte(good)) || !bytes.Equal(four[:], raw) {
		t.Fatal("decodeBase64 refused the standard spelling")
	}
	if got, ok := decodeBase64Any([]byte(good)); !ok || !bytes.Equal(got, raw) {
		t.Fatal("decodeBase64Any refused the standard spelling")
	}
	if got, ok := decodeBase64Any(nil); !ok || len(got) != 0 {
		t.Error("decodeBase64Any refused the spelling of nothing")
	}

	bad := map[string]string{
		"no padding":               "+/8BAg",
		"one padding sign short":   "+/8BAg=",
		"the URL alphabet":         "-_8BAg==",
		"padding bits not zero":    "+/8BAh==",
		"a line break inside":      "+/8B\nAg==",
		"a carriage return inside": "+/8B\rAg==",
		"a line break at the end":  "+/8BAg==\n",
		// The standard decoder skips line breaks, and four of them keep the
		// length a multiple of four.
		"four line breaks inside":     "+/8B\n\n\n\nAg==",
		"two carriage returns inside": "+/8B\r\n\r\nAg==",
		"four carriage returns alone": "+/8B\r\r\r\rAg==",
		"a space":                     "+/8B Ag==",
		"a quotation mark":            "+/8B\"g==",
		"padding in the middle":       "+/==BAg=",
		"extra padding":               "+/8BAg====",
	}
	for name, text := range bad {
		if _, ok := decodeBase64Any([]byte(text)); ok {
			t.Errorf("decodeBase64Any accepted %s (%q)", name, text)
		}
		if decodeBase64(four[:], []byte(text)) {
			t.Errorf("decodeBase64 accepted %s (%q)", name, text)
		}
	}
	// The right spelling of another length is not the spelling of these four
	// bytes. The last two are as long as the right spelling and hold five and
	// six bytes: the decoder must be given room for them and not the four.
	for _, text := range []string{"+/8B", "+/8BAgM=", "+/8BAgME"} {
		before := four
		if decodeBase64(four[:], []byte(text)) {
			t.Errorf("decodeBase64 accepted %q for four bytes", text)
		}
		if four != before {
			t.Errorf("decodeBase64 wrote the bytes of %q before refusing them", text)
		}
	}

	// Every length round-trips, and one character more or less never does.
	for n := 0; n < 40; n++ {
		raw := sequence(0xe0, n)
		text := appendBase64(nil, raw)
		got, ok := decodeBase64Any(text)
		if !ok || !bytes.Equal(got, raw) {
			t.Fatalf("%d bytes do not read back", n)
		}
		if _, ok := decodeBase64Any(append(text, 'A')); ok {
			t.Errorf("%d bytes: one more character was accepted", n)
		}
		if n > 0 {
			if _, ok := decodeBase64Any(text[:len(text)-1]); ok {
				t.Errorf("%d bytes: one character less was accepted", n)
			}
		}
	}
	if strings.ContainsAny(string(appendBase64(nil, sequence(0, 200))), "\r\n") {
		t.Error("the writer breaks lines")
	}
}
