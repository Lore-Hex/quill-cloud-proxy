//go:build cloud_gcp && !cloud_aws && !cloud_azure && llm_multi

package loadroute

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// All fixtures use reserved names and the same artificial byte counter.
func fixture(name, slug string) []byte {
	if len(name) > 255 || len(slug) > 255 {
		panic("oversized fixture")
	}
	b := append([]byte{1, 0, byte(len(name))}, name...)
	b = append(b, 0, byte(len(slug)))
	b = append(b, slug...)
	for i := byte(0); i < 32; i++ {
		b = append(b, i)
	}
	return b
}

func fixturePin(b []byte) string {
	sum := sha256.Sum256(append([]byte("tr/l3/provider/v1\x00"), b...))
	return string(sum[:])
}

func unavailable(t *testing.T, err error) {
	t.Helper()
	if err != errUnavailable || fmt.Sprint(err) != "loadroute: unavailable" {
		t.Fatal("expected the fixed refusal")
	}
	data, e := json.Marshal(err)
	if e != nil || string(data) != "{}" {
		t.Fatal("unexpected diagnostic fields")
	}
	for _, marker := range []string{"unit.example", "test-one"} {
		if strings.Contains(fmt.Sprintf("%#v", err), marker) {
			t.Fatal("diagnostic contains input")
		}
	}
}

func refuse(t *testing.T, opening []byte, pin string) {
	t.Helper()
	before := bytes.Clone(opening)
	err := verify(opening, pin, func(string, string, string) {
		t.Fatal("consumer called on refusal")
	})
	unavailable(t, err)
	if !bytes.Equal(opening, before) {
		t.Fatal("caller input changed")
	}
}

func TestUnavailable(t *testing.T) {
	b := fixture("unit.example", "test-one")
	if !nonzero32([]byte(sourcePin)) || hex.EncodeToString([]byte(sourcePin)) != "9c4bafc97d2cd55b6246a369ae6429a95f8b4708a30ad6a8980af24566948820" {
		t.Fatal("unexpected source commitment")
	}
	unavailable(t, Verify(b))
	refuse(t, b, "")
	// Independent SHA-256 of the 57-byte example with its domain separator.
	pin := fixturePin(b)
	if len(b) != 57 || hex.EncodeToString([]byte(pin)) != "8a82fa2895db0fb0151bde04d00095f6a20794caefff7cdb25368cf38f29f995" {
		t.Fatal("reference framing changed")
	}
	if verify(b, pin, nil) != nil {
		t.Fatal("expected a valid opening")
	}
}

func TestExactBinding(t *testing.T) {
	b := fixture("unit.example", "test-one")
	pin := fixturePin(b)
	for _, p := range []string{"", pin[:31], pin + "\x00", strings.Repeat("\x00", 32), hex.EncodeToString([]byte(pin))} {
		if nonzero32([]byte(p)) {
			t.Fatal("accepted malformed pin")
		}
		refuse(t, b, p)
	}
	for i := range len(pin) {
		changed := []byte(pin)
		changed[i] ^= 1
		refuse(t, b, string(changed))
	}
	for _, changed := range [][]byte{
		fixture("twin.example", "test-one"),
		fixture("unit.example", "test-two"),
	} {
		refuse(t, changed, pin)
	}
	for i := len(b) - 32; i < len(b); i++ {
		changed := bytes.Clone(b)
		changed[i] ^= 1
		refuse(t, changed, pin)
	}
}

func longName() string {
	return strings.Repeat(strings.Repeat("x", 63)+".", 3) + strings.Repeat("y", 53) + ".invalid"
}

func TestVerifiedCopies(t *testing.T) {
	for _, tc := range []struct{ name, slug string }{
		{"a.invalid", "a"},
		{"0.1---2.example", "x-3--0"},
		{"xn-a.invalid", "xn--a"},
		{longName(), strings.Repeat("s", 63)},
	} {
		b := fixture(tc.name, tc.slug)
		if tc.name == longName() && len(b) != 353 {
			t.Fatal("incorrect upper boundary fixture")
		}
		pin := fixturePin(b)
		var name, slug string
		calls := 0
		err := verify(b, pin, func(n, s, verified string) {
			if verified != pin {
				t.Fatal("consumer received a different commitment")
			}
			clear(b)
			calls++
			name, slug = n, s
		})
		if err != nil || calls != 1 || name != tc.name || slug != tc.slug {
			t.Fatal("consumer did not receive exact independent copies")
		}
	}
	for _, pos := range []int{0, 31} {
		b := fixture("unit.example", "test-one")
		suffix := b[len(b)-32:]
		clear(suffix)
		suffix[pos] = 1
		if verify(b, fixturePin(b), nil) != nil {
			t.Fatal("expected any nonzero suffix")
		}
	}
}

func TestFraming(t *testing.T) {
	// Even a matching commitment cannot authorize an invalid wire shape.
	b := fixture("unit.example", "test-one")
	for n := 0; n < len(b); n++ {
		t.Run(fmt.Sprintf("prefix%d", n), func(t *testing.T) {
			refuse(t, b[:n], fixturePin(b[:n]))
		})
	}
	for _, tc := range []struct {
		name  string
		pos   int
		value byte
	}{
		{"version0", 0, 0}, {"version2", 0, 2},
		{"nameHigh", 1, 255}, {"nameShort", 2, 11}, {"nameLong", 2, 13},
		{"slugHigh", 15, 255}, {"slugShort", 16, 7}, {"slugLong", 16, 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := bytes.Clone(b)
			changed[tc.pos] = tc.value
			refuse(t, changed, fixturePin(changed))
		})
	}
	for name, changed := range map[string][]byte{
		"trailing": append(bytes.Clone(b), 0),
		"tooLong":  append(fixture(longName(), strings.Repeat("s", 63)), 0),
		"zero":     append(bytes.Clone(b[:len(b)-32]), make([]byte, 32)...),
	} {
		t.Run(name, func(t *testing.T) { refuse(t, changed, fixturePin(changed)) })
	}
}

func TestSpelling(t *testing.T) {
	for _, tc := range []struct{ id, name string }{
		{"empty", ""}, {"single", "invalid"}, {"root", "a.invalid."},
		{"first", ".invalid"}, {"middle", "a..example"},
		{"large", "x" + strings.Repeat("a.", 123) + "invalid"},
		{"longLabel", strings.Repeat("a", 64) + ".example"},
		{"leading", "-a.example"}, {"trailing", "a-.example"},
		{"prefix", "xn--a.invalid"}, {"second", "x.xn--a.invalid"},
		{"case", "A.example"}, {"space", " a.invalid"}, {"nul", "a\x00.invalid"},
		{"unicode", "á.example"}, {"punctuation", "a_b.invalid"},
		{"path", "a/b.invalid"}, {"port", "a:443.invalid"},
	} {
		t.Run("name-"+tc.id, func(t *testing.T) {
			b := fixture(tc.name, "a")
			refuse(t, b, fixturePin(b))
		})
	}
	for _, tc := range []struct{ id, slug string }{
		{"empty", ""}, {"long", strings.Repeat("x", 64)},
		{"digit", "0a"}, {"leading", "-a"}, {"trailing", "a-"},
		{"case", "aB"}, {"dot", "a.b"}, {"space", "a "},
		{"nul", "a\x00"}, {"unicode", "aé"}, {"symbol", "a_"},
	} {
		t.Run("slug-"+tc.id, func(t *testing.T) {
			b := fixture("unit.example", tc.slug)
			refuse(t, b, fixturePin(b))
		})
	}
	t.Run("terminal", func(t *testing.T) {
		if hasLetter([]byte("123")) || hasLetter([]byte("1-2")) || !hasLetter([]byte("1a")) {
			t.Fatal("terminal label requires a letter")
		}
	})
	t.Run("numeric-terminal", func(t *testing.T) {
		b := fixture("unit.invalid", "a")
		copy(b[3+len("unit."):], "1234567")
		refuse(t, b, fixturePin(b))
	})
}
