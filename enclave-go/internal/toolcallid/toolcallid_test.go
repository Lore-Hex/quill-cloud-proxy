package toolcallid

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
)

func testSecret(fill byte) string {
	secret := make([]byte, keyBytes)
	for i := range secret {
		secret[i] = fill + byte(i)
	}
	return base64.RawURLEncoding.EncodeToString(secret)
}

func mustKeyring(t *testing.T, spec string) *Keyring {
	t.Helper()
	keyring, err := ParseKeyring(spec)
	if err != nil {
		t.Fatal(err)
	}
	return keyring
}

// Anthropic's tool_use ID pattern; every wrapped ID must satisfy it.
var anthropicToolID = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func TestWrapRoundTripsEachShape(t *testing.T) {
	keyring := mustKeyring(t, "1:"+testSecret(1))
	for _, id := range []string{"toolu_bdrk_01A09q90qw90lq917835lq9", "call_abc123", "a1b2c3d4e", "x"} {
		for _, prefix := range []string{MessagesPrefix, CallPrefix, ItemPrefix} {
			wrapped := keyring.Wrap(prefix, id)
			if !strings.HasPrefix(wrapped, prefix+marker) || strings.Contains(wrapped, id) {
				t.Fatalf("Wrap(%q, %q) = %q", prefix, id, wrapped)
			}
			if !anthropicToolID.MatchString(wrapped) || len(wrapped) > 160 {
				t.Fatalf("wrapped ID %q is not a valid tool ID of bounded length", wrapped)
			}
			if again := keyring.Wrap(prefix, id); again != wrapped {
				t.Fatalf("wrapping is not deterministic: %q then %q", wrapped, again)
			}
			if twice := keyring.Wrap(prefix, wrapped); twice != wrapped {
				t.Fatalf("wrapping a wrapped ID changed it: %q", twice)
			}
			got, ok := keyring.Unwrap(wrapped)
			if !ok || got != id {
				t.Fatalf("Unwrap(%q) = %q, %t; want %q", wrapped, got, ok, id)
			}
		}
	}
	// Distinct IDs get distinct nonces: GCM must never reuse one across
	// different plaintexts.
	a, errA := strict.DecodeString(strings.TrimPrefix(keyring.Wrap(MessagesPrefix, "toolu_a"), MessagesPrefix+marker))
	b, errB := strict.DecodeString(strings.TrimPrefix(keyring.Wrap(MessagesPrefix, "toolu_b"), MessagesPrefix+marker))
	if errA != nil || errB != nil || string(a[1:1+nonceLen]) == string(b[1:1+nonceLen]) {
		t.Fatal("distinct IDs wrapped under the same nonce")
	}
	if wrapped := keyring.Wrap("weird_", "call_abc"); !strings.HasPrefix(wrapped, CallPrefix+marker) {
		t.Fatalf("unknown prefix wrapped as %q", wrapped)
	}
	if keyring.Wrap(CallPrefix, "") != "" {
		t.Fatal("an empty ID must stay empty")
	}
	var none *Keyring
	if none.Wrap(CallPrefix, "call_abc") != "call_abc" {
		t.Fatal("a nil keyring must not wrap")
	}
	if got, ok := none.Unwrap("call_abc"); ok || got != "call_abc" {
		t.Fatal("a nil keyring must not unwrap")
	}
}

// A changed byte anywhere, another key, or a value that only looks wrapped
// passes through unchanged and never panics.
func TestUnwrapRejectsForeignAndTampered(t *testing.T) {
	keyring := mustKeyring(t, "1:"+testSecret(1))
	wrapped := keyring.Wrap(MessagesPrefix, "toolu_bdrk_01UpstreamToolCall")
	for i := len(MessagesPrefix + marker); i < len(wrapped); i++ {
		for _, replacement := range []byte{'A', '_', '0'} {
			if wrapped[i] == replacement {
				continue
			}
			tampered := wrapped[:i] + string(replacement) + wrapped[i+1:]
			if got, ok := keyring.Unwrap(tampered); ok || got != tampered {
				t.Fatalf("tampered ID %q unwrapped to %q, %t", tampered, got, ok)
			}
		}
	}
	other := mustKeyring(t, "1:"+testSecret(9))
	if got, ok := other.Unwrap(wrapped); ok || got != wrapped {
		t.Fatalf("another key unwrapped %q to %q", wrapped, got)
	}
	for _, foreign := range []string{
		"", "toolu_bdrk_01A09q90qw90lq917835lq9", "call_abc", "fc_123", "toolu_tr1", "toolu_tr1!!!!",
		"call_tr1AAAA", "toolu_tr1" + strings.Repeat("A", 2000), "TR1" + wrapped,
	} {
		if got, ok := keyring.Unwrap(foreign); ok || got != foreign {
			t.Fatalf("foreign ID %q unwrapped to %q", foreign, got)
		}
	}
	// The format version and key ID are authenticated: the same ciphertext
	// under a different key ID does not open.
	body := strings.TrimPrefix(wrapped, MessagesPrefix+marker)
	blob, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	relabeled := mustKeyring(t, "1:"+testSecret(1)+",2:"+testSecret(1))
	blob[0] = 2
	if _, ok := relabeled.Unwrap(MessagesPrefix + marker + base64.RawURLEncoding.EncodeToString(blob)); ok {
		t.Fatal("a ciphertext opened under a key ID it was not sealed with")
	}
}

func TestKeyRotation(t *testing.T) {
	old := mustKeyring(t, "1:"+testSecret(1))
	rotated := mustKeyring(t, "2:"+testSecret(2)+",1:"+testSecret(1))
	retired := mustKeyring(t, "2:"+testSecret(2))
	fromOld := old.Wrap(CallPrefix, "call_upstream")
	if got, ok := rotated.Unwrap(fromOld); !ok || got != "call_upstream" {
		t.Fatalf("rotated keyring lost an ID wrapped under the old key: %q, %t", got, ok)
	}
	fromNew := rotated.Wrap(CallPrefix, "call_upstream")
	if fromNew == fromOld {
		t.Fatal("rotated keyring still wraps under the old key")
	}
	if got, ok := retired.Unwrap(fromNew); !ok || got != "call_upstream" {
		t.Fatalf("new key cannot unwrap its own ID: %q, %t", got, ok)
	}
	if got, ok := retired.Unwrap(fromOld); ok || got != fromOld {
		t.Fatal("a retired key still unwraps")
	}
}

func TestParseKeyringRejectsMalformedSpecs(t *testing.T) {
	secret := testSecret(1)
	for _, spec := range []string{
		"", "1", secret, "256:" + secret, "-1:" + secret, "x:" + secret, "1:" + secret[:20],
		"1:" + secret + "AAAA", "1:not*base64", "1:" + secret + ",1:" + testSecret(2), "1:" + secret + ",",
	} {
		keyring, err := ParseKeyring(spec)
		if err == nil || keyring != nil {
			t.Fatalf("ParseKeyring(%q) accepted a malformed spec", spec)
		}
		if strings.Contains(err.Error(), secret[:12]) {
			t.Fatalf("error leaks key material: %v", err)
		}
	}
	if _, err := ParseKeyring(" 7:" + secret + "== , 8:" + testSecret(3)); err != nil {
		t.Fatalf("padded, spaced spec rejected: %v", err)
	}
}
