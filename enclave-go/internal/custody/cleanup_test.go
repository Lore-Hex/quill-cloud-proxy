package custody

import (
	"bytes"
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"testing"
)

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func TestSealBundleClearsPlaintext(t *testing.T) {
	id, err := NewIdentity(newTestRand("seal cleanup"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hpke.MLKEM768X25519().NewPublicKey(id.kemPub)
	if err != nil {
		t.Fatal(err)
	}
	info := []byte("custody-test-info")

	t.Run("on success", func(t *testing.T) {
		plaintext := bytes.Repeat([]byte{0x5a}, 128)
		want := bytes.Clone(plaintext)
		enc, ciphertext, err := sealBundle(pub, info, plaintext)
		if err != nil {
			t.Fatalf("sealBundle: %v", err)
		}
		if !allZero(plaintext) {
			t.Fatalf("sealBundle left non-zero bytes in plaintext after success")
		}
		recipient, err := hpke.NewRecipient(enc, id.secret().kemKey, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
		if err != nil {
			t.Fatalf("NewRecipient: %v", err)
		}
		opened, err := recipient.Open(nil, ciphertext)
		if err != nil || !bytes.Equal(opened, want) {
			t.Fatalf("opened plaintext does not match: err=%v", err)
		}
	})

	t.Run("on failure", func(t *testing.T) {
		plaintext := bytes.Repeat([]byte{0xa5}, 128)
		if _, _, err := sealBundle(nil, info, plaintext); err == nil {
			t.Fatalf("sealBundle succeeded with a nil key")
		}
		if !allZero(plaintext) {
			t.Fatalf("sealBundle left non-zero bytes in plaintext after failure")
		}
	})
}

func TestOpenBundleClearsPlaintext(t *testing.T) {
	id, err := NewIdentity(newTestRand("open cleanup"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hpke.MLKEM768X25519().NewPublicKey(id.kemPub)
	if err != nil {
		t.Fatal(err)
	}
	info := []byte("custody-test-info")
	secret := bytes.Repeat([]byte{0x3c}, 128)

	seal := func(t *testing.T) (enc, ciphertext []byte) {
		t.Helper()
		enc, ct, err := sealBundle(pub, info, bytes.Clone(secret))
		if err != nil {
			t.Fatalf("sealBundle: %v", err)
		}
		return enc, ct
	}

	t.Run("when callback returns nil", func(t *testing.T) {
		enc, ciphertext := seal(t)
		var seen []byte
		err := openBundle(id.secret().kemKey, enc, info, ciphertext, func(plaintext []byte) error {
			seen = plaintext
			if !bytes.Equal(plaintext, secret) {
				t.Fatalf("callback did not receive the expected plaintext")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("openBundle: %v", err)
		}
		if len(seen) != len(secret) || !allZero(seen) {
			t.Fatalf("openBundle left non-zero bytes in plaintext after callback returned nil")
		}
	})

	t.Run("when callback returns an error", func(t *testing.T) {
		enc, ciphertext := seal(t)
		sentinel := errors.New("callback refused")
		var seen []byte
		err := openBundle(id.secret().kemKey, enc, info, ciphertext, func(plaintext []byte) error {
			seen = plaintext
			if !bytes.Equal(plaintext, secret) {
				t.Fatalf("callback did not receive the expected plaintext")
			}
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("openBundle err = %v, want sentinel", err)
		}
		if len(seen) != len(secret) || !allZero(seen) {
			t.Fatalf("openBundle left non-zero bytes in plaintext after callback returned an error")
		}
	})
}

func TestMalformedBase64SeedClearsPartialDecode(t *testing.T) {
	// Pin the standard decoder behavior involved in the malformed-seed path:
	// ten valid quartets produce 30 decoded bytes before the trailing bad
	// characters fail.
	text := []byte("QUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJD!!!!")
	decodedLen := base64.StdEncoding.DecodedLen(len(text))
	raw := make([]byte, decodedLen)
	n, err := base64.StdEncoding.Strict().Decode(raw, text)
	if err == nil || n != 30 || !bytes.Equal(raw[:n], bytes.Repeat([]byte("ABC"), 10)) {
		t.Fatalf("unexpected base64 decoder behavior: n=%d err=%v", n, err)
	}
	clear(raw)

	buf := bytes.Repeat([]byte{0xff}, decodedLen+8)
	parsed := b64(buf[:0])
	quoted := append(append([]byte{'"'}, text...), '"')
	if err := parsed.UnmarshalJSON(quoted); !errors.Is(err, errBase64) || parsed != nil {
		t.Fatalf("UnmarshalJSON = %v (parsed=%v), want errBase64 and nil", err, parsed)
	}
	if !allZero(buf[:decodedLen]) {
		t.Fatalf("failed base64 decode left non-zero bytes behind: %x", buf[:decodedLen])
	}
}

func TestDecodeBundleClearsSeedsOnSuccessAndRefusal(t *testing.T) {
	fleet := newTestFleet(t)
	doc, bundle := fleet.publish(testDigest("h"), testDigest("r"))
	now := fleet.clock.Unix()
	e1 := testEpoch{record: recordAt(now-20, 0x01), seed: seedBytes(0x11)}
	e2 := testEpoch{record: recordAt(now-10, 0x02), seed: seedBytes(0x22)}

	t.Run("valid bundle", func(t *testing.T) {
		text := bundleText(t, []testEpoch{e1, e2}, doc, bundle)
		var wire bundleWire
		incoming, err := decodeBundle(text, &wire)
		if err != nil {
			t.Fatalf("decodeBundle: %v", err)
		}
		defer incoming.discard()
		if len(wire.Epochs) != 2 {
			t.Fatalf("decoded %d epochs, want 2", len(wire.Epochs))
		}
		for i := range wire.Epochs {
			if len(wire.Epochs[i].Seed) != seedSize || !allZero(wire.Epochs[i].Seed) {
				t.Fatalf("epoch %d seed buffer was not cleared after decode", i)
			}
		}
	})

	refusalCases := map[string][]byte{
		"wrong version": replaceOnce(t, bundleText(t, []testEpoch{e1}, doc, bundle), `"v":1`, `"v":2`),
		"missing list":  bundleText(t, []testEpoch{e1}, nil, bundle),
		"bad second record": func() []byte {
			bad := e2
			bad.record.Version = 2
			return bundleText(t, []testEpoch{e1, bad}, doc, bundle)
		}(),
		"duplicate epoch id": func() []byte {
			dup := e2
			dup.record.EpochID = e1.record.EpochID
			return bundleText(t, []testEpoch{e1, dup}, doc, bundle)
		}(),
		"short second seed": func() []byte {
			short := e2
			short.seed = bytes.Repeat([]byte{0x33}, seedSize-1)
			return bundleText(t, []testEpoch{e1, short}, doc, bundle)
		}(),
	}
	for name, text := range refusalCases {
		t.Run(name, func(t *testing.T) {
			var wire bundleWire
			if _, err := decodeBundle(text, &wire); err == nil {
				t.Fatalf("%s: decodeBundle succeeded", name)
			}
			if len(wire.Epochs) == 0 {
				t.Fatalf("%s: expected decoded epoch slots in wire", name)
			}
			for i := range wire.Epochs {
				if !allZero(wire.Epochs[i].Seed) {
					t.Fatalf("%s: epoch %d seed buffer was not cleared on refusal", name, i)
				}
			}
		})
	}

	t.Run("partial base64 seed decode in second epoch", func(t *testing.T) {
		base := bundleText(t, []testEpoch{e1, e2}, doc, bundle)
		e2Encoded := base64.StdEncoding.EncodeToString(e2.seed)
		partial := "QUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJD!!!!"
		broken := replaceOnce(t, base, `"`+e2Encoded+`"`, `"`+partial+`"`)

		buf0 := make([]byte, 64)
		buf1 := bytes.Repeat([]byte{0xff}, 64)
		wire := bundleWire{
			Epochs: []bundleEpochWire{
				{Seed: b64(buf0[:0])},
				{Seed: b64(buf1[:0])},
			},
		}
		if _, err := decodeBundle(broken, &wire); !errors.Is(err, errBase64) {
			t.Fatalf("decodeBundle err = %v, want errBase64", err)
		}
		if !allZero(buf0) {
			t.Fatalf("first epoch seed buffer was not cleared when second epoch failed base64 decode")
		}
		if !allZero(buf1[:base64.StdEncoding.DecodedLen(len(partial))]) {
			t.Fatalf("second epoch partial base64 decode buffer was not cleared")
		}
	})
}
