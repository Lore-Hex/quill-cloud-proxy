package format3

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestArtifactRoundTrip(t *testing.T) {
	artifact := testArtifact(t)
	stored := mustBytes(t)(artifact.Encode())
	if len(stored) != artifactFixedBytes+len(appendBase64(nil, artifact.Ciphertext)) {
		t.Errorf("the stored artifact is %d bytes, which is not the fixed part plus its ciphertext's base64", len(stored))
	}
	parsed, err := ParseArtifact(stored)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed, artifact) {
		t.Fatalf("parsed %+v, wrote %+v", parsed, artifact)
	}
	// The parsed ciphertext is the parser's own: changing the stored bytes
	// afterwards does not change it.
	clear(stored)
	if !bytes.Equal(parsed.Ciphertext, artifact.Ciphertext) {
		t.Error("the parsed ciphertext shares memory with the stored bytes")
	}

	plaintext, err := DecryptContent(testDEK(), parsed.Nonce, testManagedID, testArtifactName, parsed.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != testPlaintext {
		t.Errorf("opened %q", plaintext)
	}
}

func TestArtifactHasOneSpelling(t *testing.T) {
	stored := mustBytes(t)(testArtifact(t).Encode())
	text := string(stored)
	// The test's own picture of the layout, so that a change of it shows.
	const (
		epochHex   = "000102030405060708090a0b0c0d0e0f"
		wrappedB64 = "wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t/g4eLj5OXm5+jp6uvs7e7v8PHy8/T19vf4+fr7"
		nonceB64   = "oKGio6Slpqeoqaqr"
		// The same nonce without its last byte, with one byte more, and cut
		// to nine bytes, each in its right base64 spelling.
		nonce11B64 = "oKGio6Slpqeoqao="
		nonce13B64 = "oKGio6SlpqeoqaqrrA=="
		nonce9B64  = "oKGio6Slpqeo"
	)
	head := `{"version":3,"epoch":"` + epochHex + `","wrapped_dek":"` + wrappedB64 + `","nonce":"` + nonceB64 + `","ciphertext":"`
	if !strings.HasPrefix(text, head) || !strings.HasSuffix(text, `"}`) {
		t.Fatalf("the stored artifact does not have the layout this test expects:\n%s", text)
	}
	ciphertextB64 := text[len(head) : len(text)-2]

	wrong := map[string]string{
		"empty":                        "",
		"a JSON null":                  "null",
		"an empty object":              "{}",
		"an array around it":           "[" + text + "]",
		"version 2":                    strings.Replace(text, `"version":3`, `"version":2`, 1),
		"version 1":                    strings.Replace(text, `"version":3`, `"version":1`, 1),
		"version 4":                    strings.Replace(text, `"version":3`, `"version":4`, 1),
		"version 03":                   strings.Replace(text, `"version":3`, `"version":03`, 1),
		"version 3.0":                  strings.Replace(text, `"version":3`, `"version":3.0`, 1),
		"version as text":              strings.Replace(text, `"version":3`, `"version":"3"`, 1),
		"today's artifact":             `{"version":2,"kms_key":"projects/p/locations/l/keyRings/r/cryptoKeys/k","wrapped_dek":"` + wrappedB64 + `","nonce":"` + nonceB64 + `","ciphertext":"` + ciphertextB64 + `"}`,
		"a cloud key field first":      strings.Replace(text, `{"version":3,`, `{"kms_key":"k","version":3,`, 1),
		"a cloud key field second":     strings.Replace(text, `"version":3,`, `"version":3,"kms_key":"k",`, 1),
		"a cloud key field in between": strings.Replace(text, `","nonce":"`, `","kms_key":"k","nonce":"`, 1),
		"a cloud key field last":       text[:len(text)-1] + `,"kms_key":"k"}`,
		"another field last":           text[:len(text)-1] + `,"side":{}}`,
		"the epoch twice":              strings.Replace(text, `"epoch":"`+epochHex+`",`, `"epoch":"`+epochHex+`","epoch":"`+epochHex+`",`, 1),
		"the ciphertext twice":         text[:len(text)-1] + `,"ciphertext":"` + ciphertextB64 + `"}`,
		"nonce before wrapped_dek": `{"version":3,"epoch":"` + epochHex + `","nonce":"` + nonceB64 +
			`","wrapped_dek":"` + wrappedB64 + `","ciphertext":"` + ciphertextB64 + `"}`,
		"epoch before version":               `{"epoch":"` + epochHex + `","version":3,` + text[len(`{"version":3,"epoch":"`+epochHex+`",`):],
		"no epoch":                           strings.Replace(text, `"epoch":"`+epochHex+`",`, ``, 1),
		"no nonce":                           strings.Replace(text, `"nonce":"`+nonceB64+`",`, ``, 1),
		"a space after the brace":            "{ " + text[1:],
		"a space after a colon":              strings.Replace(text, `"version":3`, `"version": 3`, 1),
		"a space after a comma":              strings.Replace(text, `3,"epoch"`, `3, "epoch"`, 1),
		"a space before the last brace":      text[:len(text)-1] + " }",
		"a space in front":                   " " + text,
		"a line break at the end":            text + "\n",
		"a space at the end":                 text + " ",
		"a second object after it":           text + text,
		"a byte order mark":                  "\xef\xbb\xbf" + text,
		"an upper-case key":                  strings.Replace(text, `"epoch"`, `"Epoch"`, 1),
		"an escaped key":                     strings.Replace(text, `"epoch"`, `"`+backslashU+`0065poch"`, 1),
		"the epoch in upper case":            strings.Replace(text, "0a0b0c0d0e0f", "0A0B0C0D0E0F", 1),
		"an epoch one digit short":           strings.Replace(text, epochHex, epochHex[1:], 1),
		"an epoch one digit long":            strings.Replace(text, epochHex, epochHex+"0", 1),
		"an epoch that is not hex":           strings.Replace(text, epochHex, "g"+epochHex[1:], 1),
		"an escaped epoch":                   strings.Replace(text, epochHex, backslashU+`0030`+epochHex[1:], 1),
		"a wrapped key of 57 bytes":          strings.Replace(text, wrappedB64, wrappedB64[:76], 1),
		"a wrapped key of 63 bytes":          strings.Replace(text, wrappedB64, wrappedB64+"AAAA", 1),
		"a wrapped key with a break":         strings.Replace(text, wrappedB64, wrappedB64[:40]+"\n"+wrappedB64[41:], 1),
		"a wrapped key in URL base64":        strings.Replace(text, wrappedB64, strings.Replace(wrappedB64, "/", "_", 1), 1),
		"a nonce of 11 bytes":                strings.Replace(text, `"nonce":"`+nonceB64, `"nonce":"`+nonce11B64, 1),
		"a nonce of 13 bytes":                strings.Replace(text, `"nonce":"`+nonceB64, `"nonce":"`+nonce13B64, 1),
		"a nonce of 9 bytes":                 strings.Replace(text, `"nonce":"`+nonceB64, `"nonce":"`+nonce9B64, 1),
		"a nonce as null":                    strings.Replace(text, `"nonce":"`+nonceB64+`"`, `"nonce":null`, 1),
		"an empty ciphertext":                head + `"}`,
		"a ciphertext shorter than a tag":    head + "AAAAAAAAAAAAAAAAAAAA" + `"}`, // 15 bytes
		"a ciphertext without padding":       head + strings.TrimRight(ciphertextB64, "=") + `"}`,
		"a ciphertext with a line break":     head + ciphertextB64[:4] + "\n" + ciphertextB64[4:] + `"}`,
		"a ciphertext with four line breaks": head + ciphertextB64[:4] + "\n\n\n\n" + ciphertextB64[4:] + `"}`,
		"a ciphertext with a quotation mark": head + ciphertextB64[:4] + `"` + ciphertextB64[5:] + `"}`,
		"a ciphertext with an escape":        head + backslashU + `0041` + ciphertextB64[4:] + `"}`,
		"no closing brace":                   text[:len(text)-1],
		"no closing quotation mark":          text[:len(text)-2] + "}",
	}
	if strings.TrimRight(ciphertextB64, "=") == ciphertextB64 {
		t.Fatal("the test's ciphertext has no padding, so one case shows nothing")
	}
	for name, input := range wrong {
		if input == text {
			t.Fatalf("%s: the case does not change the artifact", name)
		}
		if _, err := ParseArtifact([]byte(input)); !errors.Is(err, ErrSpelling) {
			t.Errorf("%s: got %v, want ErrSpelling", name, err)
		}
	}

	// A ciphertext of exactly one tag is the shortest that parses.
	shortest := Artifact{Epoch: testEpoch, WrappedDEK: testWrapped(), Nonce: testNonce(), Ciphertext: make([]byte, TagSize)}
	if _, err := ParseArtifact(mustBytes(t)(shortest.Encode())); err != nil {
		t.Errorf("a ciphertext of one tag: %v", err)
	}
	shortest.Ciphertext = make([]byte, TagSize-1)
	if _, err := shortest.Encode(); !errors.Is(err, ErrValue) {
		t.Errorf("writing a ciphertext shorter than a tag: %v", err)
	}
}

func TestArtifactSizeIsCheckedFirst(t *testing.T) {
	artifact := testArtifact(t)
	stored := mustBytes(t)(artifact.Encode())

	if _, err := parseArtifact(stored, len(stored)); err != nil {
		t.Fatalf("an artifact of exactly the limit: %v", err)
	}
	if _, err := parseArtifact(stored, len(stored)-1); !errors.Is(err, ErrTooLarge) {
		t.Errorf("an artifact one byte over the limit: %v", err)
	}
	// Over the limit is the answer whatever the bytes are: nothing is parsed.
	if _, err := parseArtifact(bytes.Repeat([]byte{'x'}, 100), 99); !errors.Is(err, ErrTooLarge) {
		t.Errorf("bytes that are no artifact, over the limit: %v", err)
	}
	if _, err := parseArtifact(bytes.Repeat([]byte{'x'}, 100), 100); !errors.Is(err, ErrSpelling) {
		t.Errorf("bytes that are no artifact, within the limit: %v", err)
	}

	if _, err := artifact.encode(len(stored)); err != nil {
		t.Errorf("writing an artifact of exactly the limit: %v", err)
	}
	if _, err := artifact.encode(len(stored) - 1); !errors.Is(err, ErrTooLarge) {
		t.Errorf("writing an artifact one byte over the limit: %v", err)
	}
	if _, err := artifact.encode(len(artifact.Ciphertext) - 1); !errors.Is(err, ErrTooLarge) {
		t.Errorf("writing a ciphertext that alone is over the limit: %v", err)
	}
	if MaxObjectBytes != 256<<20 {
		t.Errorf("MaxObjectBytes is %d, not the store's 256 MiB", MaxObjectBytes)
	}
}

func TestContentOpensUnderItsOwnKeyBatchAndNameOnly(t *testing.T) {
	nonce := testNonce()
	ciphertext, err := EncryptContent(testDEK(), nonce, testManagedID, testArtifactName, []byte(testPlaintext))
	if err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) != len(testPlaintext)+TagSize {
		t.Errorf("the ciphertext is %d bytes for %d of content", len(ciphertext), len(testPlaintext))
	}
	if bytes.Contains(ciphertext, []byte(testPlaintext)) {
		t.Error("the content is in the ciphertext as it is")
	}

	otherKey := testDEK()
	otherKey[0] ^= 1
	otherNonce := nonce
	otherNonce[11] ^= 1
	otherID := strings.Replace(testManagedID, "ff", "fe", 1)
	// Two runs of one Pool item: the names differ in the run only.
	runOne := "trustedrouter-batches/v1/auction/artifacts/" + testPoolID + "/items/00000007.12-1.enc"
	runTwo := "trustedrouter-batches/v1/auction/artifacts/" + testPoolID + "/items/00000007.12-2.enc"

	refused := map[string]func() ([]byte, error){
		"another key": func() ([]byte, error) {
			return DecryptContent(otherKey, nonce, testManagedID, testArtifactName, ciphertext)
		},
		"another nonce": func() ([]byte, error) {
			return DecryptContent(testDEK(), otherNonce, testManagedID, testArtifactName, ciphertext)
		},
		"another batch": func() ([]byte, error) {
			return DecryptContent(testDEK(), nonce, otherID, testArtifactName, ciphertext)
		},
		"another object's name": func() ([]byte, error) {
			return DecryptContent(testDEK(), nonce, testManagedID, strings.Replace(testArtifactName, "00000001", "00000002", 1), ciphertext)
		},
		"the state beside the result": func() ([]byte, error) {
			return DecryptContent(testDEK(), nonce, testManagedID, strings.Replace(testArtifactName, "/items/", "/states/", 1), ciphertext)
		},
		"a changed first byte": func() ([]byte, error) {
			changed := bytes.Clone(ciphertext)
			changed[0] ^= 1
			return DecryptContent(testDEK(), nonce, testManagedID, testArtifactName, changed)
		},
		"a changed tag": func() ([]byte, error) {
			changed := bytes.Clone(ciphertext)
			changed[len(changed)-1] ^= 1
			return DecryptContent(testDEK(), nonce, testManagedID, testArtifactName, changed)
		},
		"a ciphertext cut short": func() ([]byte, error) {
			return DecryptContent(testDEK(), nonce, testManagedID, testArtifactName, ciphertext[:len(ciphertext)-1])
		},
		"no ciphertext": func() ([]byte, error) {
			return DecryptContent(testDEK(), nonce, testManagedID, testArtifactName, nil)
		},
	}
	for name, open := range refused {
		if plaintext, err := open(); !errors.Is(err, ErrOpen) || plaintext != nil {
			t.Errorf("%s: got %q, %v; want ErrOpen", name, plaintext, err)
		}
	}

	first, err := EncryptContent(testDEK(), nonce, testPoolID, runOne, []byte(testPlaintext))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptContent(testDEK(), nonce, testPoolID, runTwo, first); !errors.Is(err, ErrOpen) {
		t.Errorf("one run's result opened under the other run's name: %v", err)
	}
	if _, err := DecryptContent(testDEK(), nonce, testPoolID, runOne, first); err != nil {
		t.Errorf("a run's result under its own name: %v", err)
	}

	// Empty content is content.
	empty, err := EncryptContent(testDEK(), nonce, testManagedID, testArtifactName, nil)
	if err != nil || len(empty) != TagSize {
		t.Fatalf("empty content: %d bytes, %v", len(empty), err)
	}
	if plaintext, err := DecryptContent(testDEK(), nonce, testManagedID, testArtifactName, empty); err != nil || len(plaintext) != 0 {
		t.Errorf("empty content read back as %q, %v", plaintext, err)
	}
}

func TestContentRefusesAKeyOrANameWithoutAForm(t *testing.T) {
	nonce := testNonce()
	for _, size := range []int{0, 16, 24, 31, 33, 64} {
		key := make([]byte, size)
		if _, err := EncryptContent(key, nonce, testManagedID, testArtifactName, nil); !errors.Is(err, ErrKey) {
			t.Errorf("writing under a key of %d bytes: %v", size, err)
		}
		if _, err := DecryptContent(key, nonce, testManagedID, testArtifactName, make([]byte, TagSize)); !errors.Is(err, ErrKey) {
			t.Errorf("opening under a key of %d bytes: %v", size, err)
		}
	}
	if _, err := EncryptContent(testDEK(), nonce, "batch_x", testArtifactName, nil); !errors.Is(err, ErrValue) {
		t.Errorf("writing for an id of no form: %v", err)
	}
	if _, err := EncryptContent(testDEK(), nonce, testManagedID, "", nil); !errors.Is(err, ErrValue) {
		t.Errorf("writing under no name: %v", err)
	}
	if _, err := DecryptContent(testDEK(), nonce, testManagedID, "name\n", make([]byte, TagSize)); !errors.Is(err, ErrValue) {
		t.Errorf("opening under a name with a line break: %v", err)
	}
}
