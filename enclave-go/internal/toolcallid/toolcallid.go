// Package toolcallid turns a provider's tool-call ID into a provider-neutral
// gateway ID and back.
//
// A tool-call ID names the provider that minted it (toolu_bdrk_..., call_...,
// a nine-character Mistral ID). Routes that hide what serves them hand the
// client a wrapped ID instead, and the client replays it in tool_result,
// role=tool or function_call_output on a later turn. The gateway keeps no
// conversation state, so the wrapped ID carries the provider's ID itself,
// encrypted and authenticated under a key every replica holds:
//
//	<prefix> "tr1" base64url(kid || nonce || AES-256-GCM(id) || tag)
//
// The prefix is the shape the client expects (toolu_ for Messages, call_ for
// chat and Responses call IDs, fc_ for Responses item IDs). The nonce is
// derived from the ID (HMAC-SHA256), so one provider ID always wraps to one
// gateway ID: a Responses stream that names a call in several events, and a
// JSON reply, agree without per-request state. Equal IDs therefore produce
// equal wrapped IDs, which reveals only that they are the same call.
//
// Unwrap never fails a request. Anything that is not an ID this keyring
// wrapped (a client's own ID, a public route's ID, a tampered or truncated
// one, one under a retired key) comes back unchanged with ok=false.
package toolcallid

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

// Client-facing prefixes, one per wire shape.
const (
	MessagesPrefix = "toolu_"
	CallPrefix     = "call_"
	ItemPrefix     = "fc_"
)

const (
	marker   = "tr1"
	label    = "trustedrouter/tool-call-id/v1"
	keyBytes = 32
	nonceLen = 12
	tagLen   = 16
	// maxWrapped bounds the work spent on a replayed ID. Wrapped provider IDs
	// are under 200 characters.
	maxWrapped = 1024
)

var prefixes = [...]string{MessagesPrefix, CallPrefix, ItemPrefix}

// strict rejects non-canonical encodings, so each ID has one wrapped form.
var strict = base64.RawURLEncoding.Strict()

type key struct {
	aead     cipher.AEAD
	nonceKey []byte
}

// Keyring wraps under its current key and unwraps under any of its keys, so a
// key can be rotated in before the old one is retired.
type Keyring struct {
	current byte
	keys    map[byte]key
}

// ParseKeyring reads "<kid>:<base64url 32-byte key>[,<kid>:<key>...]". The
// first entry wraps; every entry unwraps. kid is 0-255. Errors never include
// key material.
func ParseKeyring(spec string) (*Keyring, error) {
	keyring := &Keyring{keys: map[byte]key{}}
	for i, entry := range strings.Split(spec, ",") {
		kidText, encoded, ok := strings.Cut(strings.TrimSpace(entry), ":")
		if !ok {
			return nil, fmt.Errorf("toolcallid: entry %d is not <kid>:<base64url key>", i)
		}
		kid, err := strconv.ParseUint(kidText, 10, 8)
		if err != nil {
			return nil, fmt.Errorf("toolcallid: entry %d: kid must be 0-255", i)
		}
		if _, repeated := keyring.keys[byte(kid)]; repeated {
			return nil, fmt.Errorf("toolcallid: kid %d appears twice", kid)
		}
		secret, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(encoded, "="))
		if err != nil || len(secret) != keyBytes {
			return nil, fmt.Errorf("toolcallid: kid %d: key must be %d bytes, base64url encoded", kid, keyBytes)
		}
		derived, err := deriveKey(secret)
		if err != nil {
			return nil, fmt.Errorf("toolcallid: kid %d: %w", kid, err)
		}
		keyring.keys[byte(kid)] = derived
		if i == 0 {
			keyring.current = byte(kid)
		}
	}
	return keyring, nil
}

func deriveKey(secret []byte) (key, error) {
	encryptKey, err := hkdf.Key(sha256.New, secret, nil, label+"/encrypt", keyBytes)
	if err != nil {
		return key{}, err
	}
	nonceKey, err := hkdf.Key(sha256.New, secret, nil, label+"/nonce", keyBytes)
	if err != nil {
		return key{}, err
	}
	block, err := aes.NewCipher(encryptKey)
	if err != nil {
		return key{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return key{}, err
	}
	return key{aead: aead, nonceKey: nonceKey}, nil
}

// additionalData binds the format version and key ID.
func additionalData(kid byte) []byte {
	return append([]byte(label), kid)
}

// Wrap returns the gateway ID for a provider's tool-call ID. prefix is one of
// the package prefixes; any other value wraps as CallPrefix. An empty ID, or
// one this keyring already wrapped, comes back unchanged.
func (k *Keyring) Wrap(prefix, id string) string {
	if k == nil || id == "" {
		return id
	}
	if _, wrapped := k.Unwrap(id); wrapped {
		return id
	}
	known := false
	for _, candidate := range prefixes {
		known = known || prefix == candidate
	}
	if !known {
		prefix = CallPrefix
	}
	current := k.keys[k.current]
	ad := additionalData(k.current)
	mac := hmac.New(sha256.New, current.nonceKey)
	_, _ = mac.Write(ad)
	_, _ = mac.Write([]byte(id))
	nonce := mac.Sum(nil)[:nonceLen]
	blob := make([]byte, 0, 1+nonceLen+len(id)+tagLen)
	blob = append(blob, k.current)
	blob = append(blob, nonce...)
	blob = current.aead.Seal(blob, nonce, []byte(id), ad)
	return prefix + marker + base64.RawURLEncoding.EncodeToString(blob)
}

// Unwrap returns the provider ID inside a gateway ID this keyring wrapped.
// Anything else comes back unchanged with ok=false.
func (k *Keyring) Unwrap(id string) (string, bool) {
	if k == nil || len(id) > maxWrapped {
		return id, false
	}
	rest, found := "", false
	for _, prefix := range prefixes {
		if rest, found = strings.CutPrefix(id, prefix+marker); found {
			break
		}
	}
	if !found {
		return id, false
	}
	blob, err := strict.DecodeString(rest)
	if err != nil || len(blob) <= 1+nonceLen+tagLen {
		return id, false
	}
	keyForID, known := k.keys[blob[0]]
	if !known {
		return id, false
	}
	plain, err := keyForID.aead.Open(nil, blob[1:1+nonceLen], blob[1+nonceLen:], additionalData(blob[0]))
	if err != nil {
		return id, false
	}
	return string(plain), true
}
