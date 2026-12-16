//go:build cloud_gcp && !cloud_aws && !cloud_azure && llm_multi

// Package loadroute verifies the private opening of a fixed source commitment.
// Verification alone grants no permission to construct a route or send work.
package loadroute

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

const (
	// Fixed 32-byte commitment in the measured source.
	// Verification alone grants no permission.
	sourcePin  = "\x9c\x4b\xaf\xc9\x7d\x2c\xd5\x5b\x62\x46\xa3\x69\xae\x64\x29\xa9\x5f\x8b\x47\x08\xa3\x0a\xd6\xa8\x98\x0a\xf2\x45\x66\x94\x88\x20"
	domain     = "tr/l3/provider/v1\x00"
	maxOpening = 1 + 2 + 253 + 2 + 63 + 32
)

var errUnavailable = errors.New("loadroute: unavailable")

// Verify checks the exact version 1 spelling against the measured source.
// The caller owns the opening and must keep it stable during the call.
// No caller data is retained.
func Verify(opening []byte) error {
	return verify(opening, sourcePin, nil)
}

// A future same-package constructor can consume both names from this same
// verified snapshot. Only this inner check accepts a pin for offline tests.
func verify(opening []byte, pin string, consume func(name, slug, verified string)) error {
	if !nonzero32([]byte(pin)) || len(opening) == 0 || len(opening) > maxOpening {
		return errUnavailable
	}
	var snapshot [maxOpening]byte
	wire := snapshot[:len(opening)]
	copy(wire, opening)
	defer clear(wire)

	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(wire)
	if subtle.ConstantTimeCompare(h.Sum(nil), []byte(pin)) != 1 || wire[0] != 1 {
		return errUnavailable
	}
	name, tail := field(wire[1:])
	slug, suffix := field(tail)
	if !validName(name) || !validLabel(slug) || !letter(slug[0]) || !nonzero32(suffix) {
		return errUnavailable
	}
	if consume != nil {
		consume(string(name), string(slug), pin)
	}
	return nil
}

func nonzero32(b []byte) bool {
	var zero [32]byte
	return len(b) == len(zero) && subtle.ConstantTimeCompare(b, zero[:]) != 1
}

// A missing or truncated field yields an empty label, always invalid.
func field(in []byte) ([]byte, []byte) {
	if len(in) < 2 {
		return nil, nil
	}
	n := int(binary.BigEndian.Uint16(in))
	in = in[2:]
	if n > len(in) {
		return nil, nil
	}
	return in[:n], in[n:]
}

func validName(name []byte) bool {
	if len(name) > 253 {
		return false
	}
	rest := name
	for {
		label, next, more := bytes.Cut(rest, []byte("."))
		if !validLabel(label) || bytes.HasPrefix(label, []byte("xn--")) {
			return false
		}
		if !more {
			// Require a dot and a letter in the last label. Together with
			// the label alphabet this also excludes IP literals.
			return len(label) < len(name) && hasLetter(label)
		}
		rest = next
	}
}

func validLabel(label []byte) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, c := range label {
		if !letter(c) && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func hasLetter(label []byte) bool {
	for _, c := range label {
		if letter(c) {
			return true
		}
	}
	return false
}

func letter(c byte) bool {
	return 'a' <= c && c <= 'z'
}
