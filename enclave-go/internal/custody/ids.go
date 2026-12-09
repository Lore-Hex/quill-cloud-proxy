package custody

import (
	"encoding/hex"
	"errors"
)

// EpochID names one epoch: 16 random bytes, written as lowercase hex in
// messages and logs.
type EpochID [idSize]byte

// BootID names one start of one instance: 16 random bytes, made in memory at
// start and written as lowercase hex.
type BootID [idSize]byte

// RequestID names one hand-off request: 16 random bytes, written as lowercase
// hex.
type RequestID [idSize]byte

var errIDText = errors.New("custody: an id must be 32 lowercase hex digits")

// String returns the id as lowercase hex.
func (id EpochID) String() string { return hex.EncodeToString(id[:]) }

// MarshalText writes the id as lowercase hex.
func (id EpochID) MarshalText() ([]byte, error) { return hexText(id[:]), nil }

// UnmarshalText reads exactly 32 lowercase hex digits.
func (id *EpochID) UnmarshalText(text []byte) error { return parseHex(id[:], text) }

// String returns the id as lowercase hex.
func (id BootID) String() string { return hex.EncodeToString(id[:]) }

// MarshalText writes the id as lowercase hex.
func (id BootID) MarshalText() ([]byte, error) { return hexText(id[:]), nil }

// UnmarshalText reads exactly 32 lowercase hex digits.
func (id *BootID) UnmarshalText(text []byte) error { return parseHex(id[:], text) }

// String returns the id as lowercase hex.
func (id RequestID) String() string { return hex.EncodeToString(id[:]) }

// MarshalText writes the id as lowercase hex.
func (id RequestID) MarshalText() ([]byte, error) { return hexText(id[:]), nil }

// UnmarshalText reads exactly 32 lowercase hex digits.
func (id *RequestID) UnmarshalText(text []byte) error { return parseHex(id[:], text) }

// ParseEpochID reads an epoch id from exactly 32 lowercase hex digits.
func ParseEpochID(text string) (EpochID, error) {
	var id EpochID
	if err := parseHex(id[:], []byte(text)); err != nil {
		return EpochID{}, err
	}
	return id, nil
}

func hexText(raw []byte) []byte {
	out := make([]byte, hex.EncodedLen(len(raw)))
	hex.Encode(out, raw)
	return out
}

// parseHex fills dst from exactly 2*len(dst) lowercase hex digits. Upper case
// is refused, so an id has one spelling.
func parseHex(dst, text []byte) error {
	if len(text) != hex.EncodedLen(len(dst)) {
		return errIDText
	}
	for _, c := range text {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return errIDText
		}
	}
	if _, err := hex.Decode(dst, text); err != nil {
		return errIDText
	}
	return nil
}
