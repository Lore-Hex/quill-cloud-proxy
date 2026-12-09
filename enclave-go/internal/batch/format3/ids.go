package format3

import "encoding/hex"

// EpochID names a custody epoch: 16 bytes, written as 32 lowercase hex
// digits. It has the shape of step 1's epoch id and no dependency on it.
type EpochID [EpochIDSize]byte

// String returns the id as lowercase hex.
func (id EpochID) String() string { return hex.EncodeToString(id[:]) }

// ParseEpochID reads an epoch id from exactly 32 lowercase hex digits.
func ParseEpochID(text string) (EpochID, bool) {
	var id EpochID
	if !parseHex(id[:], []byte(text)) {
		return EpochID{}, false
	}
	return id, true
}

// The two kinds of job, as a manifest names them.
const (
	KindManaged = "managed"
	KindPool    = "pool"
)

const (
	managedIDPrefix = "batch_"
	poolIDPrefix    = "batch_pool_"
	batchIDHexSize  = 32
	ownerHexSize    = 2 * HashSize
)

// ValidBatchID reports whether id is a batch id of the given kind: the kind's
// prefix and 32 lowercase hex digits. No id is of both kinds.
func ValidBatchID(kind, id string) bool {
	switch kind {
	case KindManaged:
		return validPrefixedHex(id, managedIDPrefix)
	case KindPool:
		return validPrefixedHex(id, poolIDPrefix)
	default:
		return false
	}
}

// KindOfBatchID returns the kind whose form the batch id has.
func KindOfBatchID(id string) (string, bool) {
	for _, kind := range []string{KindManaged, KindPool} {
		if ValidBatchID(kind, id) {
			return kind, true
		}
	}
	return "", false
}

// ValidOwner reports whether hash has the form of an owner's key hash: 64
// lowercase hex digits.
func ValidOwner(hash string) bool {
	return len(hash) == ownerHexSize && lowerHex([]byte(hash))
}

func validPrefixedHex(id, prefix string) bool {
	if len(id) != len(prefix)+batchIDHexSize || id[:len(prefix)] != prefix {
		return false
	}
	return lowerHex([]byte(id[len(prefix):]))
}

// lowerHex reports whether every byte is one of 0-9 and a-f.
func lowerHex(text []byte) bool {
	for _, c := range text {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// parseHex fills dst from exactly 2*len(dst) lowercase hex digits. Upper case
// is refused, so a value has one spelling.
func parseHex(dst, text []byte) bool {
	if len(text) != hex.EncodedLen(len(dst)) || !lowerHex(text) {
		return false
	}
	_, err := hex.Decode(dst, text)
	return err == nil
}
