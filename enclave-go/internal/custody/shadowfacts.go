package custody

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Shadow fact snapshots (docs/design/sealed-batches.md, "What shadow reports"
// and Appendix B, "Shadow fact snapshot"). A snapshot is one sample of a
// boot's 26 exported facts, signed by the boot's identity key, with the
// boot's card. Its exact bytes, and nothing else, are stored as a new object
// of the reporting bucket:
//
//	{"v":1,"sample_minute":<minute>,"facts":"<8 hex digits>",
//	 "card":{"boot_id":..,"sign_pub":..,"kem_pub":..,"token":..},"sig":"<base64 of 64 bytes>"}
//
// The facts are a 32-bit word, written as eight lowercase hex digits,
// big-endian, its bits numbered from the least significant. Bits 0 to 11 are
// seen for the cells create/managed, create/Pool, read/managed, read/Pool,
// claim/managed, claim/Pool, rewrite/managed, rewrite/Pool,
// finishing/managed, finishing/Pool, recovery/managed and recovery/Pool;
// bits 12 to 23 are ok for the same cells; bit 24 is disqualified and bit 25
// closed. Bits 26 to 31 are reserved and zero, and an ok bit is never set
// without its seen bit. The meanings are the design's with C1 and C2
// accepted; another meaning needs another version and label.
//
// This file holds the writer, the strict reader with the signature check,
// the names of the objects, the rules for the minute a sample is taken at,
// and how a collector bounds a sample in time. It reads no clock and makes no
// call: a clock and the one load of the facts are handed in.

const (
	// shadowSnapshotVersion is the version of the snapshot, in its
	// signature input and as its v.
	shadowSnapshotVersion = 1

	shadowFactsCells               = 12
	shadowFactsSeen         uint32 = 1<<shadowFactsCells - 1
	shadowFactsOK           uint32 = shadowFactsSeen << shadowFactsCells
	shadowFactsDisqualified uint32 = 1 << (2 * shadowFactsCells)
	shadowFactsClosed       uint32 = 1 << (2*shadowFactsCells + 1)
	shadowFactsReserved     uint32 = ^uint32(1<<(2*shadowFactsCells+2) - 1)

	// shadowObjectPrefix begins the name of every snapshot in the reporting
	// bucket.
	shadowObjectPrefix = "trustedrouter-custody/v1/shadow/"
)

var (
	errShadowFacts     = errors.New("custody: shadow facts with a reserved bit, or an ok bit without its seen bit")
	errShadowFactsText = errors.New("custody: shadow facts are not eight lowercase hex digits")
	errShadowMinute    = errors.New("custody: a sample minute is not a whole number from 0 to 2^53")
	errShadowSpelling  = errors.New("custody: a shadow snapshot is not in its one spelling")
	errShadowSignature = errors.New("custody: a shadow snapshot's signature does not verify")
	errShadowName      = errors.New("custody: a name that is not the shadow snapshot's own")
)

// ShadowSnapshot is a snapshot that VerifyShadowSnapshot read and whose
// signature verified.
type ShadowSnapshot struct {
	// SampleMinute is floor(UTC Unix seconds / 60) at the sample.
	SampleMinute int64
	// Facts is the 32-bit facts word.
	Facts uint32
	// Card is the boot's card. Its token has not been verified.
	Card PeerCard
	// Binding is the card binding, which the token's single nonce must be.
	Binding [32]byte
}

// shadowSnapshotWire is a snapshot as stored.
type shadowSnapshotWire struct {
	V            int64           `json:"v"`
	SampleMinute int64           `json:"sample_minute"`
	Facts        shadowFactsWord `json:"facts"`
	Card         cardWire        `json:"card"`
	Sig          b64             `json:"sig"`
}

// shadowFactsWord is the facts in a snapshot: exactly eight lowercase hex
// digits, the word big-endian.
type shadowFactsWord uint32

// MarshalJSON writes the facts as eight lowercase hex digits.
func (w shadowFactsWord) MarshalJSON() ([]byte, error) {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], uint32(w))
	out := make([]byte, 0, 2+hex.EncodedLen(len(raw)))
	out = append(out, '"')
	out = hex.AppendEncode(out, raw[:])
	return append(out, '"'), nil
}

// UnmarshalJSON reads exactly eight lowercase hex digits. An escape, upper
// case and any other length are refused.
func (w *shadowFactsWord) UnmarshalJSON(data []byte) error {
	var raw [4]byte
	if len(data) != 2+hex.EncodedLen(len(raw)) || data[0] != '"' || data[len(data)-1] != '"' ||
		parseHex(raw[:], data[1:len(data)-1]) != nil {
		return errShadowFactsText
	}
	*w = shadowFactsWord(binary.BigEndian.Uint32(raw[:]))
	return nil
}

// validShadowFacts reports whether a facts word may be in a snapshot: no
// reserved bit is set, and no ok bit without its seen bit.
func validShadowFacts(facts uint32) bool {
	okWithoutSeen := ((facts & shadowFactsOK) >> shadowFactsCells) &^ facts
	return facts&shadowFactsReserved == 0 && okWithoutSeen == 0
}

// validShadowMinute reports whether a sample minute is an integer of
// Appendix B's range, 0 to 2^53.
func validShadowMinute(minute int64) bool {
	return minute >= 0 && minute <= maxInteger
}

// BuildShadowSnapshot signs one sample of a boot's facts and returns the
// snapshot's bytes in their one spelling. token is the card's attestation
// token, minted for the identity's binding; minute is the sample minute;
// facts are the exported facts. The identity key signs the snapshot's fixed
// structure (Appendix B), never bytes that a caller chooses.
func BuildShadowSnapshot(identity *Identity, token []byte, minute int64, facts uint32) ([]byte, error) {
	if identity == nil {
		return nil, errors.New("custody: a shadow snapshot needs an identity")
	}
	if !validShadowFacts(facts) {
		return nil, errShadowFacts
	}
	if !validShadowMinute(minute) {
		return nil, errShadowMinute
	}
	if !validToken(token) {
		return nil, errTokenText
	}
	input, err := shadowFactsInput(identity.binding, token, minute, facts)
	if err != nil {
		return nil, err
	}
	snapshot, err := json.Marshal(shadowSnapshotWire{
		V:            shadowSnapshotVersion,
		SampleMinute: minute,
		Facts:        shadowFactsWord(facts),
		Card:         wireCard(identity.Card(token)),
		Sig:          ed25519.Sign(identity.secret().signKey, input),
	})
	if err != nil {
		return nil, fmt.Errorf("custody: encode the shadow snapshot: %w", err)
	}
	if len(snapshot) > maxShadowSnapshotBytes {
		return nil, errTooLarge
	}
	return snapshot, nil
}

// VerifyShadowSnapshot reads a snapshot and checks its signature. It refuses
// a snapshot over 96 KiB before it looks at a byte. It then accepts the one
// spelling and nothing else: a missing, extra, duplicate or reordered field,
// white space, an escape, a number not in canonical decimal, upper-case hex,
// base64 that is not standard with padding, and anything after the object
// are refused. Every inner limit and value is checked: v is 1; sample_minute
// is an integer from 0 to 2^53; the facts have no reserved bit and no ok bit
// without its seen bit; the card's identity key is 32 bytes, its hand-off
// key an X-Wing public key and its token compact text of at most 64 KiB; the
// signature is 64 bytes. Last, the card's identity key has to have signed the
// input made of the card binding, the SHA-256 of the exact token text, the
// minute and the facts.
//
// The attestation token itself is not verified here, nor that its single
// nonce is Binding: the collector verifies both.
func VerifyShadowSnapshot(data []byte) (ShadowSnapshot, error) {
	snapshot, signature, err := parseShadowSnapshot(data)
	if err != nil {
		return ShadowSnapshot{}, err
	}
	input, err := shadowFactsInput(snapshot.Binding, snapshot.Card.Token, snapshot.SampleMinute, snapshot.Facts)
	if err != nil {
		return ShadowSnapshot{}, err
	}
	if !ed25519.Verify(ed25519.PublicKey(snapshot.Card.SignPub), input, signature) {
		return ShadowSnapshot{}, errShadowSignature
	}
	return snapshot, nil
}

// parseShadowSnapshot is VerifyShadowSnapshot without the signature check:
// it returns the snapshot's fields and its signature.
func parseShadowSnapshot(data []byte) (ShadowSnapshot, []byte, error) {
	var wire shadowSnapshotWire
	if err := decodeStrict(data, maxShadowSnapshotBytes, &wire); err != nil {
		return ShadowSnapshot{}, nil, err
	}
	if wire.V != shadowSnapshotVersion || len(wire.Sig) != ed25519.SignatureSize {
		return ShadowSnapshot{}, nil, errShadowSpelling
	}
	if !validShadowMinute(wire.SampleMinute) {
		return ShadowSnapshot{}, nil, errShadowMinute
	}
	facts := uint32(wire.Facts)
	if !validShadowFacts(facts) {
		return ShadowSnapshot{}, nil, errShadowFacts
	}
	// The one spelling: the bytes are the ones the writer writes for the
	// values read, and no others.
	if again, err := json.Marshal(wire); err != nil || !bytes.Equal(again, data) {
		return ShadowSnapshot{}, nil, errShadowSpelling
	}
	card, _, err := wire.Card.card()
	if err != nil {
		return ShadowSnapshot{}, nil, err
	}
	binding, err := cardBinding(card.BootID, card.SignPub, card.KEMPub)
	if err != nil {
		return ShadowSnapshot{}, nil, err
	}
	return ShadowSnapshot{SampleMinute: wire.SampleMinute, Facts: facts, Card: card, Binding: binding}, wire.Sig, nil
}

// ShadowSnapshotName returns the name of a snapshot's object in the
// reporting bucket (Appendix B):
//
//	trustedrouter-custody/v1/shadow/<boot id>/hour/<sample_minute>.json
//	trustedrouter-custody/v1/shadow/<boot id>/closed.json
//
// The first is a periodic snapshot's: closed is not set and the minute, in
// canonical decimal, is a multiple of 60. The second is the boot's one
// closed snapshot's, of any minute. The boot id is spelled as in the card.
func ShadowSnapshotName(boot BootID, minute int64, facts uint32) (string, error) {
	if !validShadowFacts(facts) {
		return "", errShadowFacts
	}
	if !validShadowMinute(minute) {
		return "", errShadowMinute
	}
	if facts&shadowFactsClosed != 0 {
		return shadowObjectPrefix + boot.String() + "/closed.json", nil
	}
	if minute%shadowHourMinutes != 0 {
		return "", errShadowName
	}
	return shadowObjectPrefix + boot.String() + "/hour/" + strconv.FormatInt(minute, 10) + ".json", nil
}

// CheckShadowSnapshotName refuses every name but the one a verified snapshot
// is stored under: the name made from its signed card's boot id, its minute
// and its closed bit.
func CheckShadowSnapshotName(name string, snapshot ShadowSnapshot) error {
	want, err := ShadowSnapshotName(snapshot.Card.BootID, snapshot.SampleMinute, snapshot.Facts)
	if err != nil || name != want {
		return errShadowName
	}
	return nil
}

// shadowMinuteOf returns the UTC minute of a clock reading, floor(Unix
// seconds / 60), and false for one before 1970 or past the range of a sample
// minute.
func shadowMinuteOf(reading time.Time) (int64, bool) {
	seconds := reading.Unix()
	if seconds < 0 {
		return 0, false
	}
	minute := seconds / 60
	return minute, validShadowMinute(minute)
}

// ShadowHourSample takes the periodic sample of the hour mark whose first
// minute is mark. It reads the clock, loads the facts once, and reads the
// clock again. Both readings have to be the mark's first minute; otherwise
// the tick is skipped and false is returned, so that a tick that runs late
// is never labelled with the mark it missed. The facts of a boot whose
// closed bit is set are not a periodic sample either: they go in the boot's
// closed snapshot alone.
func ShadowHourSample(now func() time.Time, mark int64, load func() uint32) (uint32, bool) {
	if now == nil || load == nil || !validShadowMinute(mark) || mark%shadowHourMinutes != 0 {
		return 0, false
	}
	if before, ok := shadowMinuteOf(now()); !ok || before != mark {
		return 0, false
	}
	facts := load()
	if after, ok := shadowMinuteOf(now()); !ok || after != mark {
		return 0, false
	}
	if !validShadowFacts(facts) || facts&shadowFactsClosed != 0 {
		return 0, false
	}
	return facts, true
}

// ShadowClosedSample takes the boot's closed sample, once closed is set: it
// reads the clock, loads the facts once and reads the clock again. Both
// readings have to be the same minute, which is the sample's minute, and the
// facts have to have closed set.
func ShadowClosedSample(now func() time.Time, load func() uint32) (int64, uint32, bool) {
	if now == nil || load == nil {
		return 0, 0, false
	}
	before, ok := shadowMinuteOf(now())
	if !ok {
		return 0, 0, false
	}
	facts := load()
	if after, ok := shadowMinuteOf(now()); !ok || after != before {
		return 0, 0, false
	}
	if !validShadowFacts(facts) || facts&shadowFactsClosed == 0 {
		return 0, 0, false
	}
	return before, facts, true
}

// ShadowSampleBounds returns when a collector takes a sample of this minute
// to have been made, in Unix seconds, both included: from the minute's start
// less the five-minute clock bound to the next minute's start plus that
// bound. Only this whole interval dates a fact: inside a run, or after a
// run's end.
func ShadowSampleBounds(minute int64) (earliest, latest int64, ok bool) {
	if !validShadowMinute(minute) {
		return 0, 0, false
	}
	return minute*60 - clockSkewSeconds, (minute+1)*60 + clockSkewSeconds, true
}

// ShadowSnapshotFresh reports whether an open snapshot of this minute, first
// received at receipt, is fresh: the minute starts at most 66 minutes before
// receipt and at most five minutes after it.
func ShadowSnapshotFresh(minute int64, receipt time.Time) bool {
	if !validShadowMinute(minute) {
		return false
	}
	start := time.Unix(minute*60, 0)
	return !start.Before(receipt.Add(-time.Duration(shadowFreshBehindSeconds)*time.Second)) &&
		!start.After(receipt.Add(time.Duration(clockSkewSeconds)*time.Second))
}
