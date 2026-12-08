package custody

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestCanonicalLayout(t *testing.T) {
	got, err := newCanonical("label").
		bytes([]byte{0xaa, 0xbb}).
		id16([idSize]byte{0: 1, 15: 2}).
		u64(258).
		text("abc").
		list([][]byte{{0x01}, {}, {0x02, 0x03}}).
		encoded()
	if err != nil {
		t.Fatalf("encoded: %v", err)
	}
	want := []byte("label")
	want = append(want, 0)
	want = append(want, 0, 0, 0, 2, 0xaa, 0xbb)
	want = append(want, 0, 0, 0, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2)
	want = append(want, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 1, 2)
	want = append(want, 0, 0, 0, 3, 'a', 'b', 'c')
	// A list is its count and then each element as a field, with no field
	// around the whole.
	want = append(want, 0, 0, 0, 3)
	want = append(want, 0, 0, 0, 1, 0x01)
	want = append(want, 0, 0, 0, 0)
	want = append(want, 0, 0, 0, 2, 0x02, 0x03)
	if !bytes.Equal(got, want) {
		t.Fatalf("canonical bytes\n got %x\nwant %x", got, want)
	}

	sum, err := newCanonical("label").hash(sha256.Sum256(nil)).digest()
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	empty := sha256.Sum256(nil)
	if want := sha256.Sum256(append(append([]byte("label\x00"), 0, 0, 0, 32), empty[:]...)); sum != want {
		t.Fatalf("digest = %x, want %x", sum, want)
	}
}

func TestCanonicalRefusesANegativeInteger(t *testing.T) {
	if _, err := newCanonical("label").u64(-1).encoded(); !errors.Is(err, errCanonicalNegative) {
		t.Fatalf("encoded: err = %v, want errCanonicalNegative", err)
	}
	if _, err := newCanonical("label").u64(-1).text("later").digest(); !errors.Is(err, errCanonicalNegative) {
		t.Fatalf("digest: err = %v, want errCanonicalNegative", err)
	}
	if _, err := newCanonical("label").u64(0).encoded(); err != nil {
		t.Fatalf("zero was refused: %v", err)
	}
}

func TestCanonicalRefusesTextOutsideASCII(t *testing.T) {
	if _, err := newCanonical("label").text("café").encoded(); !errors.Is(err, errCanonicalText) {
		t.Fatalf("err = %v, want errCanonicalText", err)
	}
}

func TestCanonicalStructuresRefuseANegativeTime(t *testing.T) {
	record := fixedRecord()
	record.CreatedAt = -1
	if _, err := epochSalt(record); !errors.Is(err, errCanonicalNegative) {
		t.Fatalf("epoch record: err = %v, want errCanonicalNegative", err)
	}
	if _, err := requestHash(RequestID{}, -1, PeerCard{}, nil, nil, nil); !errors.Is(err, errCanonicalNegative) {
		t.Fatalf("request hash: err = %v, want errCanonicalNegative", err)
	}
	if _, err := responseSignatureInput([32]byte{}, -1, nil, nil); !errors.Is(err, errCanonicalNegative) {
		t.Fatalf("response signature input: err = %v, want errCanonicalNegative", err)
	}
	if _, err := possessionMessage([32]byte{}, BootID{}, EpochID{}, -1); !errors.Is(err, errCanonicalNegative) {
		t.Fatalf("possession message: err = %v, want errCanonicalNegative", err)
	}
}

func TestPossessionAnswerInputNeedsWholeSignatures(t *testing.T) {
	proofs := []possessionProof{{epoch: EpochID{1}, signature: make([]byte, 63)}}
	if _, err := possessionAnswerInput([32]byte{}, BootID{}, 1, false, proofs); !errors.Is(err, errCanonicalProof) {
		t.Fatalf("err = %v, want errCanonicalProof", err)
	}
}

// The drain state is one u64 field, 0 or 1, between the time and the proofs.
func TestPossessionAnswerInputCarriesTheDrainState(t *testing.T) {
	nonce, boot := [32]byte{1}, BootID{2}
	proofs := []possessionProof{{epoch: EpochID{3}, signature: make([]byte, ed25519.SignatureSize)}}
	clear, err := possessionAnswerInput(nonce, boot, 7, false, proofs)
	if err != nil {
		t.Fatal(err)
	}
	set, err := possessionAnswerInput(nonce, boot, 7, true, proofs)
	if err != nil {
		t.Fatal(err)
	}
	// label, 0x00, F(nonce), F(boot_id), F(time), then the field in question.
	at := len(labelPossessionAnswer) + 1 + (4 + possessionNonceSize) + (4 + idSize) + (4 + 8)
	field := func(value byte) []byte { return []byte{0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, value} }
	if len(clear) != len(set) || len(clear) < at+12 {
		t.Fatalf("lengths %d and %d", len(clear), len(set))
	}
	if !bytes.Equal(clear[at:at+12], field(0)) {
		t.Fatalf("not draining is encoded as % x, want % x", clear[at:at+12], field(0))
	}
	if !bytes.Equal(set[at:at+12], field(1)) {
		t.Fatalf("draining is encoded as % x, want % x", set[at:at+12], field(1))
	}
	if !bytes.Equal(clear[:at], set[:at]) || !bytes.Equal(clear[at+12:], set[at+12:]) {
		t.Fatalf("the drain state changed bytes outside its field")
	}
}

// The response's info and its signature input have labels of their own, so
// one can never be taken for the other.
func TestResponseStructuresAreDistinct(t *testing.T) {
	info, err := responseInfo([32]byte{1}, [32]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := responseSignatureInput([32]byte{1}, 7, []byte{3}, []byte{4})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(info, []byte(labelHandoffResponse+"\x00")) {
		t.Fatalf("info does not start with its label")
	}
	if !bytes.HasPrefix(signed, []byte(labelHandoffResponseSig+"\x00")) {
		t.Fatalf("signature input does not start with its label")
	}
	if bytes.HasPrefix(signed, []byte(labelHandoffResponse+"\x00")) {
		t.Fatalf("signature input starts with the info label")
	}
}

// Every label is used once.
func TestLabelsAreDistinct(t *testing.T) {
	labels := []string{
		labelEpoch, labelKeyID, labelPeerCard, labelHandoffRequest, labelHandoffResponse,
		labelHandoffResponseSig, labelDocument, labelPossession, labelPossessionAnswer,
		deriveX25519, deriveXWing, deriveDEKWrap, deriveResultSign, deriveRecordMAC, derivePossession,
	}
	seen := map[string]bool{}
	for _, label := range labels {
		if seen[label] {
			t.Fatalf("label %q is used twice", label)
		}
		seen[label] = true
	}
}
