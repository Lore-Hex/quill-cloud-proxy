package custody

import (
	"bytes"
	"os"
	"testing"
)

func TestPossessionLiteralAnswer(t *testing.T) {
	token, err := os.ReadFile("testdata/possession_peer_token.txt")
	if err != nil {
		t.Fatal(err)
	}
	ring, _ := vectorDocumentRing(t)
	ring.SetDraining(true)
	var nonce [32]byte
	for i := range nonce {
		nonce[i] = byte(0x80 + i)
	}
	answer, err := BuildPossessionAnswer(vectorIdentity(t), ring, nonce, token)
	if err != nil {
		t.Fatal(err)
	}
	const path = "testdata/possession_answer.json"
	if *updateVectors {
		if err := os.WriteFile(path, answer, 0600); err != nil {
			t.Fatal(err)
		}
	}
	literal, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(answer, literal) {
		t.Fatal("possession answer bytes changed")
	}
	keys := map[EpochID][]byte{}
	for _, ep := range ring.Public() {
		keys[ep.Record.EpochID] = ep.PossessionKey
	}
	wire := checkPossessionAnswer(t, literal, nonce, keys)
	if len(wire.Proofs) != 3 || wire.Draining != 1 {
		t.Fatal("vector does not cover all three held epochs")
	}
}
