package custody

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
)

// checkPossessionAnswer does what the party that asked does with an answer:
// it rebuilds both signed structures and verifies every signature.
func checkPossessionAnswer(t *testing.T, answer []byte, nonce [32]byte, keys map[EpochID][]byte) possessionAnswerWire {
	t.Helper()
	var wire possessionAnswerWire
	if err := decodeStrict(answer, 1<<20, &wire); err != nil {
		t.Fatalf("the answer does not parse strictly: %v", err)
	}
	if wire.V != 1 || wire.Nonce != hex.EncodeToString(nonce[:]) {
		t.Fatalf("answer head: v=%d nonce=%s", wire.V, wire.Nonce)
	}
	if wire.Draining != 0 && wire.Draining != 1 {
		t.Fatalf("answer draining = %d, want 0 or 1", wire.Draining)
	}
	proofs := make([]possessionProof, 0, len(wire.Proofs))
	for _, proof := range wire.Proofs {
		message, err := possessionMessage(nonce, wire.Card.BootID, proof.EpochID, wire.Time)
		if err != nil {
			t.Fatal(err)
		}
		key, known := keys[proof.EpochID]
		if !known {
			t.Fatalf("the answer proves an epoch %s nobody published", proof.EpochID)
		}
		if !ed25519.Verify(key, message, proof.Sig) {
			t.Fatalf("the proof for %s does not verify under its possession key", proof.EpochID)
		}
		proofs = append(proofs, possessionProof{epoch: proof.EpochID, signature: proof.Sig})
	}
	signed, err := possessionAnswerInput(nonce, wire.Card.BootID, wire.Time, wire.Draining == 1, proofs)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(wire.Card.SignPub), signed, wire.Sig) {
		t.Fatalf("the answer's signature does not verify under the card's identity key")
	}
	return wire
}

func TestBuildPossessionAnswer(t *testing.T) {
	fleet, a := soloInstance(t)
	keys := map[EpochID][]byte{}
	var made []EpochID
	for range 4 {
		made = append(made, a.mustCreate().EpochID)
		fleet.clock.Advance(minute)
	}
	for _, epoch := range a.keyring.Public() {
		keys[epoch.Record.EpochID] = epoch.PossessionKey
	}
	nonce := [32]byte{0xde, 0xad, 31: 0x01}
	token := a.token()
	answer, err := BuildPossessionAnswer(a.identity, a.keyring, nonce, token)
	if err != nil {
		t.Fatalf("BuildPossessionAnswer: %v", err)
	}
	wire := checkPossessionAnswer(t, answer, nonce, keys)
	if wire.Time != fleet.clock.Unix() || wire.Card.BootID != a.identity.BootID() || !bytes.Equal(wire.Card.Token, token) ||
		!bytes.Equal(wire.Card.SignPub, a.identity.signPub) || !bytes.Equal(wire.Card.KEMPub, a.identity.kemPub) {
		t.Fatalf("the answer's time or card: %+v", wire.Time)
	}
	// One proof per held epoch, in ascending id order.
	var proved []EpochID
	for _, proof := range wire.Proofs {
		proved = append(proved, proof.EpochID)
	}
	slices.SortFunc(made, compareIDs)
	if !slices.Equal(proved, made) {
		t.Fatalf("proofs for %v, want %v in ascending id order", proved, made)
	}
	if wire.Draining != 0 {
		t.Fatalf("an instance that is not draining says draining = %d", wire.Draining)
	}
	if got, want := keyOrder(t, answer), []string{"v", "nonce", "time", "draining", "card", "proofs", "sig"}; !slices.Equal(got, want) {
		t.Fatalf("answer keys %v, want %v", got, want)
	}
	// The card is tied to an attested instance by its token.
	evidence, err := fleet.launcher.VerifyToken(t.Context(), wire.Card.Token, AudiencePeer)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := cardBinding(wire.Card.BootID, wire.Card.SignPub, wire.Card.KEMPub)
	if err != nil || evidence.Nonce != binding {
		t.Fatalf("the answer's card is not the one its token is bound to")
	}

	// A saved answer is of no use for another nonce: nothing in it verifies.
	other := nonce
	other[0] ^= 1
	message, _ := possessionMessage(other, wire.Card.BootID, wire.Proofs[0].EpochID, wire.Time)
	if ed25519.Verify(keys[wire.Proofs[0].EpochID], message, wire.Proofs[0].Sig) {
		t.Fatalf("a proof verifies for another nonce")
	}
	// Nor is a proof good for another epoch, another boot or another time.
	for name, forged := range map[string]func() ([]byte, error){
		"another epoch": func() ([]byte, error) {
			return possessionMessage(nonce, wire.Card.BootID, wire.Proofs[1].EpochID, wire.Time)
		},
		"another boot": func() ([]byte, error) { return possessionMessage(nonce, BootID{1}, wire.Proofs[0].EpochID, wire.Time) },
		"another time": func() ([]byte, error) {
			return possessionMessage(nonce, wire.Card.BootID, wire.Proofs[0].EpochID, wire.Time+1)
		},
	} {
		message, err := forged()
		if err != nil {
			t.Fatal(err)
		}
		if ed25519.Verify(keys[wire.Proofs[0].EpochID], message, wire.Proofs[0].Sig) {
			t.Fatalf("a proof verifies for %s", name)
		}
	}
	// The identity key signs the proofs too: one removed, and the answer's
	// signature no longer verifies.
	fewer, err := possessionAnswerInput(nonce, wire.Card.BootID, wire.Time, false, []possessionProof{{epoch: wire.Proofs[0].EpochID, signature: wire.Proofs[0].Sig}})
	if err != nil {
		t.Fatal(err)
	}
	if ed25519.Verify(ed25519.PublicKey(wire.Card.SignPub), fewer, wire.Sig) {
		t.Fatalf("the answer's signature does not cover its proofs")
	}
}

// An answer says whether the instance is draining: the state the keyring has
// applied when it answers. The identity key signs it, so a party that relays
// the answer cannot change it.
func TestPossessionAnswerSaysWhetherTheInstanceIsDraining(t *testing.T) {
	_, a := soloInstance(t)
	record := a.mustCreate()
	keys := map[EpochID][]byte{record.EpochID: a.keyring.Public()[0].PossessionKey}
	nonce := [32]byte{9}
	build := func() ([]byte, possessionAnswerWire) {
		t.Helper()
		answer, err := BuildPossessionAnswer(a.identity, a.keyring, nonce, a.token())
		if err != nil {
			t.Fatalf("BuildPossessionAnswer: %v", err)
		}
		return answer, checkPossessionAnswer(t, answer, nonce, keys)
	}

	answer, wire := build()
	if wire.Draining != 0 || !bytes.Contains(answer, []byte(`"draining":0,`)) {
		t.Fatalf("not draining: the answer says %d: %s", wire.Draining, answer)
	}

	a.keyring.SetDraining(true)
	answer, wire = build()
	if wire.Draining != 1 || !bytes.Contains(answer, []byte(`"draining":1,`)) {
		t.Fatalf("draining: the answer says %d: %s", wire.Draining, answer)
	}
	if len(wire.Proofs) != 1 {
		t.Fatalf("a draining instance proves %d epochs, want 1", len(wire.Proofs))
	}
	// The signature covers the state: the same answer read with the other
	// state does not verify.
	proofs := []possessionProof{{epoch: wire.Proofs[0].EpochID, signature: wire.Proofs[0].Sig}}
	other, err := possessionAnswerInput(nonce, wire.Card.BootID, wire.Time, false, proofs)
	if err != nil {
		t.Fatal(err)
	}
	if ed25519.Verify(ed25519.PublicKey(wire.Card.SignPub), other, wire.Sig) {
		t.Fatalf("the answer's signature does not cover the drain state")
	}

	// It is the applied state, so it goes back with it.
	a.keyring.SetDraining(false)
	if _, wire = build(); wire.Draining != 0 {
		t.Fatalf("after the drain was cleared the answer says %d", wire.Draining)
	}
}

func TestPossessionAnswerOfAnInstanceThatHoldsNothing(t *testing.T) {
	fleet, a := soloInstance(t)
	nonce := [32]byte{7}
	answer, err := BuildPossessionAnswer(a.identity, a.keyring, nonce, a.token())
	if err != nil {
		t.Fatalf("BuildPossessionAnswer: %v", err)
	}
	wire := checkPossessionAnswer(t, answer, nonce, nil)
	if len(wire.Proofs) != 0 || !bytes.Contains(answer, []byte(`"proofs":[]`)) {
		t.Fatalf("an instance that holds nothing must say so with an empty list: %s", answer)
	}

	// An epoch at its deadline is not proved.
	record := a.mustCreate()
	fleet.clock.Set(record.OpenNotAfter - 1)
	answer, err = BuildPossessionAnswer(a.identity, a.keyring, nonce, a.token())
	if err != nil {
		t.Fatal(err)
	}
	keys := map[EpochID][]byte{record.EpochID: a.keyring.Public()[0].PossessionKey}
	if wire := checkPossessionAnswer(t, answer, nonce, keys); len(wire.Proofs) != 1 {
		t.Fatalf("one second before its deadline the epoch is not proved")
	}
	fleet.clock.Set(record.OpenNotAfter)
	answer, err = BuildPossessionAnswer(a.identity, a.keyring, nonce, a.token())
	if err != nil {
		t.Fatal(err)
	}
	if wire := checkPossessionAnswer(t, answer, nonce, keys); len(wire.Proofs) != 0 {
		t.Fatalf("an epoch at its deadline is proved")
	}
}

func TestBuildPossessionAnswerNeedsItsArguments(t *testing.T) {
	_, a := soloInstance(t)
	a.mustCreate()
	nonce := [32]byte{}
	if _, err := BuildPossessionAnswer(nil, a.keyring, nonce, a.token()); err == nil {
		t.Errorf("an answer was built without an identity")
	}
	if _, err := BuildPossessionAnswer(a.identity, nil, nonce, a.token()); err == nil {
		t.Errorf("an answer was built without a keyring")
	}
	for _, token := range [][]byte{nil, []byte("a b")} {
		if _, err := BuildPossessionAnswer(a.identity, a.keyring, nonce, token); !errors.Is(err, errTokenText) {
			t.Errorf("an answer was built with a token of %d bytes: %v", len(token), err)
		}
	}
}
