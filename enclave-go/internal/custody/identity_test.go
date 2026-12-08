package custody

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"testing"
)

func TestNewIdentity(t *testing.T) {
	if _, err := NewIdentity(nil); err == nil {
		t.Fatalf("an identity was made without a randomness source")
	}
	if _, err := NewIdentity(failingRand{}); err == nil {
		t.Fatalf("an identity was made without randomness")
	}
	a, err := NewIdentity(newTestRand("identity"))
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	again, err := NewIdentity(newTestRand("identity"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewIdentity(newTestRand("another identity"))
	if err != nil {
		t.Fatal(err)
	}
	if a.BootID() != again.BootID() || a.Binding() != again.Binding() {
		t.Fatalf("the same randomness gave two identities")
	}
	if a.BootID() == other.BootID() || a.Binding() == other.Binding() || bytes.Equal(a.signPub, other.signPub) || bytes.Equal(a.kemPub, other.kemPub) {
		t.Fatalf("other randomness gave the same identity")
	}
	if a.BootID() == (BootID{}) || len(a.signPub) != ed25519.PublicKeySize || len(a.kemPub) != 1216 {
		t.Fatalf("identity: boot id %s, %d and %d bytes of public keys", a.BootID(), len(a.signPub), len(a.kemPub))
	}

	// The binding is the SHA-256 of the canonical card, and nothing but the
	// boot id and the two public keys goes into it.
	canonical, err := cardBindingBytes(a.BootID(), a.signPub, a.kemPub)
	if err != nil {
		t.Fatal(err)
	}
	if a.Binding() != sha256.Sum256(canonical) {
		t.Fatalf("the binding is not the SHA-256 of the canonical card")
	}
	card := a.Card([]byte("one.token"))
	if card.BootID != a.BootID() || !bytes.Equal(card.SignPub, a.signPub) || !bytes.Equal(card.KEMPub, a.kemPub) || string(card.Token) != "one.token" {
		t.Fatalf("card: %+v", card)
	}
	// A card is a copy: changing it changes nothing of the identity.
	card.SignPub[0] ^= 1
	card.KEMPub[0] ^= 1
	if a.Card(nil).SignPub[0] == card.SignPub[0] || a.Card(nil).KEMPub[0] == card.KEMPub[0] {
		t.Fatalf("a card shares memory with the identity")
	}
	for name, changed := range map[string]func() ([32]byte, error){
		"the boot id":      func() ([32]byte, error) { return cardBinding(other.BootID(), a.signPub, a.kemPub) },
		"the identity key": func() ([32]byte, error) { return cardBinding(a.BootID(), other.signPub, a.kemPub) },
		"the hand-off key": func() ([32]byte, error) { return cardBinding(a.BootID(), a.signPub, other.kemPub) },
	} {
		binding, err := changed()
		if err != nil || binding == a.Binding() {
			t.Fatalf("changing %s left the binding unchanged", name)
		}
	}

	// The private halves belong to the public ones.
	secrets := a.secret()
	if !bytes.Equal(secrets.signKey.Public().(ed25519.PublicKey), a.signPub) {
		t.Fatalf("the identity key pair does not match")
	}
	if !bytes.Equal(secrets.kemKey.PublicKey().Bytes(), a.kemPub) || secrets.kemKey.KEM().ID() != hpke.MLKEM768X25519().ID() {
		t.Fatalf("the hand-off key pair does not match or is not X-Wing")
	}
}
