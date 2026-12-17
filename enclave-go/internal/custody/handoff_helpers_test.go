package custody

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/json"
	"testing"
)

// duo is a holder with one epoch and a requester without any, of two images
// in two regions, under one accepted list that names both.
type duo struct {
	fleet     *testFleet
	holder    *testInstance
	requester *testInstance
	epoch     EpochRecord
	document  []byte
	bundle    []byte
}

func newDuo(t *testing.T) *duo {
	t.Helper()
	fleet := newTestFleet(t)
	holderOnly, holderOnlyBundle := fleet.publishAt(fleet.clock.Unix()-1, testDigest("h"))
	document, bundle := fleet.publish(testDigest("h"), testDigest("r"))
	d := &duo{fleet: fleet, document: document, bundle: bundle}
	d.holder = fleet.startWith("h", testDigest("h"), "us-central1-a", holderOnly, holderOnlyBundle)
	d.epoch = d.holder.mustCreate()
	d.holder.mustAccept(document, bundle)
	d.requester = fleet.startWith("r", testDigest("r"), "europe-west4-b", document, bundle)
	return d
}

// reworkRequest decodes a well-formed request, lets a test change it, and
// writes it again. With resign, signer signs the changed request, as an
// instance that built the changed request itself would have.
func reworkRequest(t *testing.T, signer *testInstance, message []byte, resign bool, change func(*requestWire)) []byte {
	t.Helper()
	var wire requestWire
	if err := decodeStrict(message, maxRequestBytes, &wire); err != nil {
		t.Fatalf("reworkRequest: %v", err)
	}
	change(&wire)
	if resign {
		card := PeerCard{BootID: wire.Card.BootID, SignPub: wire.Card.SignPub, KEMPub: wire.Card.KEMPub, Token: wire.Card.Token}
		hash, err := requestHash(wire.RequestID, wire.CreatedAt, card, wire.Have, wire.List.Document, wire.List.Bundle)
		if err != nil {
			t.Fatalf("reworkRequest: %v", err)
		}
		wire.Sig = ed25519.Sign(signer.identity.secret().signKey, hash[:])
	}
	out, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("reworkRequest: %v", err)
	}
	return out
}

// reworkResponse does the same for a response. With resign, responder signs
// the changed response for the request the requester stored.
func reworkResponse(t *testing.T, responder, requester *testInstance, message []byte, resign bool, change func(*responseWire)) []byte {
	t.Helper()
	var wire responseWire
	if err := decodeStrict(message, maxResponseBytes, &wire); err != nil {
		t.Fatalf("reworkResponse: %v", err)
	}
	change(&wire)
	if resign {
		stored := requester.handoff.outstanding[wire.RequestID]
		signed, err := responseSignatureInput(stored.hash, wire.CreatedAt, wire.Enc, wire.Ciphertext)
		if err != nil {
			t.Fatalf("reworkResponse: %v", err)
		}
		wire.Sig = ed25519.Sign(responder.identity.secret().signKey, signed)
	}
	out, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("reworkResponse: %v", err)
	}
	return out
}

// sendBundle makes the response a listed, attested responder would send for
// one of the requester's stored requests if its bundle were plaintext. It
// passes the five checks of a response, so what is in the plaintext is what
// the test is about.
func sendBundle(t *testing.T, responder, requester *testInstance, id RequestID, plaintext []byte) []byte {
	t.Helper()
	return sendBundleAs(t, responder.identity, responder.token(), requester, id, plaintext)
}

// sendBundleAs makes a response under any identity and any token. It is
// well-formed, signed by that identity and sealed for the requester with the
// info of that identity's card; whether the token belongs to the card is up
// to the test.
func sendBundleAs(t *testing.T, identity *Identity, token []byte, requester *testInstance, id RequestID, plaintext []byte) []byte {
	t.Helper()
	return sendBundleWithCard(t, identity, identity.Card(token), requester, id, plaintext)
}

// sendBundleWithCard makes a response that carries any card at all: sealed
// for the requester with the info of that card, and signed by identity.
func sendBundleWithCard(t *testing.T, identity *Identity, card PeerCard, requester *testInstance, id RequestID, plaintext []byte) []byte {
	t.Helper()
	stored, ok := requester.handoff.outstanding[id]
	if !ok {
		t.Fatalf("sendBundle: the requester has no such request")
	}
	binding, err := cardBinding(card.BootID, card.SignPub, card.KEMPub)
	if err != nil {
		t.Fatal(err)
	}
	info, err := responseInfo(stored.hash, binding)
	if err != nil {
		t.Fatal(err)
	}
	key, err := hpke.MLKEM768X25519().NewPublicKey(requester.identity.kemPub)
	if err != nil {
		t.Fatal(err)
	}
	enc, sender, err := hpke.NewSender(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := sender.Seal(nil, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	now := requester.fleet.clock.Unix()
	signed, err := responseSignatureInput(stored.hash, now, enc, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(responseWire{
		V:          1,
		RequestID:  id,
		CreatedAt:  now,
		Card:       wireCard(card),
		Enc:        enc,
		Ciphertext: ciphertext,
		Sig:        ed25519.Sign(identity.secret().signKey, signed),
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// testEpoch is an epoch a test puts into a bundle: a record and seed bytes.
type testEpoch struct {
	record EpochRecord
	seed   []byte
}

// bundleText writes a bundle from parts, so that a test can get any of them
// wrong.
func bundleText(t *testing.T, epochs []testEpoch, listDocument, listBundle []byte) []byte {
	t.Helper()
	wire := bundleWire{V: 1, Epochs: []bundleEpochWire{}, List: listWire{Document: listDocument, Bundle: listBundle}}
	for _, epoch := range epochs {
		wire.Epochs = append(wire.Epochs, bundleEpochWire{Record: epoch.record, Seed: epoch.seed})
	}
	out, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// replaceOnce changes one place in a message's text.
func replaceOnce(t *testing.T, message []byte, old, replacement string) []byte {
	t.Helper()
	if bytes.Count(message, []byte(old)) != 1 {
		t.Fatalf("replaceOnce: %q occurs %d times", old, bytes.Count(message, []byte(old)))
	}
	return bytes.Replace(message, []byte(old), []byte(replacement), 1)
}

// snapshot is what must not change when a message is refused.
type snapshot struct {
	epochs   []EpochID
	issuedAt int64
	heard    int
	answered int
}

func takeSnapshot(i *testInstance) snapshot {
	s := snapshot{epochs: i.epochIDs()}
	if list := i.lists.latest(); list != nil {
		s.issuedAt = list.IssuedAt()
	}
	i.keyring.mu.RLock()
	s.heard = len(i.keyring.heard)
	for _, epoch := range i.keyring.epochs {
		s.heard += len(epoch.regions)
	}
	i.keyring.mu.RUnlock()
	i.handoff.mu.Lock()
	s.answered = len(i.handoff.answered)
	i.handoff.mu.Unlock()
	return s
}

func (s snapshot) equal(other snapshot) bool {
	if len(s.epochs) != len(other.epochs) {
		return false
	}
	for i := range s.epochs {
		if s.epochs[i] != other.epochs[i] {
			return false
		}
	}
	return s.issuedAt == other.issuedAt && s.heard == other.heard && s.answered == other.answered
}
