package custody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"time"
)

// Identity is what an instance makes at start, in memory only: a 16-byte
// boot id, an Ed25519 identity key and an X-Wing hand-off key. Nothing
// serializes the private halves, and nothing that prints or encodes an
// Identity can reach them: they sit in the closure of secret, for the reason
// given at Seed.box. An Identity is made by NewIdentity.
type Identity struct {
	bootID  BootID
	signPub ed25519.PublicKey
	kemPub  []byte
	binding [sha256.Size]byte
	secret  func() *identitySecrets
}

// identitySecrets are the private keys of an identity.
type identitySecrets struct {
	signKey ed25519.PrivateKey
	kemKey  hpke.PrivateKey
}

// NewIdentity makes an identity from random: 16 bytes for the boot id, then
// 32 for the identity key's seed, then 32 for the hand-off key's seed.
func NewIdentity(random io.Reader) (*Identity, error) {
	if random == nil {
		return nil, errors.New("custody: identity needs a randomness source")
	}
	var drawn [idSize + ed25519.SeedSize + seedSize]byte
	defer clear(drawn[:])
	if _, err := io.ReadFull(random, drawn[:]); err != nil {
		return nil, fmt.Errorf("custody: read identity randomness: %w", err)
	}
	identity := &Identity{}
	secrets := &identitySecrets{}
	identity.secret = func() *identitySecrets { return secrets }
	copy(identity.bootID[:], drawn[:idSize])
	secrets.signKey = ed25519.NewKeyFromSeed(drawn[idSize : idSize+ed25519.SeedSize])
	identity.signPub = publicOf(secrets.signKey)
	kemKey, err := hpke.MLKEM768X25519().NewPrivateKey(drawn[idSize+ed25519.SeedSize:])
	if err != nil {
		return nil, fmt.Errorf("custody: make the hand-off key: %w", err)
	}
	secrets.kemKey = kemKey
	identity.kemPub = kemKey.PublicKey().Bytes()
	identity.binding, err = cardBinding(identity.bootID, identity.signPub, identity.kemPub)
	if err != nil {
		return nil, err
	}
	return identity, nil
}

// BootID returns the instance's boot id.
func (i *Identity) BootID() BootID { return i.bootID }

// Binding returns the SHA-256 of the canonical peer card: the boot id and
// the two public keys. It is what the single nonce of this instance's peer
// token must be.
func (i *Identity) Binding() [32]byte { return i.binding }

// Card returns the instance's peer card with the given attestation token,
// which must have been minted for Binding.
func (i *Identity) Card(token []byte) PeerCard {
	return PeerCard{
		BootID:  i.bootID,
		SignPub: bytes.Clone(i.signPub),
		KEMPub:  bytes.Clone(i.kemPub),
		Token:   bytes.Clone(token),
	}
}

// PeerCard is an instance's public hand-off identity: its boot id, its
// identity and hand-off public keys, and an attestation token whose single
// nonce is the binding of the other three.
type PeerCard struct {
	BootID  BootID
	SignPub []byte
	KEMPub  []byte
	// Token is the compact text of the attestation token.
	Token []byte
}

// PeerEvidence is what a verified attestation token says about the instance
// that presented it.
type PeerEvidence struct {
	// ImageDigest is the image the instance runs.
	ImageDigest string
	// Nonce is the token's single nonce.
	Nonce [32]byte
	// IssuedAt and ExpiresAt are the token's time window.
	IssuedAt  time.Time
	ExpiresAt time.Time
	// Zone is the zone of the virtual machine, as in us-central1-a. Its
	// region is where the instance counts as a holder of what it holds.
	Zone string
	// InstanceID is the id of the virtual machine.
	InstanceID string
}

// TokenVerifier verifies another instance's attestation token for one
// audience: the signature, the issuer, the audience, the time window, the
// production claims and the single nonce. It returns the image digest, the
// nonce, and the virtual machine's zone and id from the same verified token.
// Comparing the nonce with a binding and looking the digest up in the
// custody list are this package's.
type TokenVerifier interface {
	VerifyToken(ctx context.Context, token []byte, audience string) (PeerEvidence, error)
}

// checkEvidence refuses evidence that no correct verifier returns: an
// ill-formed image digest, or a token already expired by this clock.
func checkEvidence(evidence PeerEvidence, now time.Time) error {
	if !validDigest(evidence.ImageDigest) {
		return errors.New("custody: the token's image digest is ill-formed")
	}
	if !now.Before(evidence.ExpiresAt) {
		return errors.New("custody: the token has expired")
	}
	return nil
}

// cardWire is a peer card in a message.
type cardWire struct {
	BootID  BootID    `json:"boot_id"`
	SignPub b64       `json:"sign_pub"`
	KEMPub  b64       `json:"kem_pub"`
	Token   tokenText `json:"token"`
}

func wireCard(card PeerCard) cardWire {
	return cardWire{BootID: card.BootID, SignPub: card.SignPub, KEMPub: card.KEMPub, Token: card.Token}
}

// card checks a card's form and returns it with its parsed hand-off key: the
// identity key must be 32 bytes and the hand-off key a valid X-Wing public
// key.
func (w cardWire) card() (PeerCard, hpke.PublicKey, error) {
	if len(w.SignPub) != ed25519.PublicKeySize {
		return PeerCard{}, nil, errors.New("custody: card: the identity key is not 32 bytes")
	}
	kemPublic, err := hpke.MLKEM768X25519().NewPublicKey(w.KEMPub)
	if err != nil {
		return PeerCard{}, nil, errors.New("custody: card: the hand-off key is not an X-Wing public key")
	}
	return PeerCard{BootID: w.BootID, SignPub: w.SignPub, KEMPub: w.KEMPub, Token: w.Token}, kemPublic, nil
}
