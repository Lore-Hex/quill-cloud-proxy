package custody

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// EpochRecord is the public half of an epoch: eight fields, all fixed when
// the epoch is made. Every key of the epoch is derived from the seed and
// this record, so a holder that was given a different record derives
// different keys.
type EpochRecord struct {
	// Version is 1.
	Version int `json:"version"`
	// EpochID is 16 random bytes.
	EpochID EpochID `json:"epoch_id"`
	// CreatedAt is the creation time in Unix seconds.
	CreatedAt int64 `json:"created_at"`
	// SealNotAfter: clients must not seal to this epoch from this time on.
	SealNotAfter int64 `json:"seal_not_after"`
	// OpenNotAfter: no holder uses the seed from this time on, and each
	// destroys it.
	OpenNotAfter int64 `json:"open_not_after"`
	// Rule is the id of the recipient rule the epoch is bound to.
	Rule string `json:"rule"`
	// GenesisDigest is the image digest of the instance that made the seed.
	GenesisDigest string `json:"genesis_digest"`
	// GenesisListIssuedAt is the issued_at of the custody list that
	// instance had accepted when it made the seed.
	GenesisListIssuedAt int64 `json:"genesis_list_issued_at"`
}

// PublicKeyInfo is one public sealing key of an epoch.
type PublicKeyInfo struct {
	// KeyID is the first 16 bytes of the SHA-256 over the canonical key-id
	// structure, in lowercase hex.
	KeyID string
	// Suite is SuiteX25519 or SuiteXWing.
	Suite string
	// PublicKey is the serialized HPKE public key.
	PublicKey []byte
}

// EpochPublic is everything about a held epoch that may be published.
type EpochPublic struct {
	Record EpochRecord
	// Keys holds the X25519 key and then the X-Wing key.
	Keys []PublicKeyInfo
	// ResultSigningKey is the epoch's Ed25519 result-signing public key.
	ResultSigningKey []byte
	// PossessionKey is the epoch's Ed25519 possession public key.
	PossessionKey []byte
	// Advertised reports that this instance offers the epoch to clients for
	// sealing: it is inside its seal window and has spread. A held epoch
	// inside its seal window that is not advertised is pending.
	Advertised bool
	// Preferred marks the epoch clients should seal to.
	Preferred bool
}

// validate checks everything about a record that does not depend on the
// clock. A record that fails is ill-formed: it is neither made nor imported.
func (r EpochRecord) validate() error {
	if r.Version != epochVersion {
		return errors.New("custody: epoch record: unknown version")
	}
	if r.CreatedAt <= 0 {
		return errors.New("custody: epoch record: created_at is not positive")
	}
	if r.SealNotAfter <= r.CreatedAt {
		return errors.New("custody: epoch record: seal_not_after is not after created_at")
	}
	if r.OpenNotAfter <= r.SealNotAfter {
		return errors.New("custody: epoch record: open_not_after is not after seal_not_after")
	}
	if r.OpenNotAfter > maxInteger {
		return errors.New("custody: epoch record: open_not_after is out of range")
	}
	if r.OpenNotAfter-r.CreatedAt > maxEpochLifetimeSeconds {
		return errors.New("custody: epoch record: lifetime is over 60 days")
	}
	if !validRuleID(r.Rule) {
		return errors.New("custody: epoch record: rule id is ill-formed")
	}
	if !validDigest(r.GenesisDigest) {
		return errors.New("custody: epoch record: genesis_digest is ill-formed")
	}
	if r.GenesisListIssuedAt <= 0 {
		return errors.New("custody: epoch record: genesis_list_issued_at is not positive")
	}
	if r.GenesisListIssuedAt > maxInteger {
		return errors.New("custody: epoch record: genesis_list_issued_at is out of range")
	}
	return nil
}

// validRuleID reports whether id is 1 to maxRuleLength characters of a-z,
// 0-9, dot, underscore and hyphen, starting with a letter or digit.
func validRuleID(id string) bool {
	if len(id) == 0 || len(id) > maxRuleLength {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '.' || c == '_' || c == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}

// epochKeys are the keys derived from one epoch, computed once and kept by
// the keyring until the epoch is destroyed. The public halves are plain
// fields. The private halves are reached through secret, a function, for
// the reason given at Seed.box: nothing that prints or encodes a value can
// walk into a closure.
type epochKeys struct {
	x25519Public     []byte
	xwingPublic      []byte
	x25519ID         string
	xwingID          string
	resultPublic     ed25519.PublicKey
	possessionPublic ed25519.PublicKey
	secret           func() *epochSecrets
}

// epochSecrets are the private keys of one epoch.
type epochSecrets struct {
	x25519     hpke.PrivateKey
	xwing      hpke.PrivateKey
	wrap       cipher.AEAD
	resultSign ed25519.PrivateKey
	possession ed25519.PrivateKey
	recordMAC  []byte
}

// deriveEpochKeys computes every key of an epoch:
//
//	salt = SHA-256(canonical record)
//	prk  = HKDF-Extract(SHA-256, ikm = seed, salt = salt)
//	sub(label) = HKDF-Expand(SHA-256, prk, label, 32)
func deriveEpochKeys(seed Seed, record EpochRecord) (*epochKeys, error) {
	salt, err := epochSalt(record)
	if err != nil {
		return nil, err
	}
	prk, err := seed.extract(salt[:])
	if err != nil {
		return nil, err
	}
	defer clear(prk)

	keys := &epochKeys{}
	secrets := &epochSecrets{}
	keys.secret = func() *epochSecrets { return secrets }

	x25519Seed, err := expand(prk, deriveX25519)
	if err != nil {
		return nil, err
	}
	defer clear(x25519Seed)
	if secrets.x25519, err = deriveKEMKey(hpke.DHKEM(ecdh.X25519()), x25519Seed); err != nil {
		return nil, err
	}
	keys.x25519Public = secrets.x25519.PublicKey().Bytes()
	if keys.x25519ID, err = keyIDHex(SuiteX25519, keys.x25519Public); err != nil {
		return nil, err
	}

	xwingSeed, err := expand(prk, deriveXWing)
	if err != nil {
		return nil, err
	}
	defer clear(xwingSeed)
	if secrets.xwing, err = deriveKEMKey(hpke.MLKEM768X25519(), xwingSeed); err != nil {
		return nil, err
	}
	keys.xwingPublic = secrets.xwing.PublicKey().Bytes()
	if keys.xwingID, err = keyIDHex(SuiteXWing, keys.xwingPublic); err != nil {
		return nil, err
	}

	wrapKey, err := expand(prk, deriveDEKWrap)
	if err != nil {
		return nil, err
	}
	defer clear(wrapKey)
	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return nil, fmt.Errorf("custody: data-key wrapping cipher: %w", err)
	}
	if secrets.wrap, err = cipher.NewGCM(block); err != nil {
		return nil, fmt.Errorf("custody: data-key wrapping mode: %w", err)
	}

	resultSeed, err := expand(prk, deriveResultSign)
	if err != nil {
		return nil, err
	}
	defer clear(resultSeed)
	secrets.resultSign = ed25519.NewKeyFromSeed(resultSeed)
	keys.resultPublic = publicOf(secrets.resultSign)

	possessionSeed, err := expand(prk, derivePossession)
	if err != nil {
		return nil, err
	}
	defer clear(possessionSeed)
	secrets.possession = ed25519.NewKeyFromSeed(possessionSeed)
	keys.possessionPublic = publicOf(secrets.possession)

	if secrets.recordMAC, err = expand(prk, deriveRecordMAC); err != nil {
		return nil, err
	}
	return keys, nil
}

// expand returns HKDF-Expand(SHA-256, prk, label, 32).
func expand(prk []byte, label string) ([]byte, error) {
	out, err := hkdf.Expand(sha256.New, prk, label, seedSize)
	if err != nil {
		return nil, fmt.Errorf("custody: derive a key: %w", err)
	}
	return out, nil
}

// deriveKEMKey calls the KEM's DeriveKeyPair. The library puts no condition
// on the input's length: RFC 9180 asks for at least as many bytes of entropy
// as the private key has, and the X-Wing derivation hashes whatever it is
// given. This package always passes exactly 32 bytes of HKDF output and
// refuses any other length here.
func deriveKEMKey(kem hpke.KEM, ikm []byte) (hpke.PrivateKey, error) {
	if len(ikm) != seedSize {
		return nil, errors.New("custody: key-pair derivation needs 32 bytes")
	}
	key, err := kem.DeriveKeyPair(ikm)
	if err != nil {
		return nil, fmt.Errorf("custody: derive a key pair: %w", err)
	}
	return key, nil
}

// keyIDHex is a key id in the lowercase hex form messages carry.
func keyIDHex(suite string, publicKey []byte) (string, error) {
	id, err := keyIDOf(suite, publicKey)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}

func publicOf(key ed25519.PrivateKey) ed25519.PublicKey {
	public := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(public, key[ed25519.SeedSize:])
	return public
}

// wipe zeroes the private key bytes this package owns and drops the rest.
// The keyring calls it when the epoch reaches open_not_after.
func (k *epochKeys) wipe() {
	secrets := k.secret()
	clear(secrets.resultSign)
	clear(secrets.possession)
	clear(secrets.recordMAC)
	*secrets = epochSecrets{}
}
