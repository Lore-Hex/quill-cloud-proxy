package custody

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrNothingToPublish is returned by BuildDocument while the keyring holds no
// unexpired epoch. The sealing-key route then answers 503.
var ErrNothingToPublish = errors.New("custody: no held epoch to publish")

// The sealing-key document:
//
//	{"v":1,"as_of":<unix>,
//	 "custody_list":{"issued_at":<n>,"sha256":"<hex>"},
//	 "epochs":[{"epoch_id":"..","created_at":..,"seal_not_after":..,
//	            "open_not_after":..,"rule":"release-list-v1",
//	            "genesis_digest":"sha256:..","genesis_list_issued_at":..,
//	            "keys":[{"key_id":"..","suite":"..","public_key":".."}, ...],
//	            "result_signing_key":{"alg":"Ed25519","public_key":".."},
//	            "possession_key":{"alg":"Ed25519","public_key":".."},
//	            "preferred":true}],
//	 "pending":[{"epoch_id":"..","open_not_after":..,
//	             "possession_key":{"alg":"Ed25519","public_key":".."}}],
//	 "open_only":[ ...same shape... ]}
//
// Its readers ignore fields they do not know, so this package only writes it.

type documentWire struct {
	V           int64                 `json:"v"`
	AsOf        int64                 `json:"as_of"`
	CustodyList documentListWire      `json:"custody_list"`
	Epochs      []documentEpochWire   `json:"epochs"`
	Pending     []documentCompactWire `json:"pending"`
	OpenOnly    []documentCompactWire `json:"open_only"`
}

type documentListWire struct {
	IssuedAt int64  `json:"issued_at"`
	SHA256   string `json:"sha256"`
}

type documentEpochWire struct {
	EpochID             EpochID               `json:"epoch_id"`
	CreatedAt           int64                 `json:"created_at"`
	SealNotAfter        int64                 `json:"seal_not_after"`
	OpenNotAfter        int64                 `json:"open_not_after"`
	Rule                string                `json:"rule"`
	GenesisDigest       string                `json:"genesis_digest"`
	GenesisListIssuedAt int64                 `json:"genesis_list_issued_at"`
	Keys                []documentSealingWire `json:"keys"`
	ResultSigningKey    documentSignerWire    `json:"result_signing_key"`
	PossessionKey       documentSignerWire    `json:"possession_key"`
	Preferred           bool                  `json:"preferred"`
}

// documentCompactWire is an epoch this instance holds and does not offer
// for sealing: pending, or past its seal window.
type documentCompactWire struct {
	EpochID       EpochID            `json:"epoch_id"`
	OpenNotAfter  int64              `json:"open_not_after"`
	PossessionKey documentSignerWire `json:"possession_key"`
}

type documentSealingWire struct {
	KeyID     string `json:"key_id"`
	Suite     string `json:"suite"`
	PublicKey b64    `json:"public_key"`
}

type documentSignerWire struct {
	Alg       string `json:"alg"`
	PublicKey b64    `json:"public_key"`
}

// BuildDocument returns the exact JSON bytes of the sealing-key document as
// of the keyring's clock. Together its three arrays are everything the
// instance holds, each sorted by created_at and then id: epochs holds every
// advertised epoch inside its seal window, in full; pending every held epoch
// inside its seal window that is not advertised yet; open_only every held
// epoch past its seal window that has not expired.
//
// custody_list names the list the instance has accepted, by issue time and
// hash. That list may have expired: it then authorizes no hand-off, and the
// document still says truthfully which list it is.
//
// There is nothing to publish while no unexpired epoch is held
// (ErrNothingToPublish); an instance that has accepted no list holds none.
func BuildDocument(keyring *Keyring, lists *ListState) ([]byte, error) {
	return buildDocument(keyring, lists, nil)
}

// BuildDocumentAt builds the document as of now, for a caller that decides
// its whole pass on one clock reading and must not take a second one. now
// has to be an earlier reading of the clock this instance's custody state
// was made with, never a later time: an epoch starts to be advertised at the
// time given here. Such a document is a snapshot for deciding what to do
// next. Before one is published it is compared with BuildDocument, which
// reads the clock itself.
func BuildDocumentAt(keyring *Keyring, lists *ListState, now time.Time) ([]byte, error) {
	return buildDocument(keyring, lists, &now)
}

func buildDocument(keyring *Keyring, lists *ListState, now *time.Time) ([]byte, error) {
	if keyring == nil || lists == nil {
		return nil, errors.New("custody: the document needs a keyring and a list state")
	}
	if keyring.lists != lists {
		return nil, errors.New("custody: the document's keyring and list state do not belong together")
	}
	// Take the clock reading, list reference and held epochs in one step
	// under the custody lock. Lock order: custody lock first, then the
	// keyring's lock (inside publicAt).
	var (
		at   int64
		list *CustodyList
		held []EpochPublic
	)
	func() {
		lists.lockCustody()
		defer lists.unlockCustody()
		if now == nil {
			at = keyring.now().Unix()
		} else {
			at = now.Unix()
		}
		list = lists.latestLocked()
		if list != nil {
			held, at = keyring.publicAt(at)
		}
	}()
	if len(held) == 0 || list == nil {
		return nil, ErrNothingToPublish
	}
	sum := list.SHA256()
	wire := documentWire{
		V:           1,
		AsOf:        at,
		CustodyList: documentListWire{IssuedAt: list.IssuedAt(), SHA256: hex.EncodeToString(sum[:])},
		Epochs:      []documentEpochWire{},
		Pending:     []documentCompactWire{},
		OpenOnly:    []documentCompactWire{},
	}
	for _, epoch := range held {
		compact := documentCompactWire{
			EpochID:       epoch.Record.EpochID,
			OpenNotAfter:  epoch.Record.OpenNotAfter,
			PossessionKey: documentSignerWire{Alg: signatureAlgorithm, PublicKey: epoch.PossessionKey},
		}
		if at >= epoch.Record.SealNotAfter {
			wire.OpenOnly = append(wire.OpenOnly, compact)
			continue
		}
		if !epoch.Advertised {
			wire.Pending = append(wire.Pending, compact)
			continue
		}
		sealing := make([]documentSealingWire, 0, len(epoch.Keys))
		for _, key := range epoch.Keys {
			sealing = append(sealing, documentSealingWire{KeyID: key.KeyID, Suite: key.Suite, PublicKey: key.PublicKey})
		}
		wire.Epochs = append(wire.Epochs, documentEpochWire{
			EpochID:             epoch.Record.EpochID,
			CreatedAt:           epoch.Record.CreatedAt,
			SealNotAfter:        epoch.Record.SealNotAfter,
			OpenNotAfter:        epoch.Record.OpenNotAfter,
			Rule:                epoch.Record.Rule,
			GenesisDigest:       epoch.Record.GenesisDigest,
			GenesisListIssuedAt: epoch.Record.GenesisListIssuedAt,
			Keys:                sealing,
			ResultSigningKey:    documentSignerWire{Alg: signatureAlgorithm, PublicKey: epoch.ResultSigningKey},
			PossessionKey:       compact.PossessionKey,
			Preferred:           epoch.Preferred,
		})
	}
	document, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("custody: encode the document: %w", err)
	}
	if len(document) > maxDocumentBytes {
		return nil, errors.New("custody: the document would be over its size limit")
	}
	return document, nil
}

// DocumentBinding returns what the single nonce of the sealing-key token
// must be: the SHA-256 over the canonical binding of the exact document
// bytes. A changed byte anywhere in the document changes it.
func DocumentBinding(document []byte) ([32]byte, error) {
	if len(document) == 0 || len(document) > maxDocumentBytes {
		return [32]byte{}, errors.New("custody: a document must be 1 byte to 1 MiB")
	}
	encoded, err := documentBindingBytes(document)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// envelopeWire is what GET /sealing-key answers.
type envelopeWire struct {
	Document b64       `json:"document"`
	Att      tokenText `json:"att"`
	AttKind  string    `json:"att_kind"`
}

// SealingKeyEnvelope pairs a document with the attestation token minted for
// DocumentBinding(document):
//
//	{"document":"<base64 of the exact bytes>","att":"<token>","att_kind":"gcp-cs-jwt"}
//
// There is no envelope without a token: a key is never advertised before it
// is attested.
func SealingKeyEnvelope(document, token []byte) ([]byte, error) {
	if len(document) == 0 || len(document) > maxDocumentBytes {
		return nil, errors.New("custody: a document must be 1 byte to 1 MiB")
	}
	envelope, err := json.Marshal(envelopeWire{Document: document, Att: token, AttKind: AttestationKind})
	if err != nil {
		return nil, fmt.Errorf("custody: encode the envelope: %w", err)
	}
	return envelope, nil
}
