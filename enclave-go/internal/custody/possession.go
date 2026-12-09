package custody

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// possessionAnswerWire is the answer to a possession check:
//
//	{"v":1,"nonce":"<64 hex>","time":<unix>,"draining":<0 or 1>,"card":{...},
//	 "proofs":[{"epoch_id":"..","sig":".."}],"sig":".."}
type possessionAnswerWire struct {
	V        int64                 `json:"v"`
	Nonce    string                `json:"nonce"`
	Time     int64                 `json:"time"`
	Draining int64                 `json:"draining"`
	Card     cardWire              `json:"card"`
	Proofs   []possessionProofWire `json:"proofs"`
	Sig      b64                   `json:"sig"`
}

type possessionProofWire struct {
	EpochID EpochID `json:"epoch_id"`
	Sig     b64     `json:"sig"`
}

// BuildPossessionAnswer answers a possession check: fresh proof of which
// epochs this instance holds. The party that asks chooses nonce, so a saved
// answer is of no use to anyone.
//
// For every held, unexpired epoch, in ascending id order, the epoch's
// possession key signs the nonce, this instance's boot id, the epoch id and
// the time, which is the keyring's clock. The identity key then signs the
// nonce, the boot id, the time, whether the instance is draining (the state
// the keyring has applied) and all those signatures. The answer carries
// this instance's card with ownToken, its current peer token, which ties the
// identity key to an attested virtual machine. An instance that holds
// nothing says so: it answers with no proofs.
func BuildPossessionAnswer(identity *Identity, keyring *Keyring, nonce [32]byte, ownToken []byte) ([]byte, error) {
	if identity == nil || keyring == nil {
		return nil, errors.New("custody: a possession answer needs an identity and a keyring")
	}
	at, draining, proofs, err := keyring.possessionProofs(nonce, identity.bootID)
	if err != nil {
		return nil, err
	}
	signed, err := possessionAnswerInput(nonce, identity.bootID, at, draining, proofs)
	if err != nil {
		return nil, err
	}
	wire := possessionAnswerWire{
		V:      1,
		Nonce:  hex.EncodeToString(nonce[:]),
		Time:   at,
		Card:   wireCard(identity.Card(ownToken)),
		Proofs: make([]possessionProofWire, 0, len(proofs)),
		Sig:    ed25519.Sign(identity.secret().signKey, signed),
	}
	if draining {
		wire.Draining = 1
	}
	for _, proof := range proofs {
		wire.Proofs = append(wire.Proofs, possessionProofWire{EpochID: proof.epoch, Sig: proof.signature})
	}
	answer, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("custody: encode the possession answer: %w", err)
	}
	return answer, nil
}
