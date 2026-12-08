package custody

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// The bundle is the plaintext of a hand-off response: every unexpired epoch
// the holder may hand to this recipient (record and seed), and the holder's
// accepted custody list with its Sigstore bundle.
//
//	{"v":1,
//	 "epochs":[{"record":{...the eight fields...},"seed":"<base64, 32 bytes>"}],
//	 "list":{"document":"<base64>","bundle":"<base64>"}}

// listWire is a custody list with its Sigstore bundle in a message.
type listWire struct {
	Document b64 `json:"document"`
	Bundle   b64 `json:"bundle"`
}

type bundleEpochWire struct {
	Record EpochRecord `json:"record"`
	Seed   b64         `json:"seed"`
}

type bundleWire struct {
	V      int64             `json:"v"`
	Epochs []bundleEpochWire `json:"epochs"`
	List   listWire          `json:"list"`
}

// incomingBundle is a decoded bundle whose form has been checked.
type incomingBundle struct {
	epochs       []epochHandle
	listDocument []byte
	listBundle   []byte
}

// encodeBundle serializes a bundle. It is the one function that serializes a
// seed, and the hand-off's answer path is its one caller; a source test pins
// both. The caller zeroes the result once it is sealed.
func encodeBundle(epochs []epochHandle, listDocument, listBundle []byte) ([]byte, error) {
	const (
		head      = `{"v":1,"epochs":[`
		recordKey = `{"record":`
		seedKey   = `,"seed":"`
		epochEnd  = `"}`
		listKey   = `],"list":{"document":"`
		bundleKey = `","bundle":"`
		tail      = `"}}`
	)
	records := make([][]byte, len(epochs))
	size := len(head) + len(listKey) + base64.StdEncoding.EncodedLen(len(listDocument)) +
		len(bundleKey) + base64.StdEncoding.EncodedLen(len(listBundle)) + len(tail)
	for i, epoch := range epochs {
		record, err := json.Marshal(epoch.record)
		if err != nil {
			return nil, fmt.Errorf("custody: encode an epoch record: %w", err)
		}
		records[i] = record
		size += 1 + len(recordKey) + len(record) + len(seedKey) + base64.StdEncoding.EncodedLen(seedSize) + len(epochEnd)
	}

	// The whole capacity is reserved first, so that no append moves the
	// buffer and leaves seed bytes behind in a copy nobody can zero.
	out := make([]byte, 0, size)
	out = append(out, head...)
	for i, epoch := range epochs {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, recordKey...)
		out = append(out, records[i]...)
		out = append(out, seedKey...)
		if epoch.seed.box == nil {
			clear(out[:cap(out)])
			return nil, errSeedGone
		}
		box := epoch.seed.box()
		box.mu.Lock()
		if box.gone {
			box.mu.Unlock()
			clear(out[:cap(out)])
			return nil, errSeedGone
		}
		out = base64.StdEncoding.AppendEncode(out, box.material[:])
		box.mu.Unlock()
		out = append(out, epochEnd...)
	}
	out = append(out, listKey...)
	out = base64.StdEncoding.AppendEncode(out, listDocument)
	out = append(out, bundleKey...)
	out = base64.StdEncoding.AppendEncode(out, listBundle)
	out = append(out, tail...)
	return out, nil
}

// decodeBundle parses a bundle strictly into wire and checks the form of
// everything in it: version 1, at most maxEpochs epochs, every record
// well-formed, every seed 32 bytes, no epoch id twice, and a list with its
// bundle. It clears every decoded seed buffer in wire before it returns, on
// success and on every failure. If anything fails, nothing of the bundle is
// used. The hand-off's accept path is its one caller, after the response's
// five checks have passed.
func decodeBundle(plaintext []byte, wire *bundleWire) (*incomingBundle, error) {
	if wire == nil {
		wire = &bundleWire{}
	}
	defer func() {
		epochs := wire.Epochs[:cap(wire.Epochs)]
		for i := range epochs {
			seed := epochs[i].Seed
			clear(seed[:cap(seed)])
		}
	}()
	if err := decodeStrict(plaintext, maxResponseBytes, wire); err != nil {
		return nil, err
	}
	if wire.V != 1 {
		return nil, errors.New("custody: bundle: unknown version")
	}
	if len(wire.Epochs) > maxEpochs {
		return nil, errors.New("custody: bundle: more than 256 epochs")
	}
	if len(wire.List.Document) == 0 || len(wire.List.Bundle) == 0 {
		return nil, errors.New("custody: bundle: no custody list or no list bundle")
	}
	incoming := &incomingBundle{
		epochs:       make([]epochHandle, 0, len(wire.Epochs)),
		listDocument: wire.List.Document,
		listBundle:   wire.List.Bundle,
	}
	seen := make(map[EpochID]struct{}, len(wire.Epochs))
	for _, epoch := range wire.Epochs {
		if err := epoch.Record.validate(); err != nil {
			incoming.discard()
			return nil, err
		}
		if _, twice := seen[epoch.Record.EpochID]; twice {
			incoming.discard()
			return nil, errors.New("custody: bundle: an epoch id appears twice")
		}
		seen[epoch.Record.EpochID] = struct{}{}
		seed, err := importSeed(epoch.Seed)
		if err != nil {
			incoming.discard()
			return nil, err
		}
		incoming.epochs = append(incoming.epochs, epochHandle{record: epoch.Record, seed: seed})
	}
	return incoming, nil
}

// discard destroys every seed of a bundle that will not be merged.
func (b *incomingBundle) discard() {
	for _, epoch := range b.epochs {
		epoch.seed.destroy()
	}
}
