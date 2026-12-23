//go:build cloud_gcp

package main

import (
	"context"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

// sealedCustodyHeldKeyring supplies the custody half of batch's heldKeys.
// batch.permittedKeys adds the permission before every use, including its
// memory-only MayUse, and translates ErrHeldEpochNotHeld to unavailable.
// The manager pointer never changes. Its Keyring method loads an atomic,
// so an adapter made before Run is ready sees the keyring when it arrives.
// Nothing here calls the batch service or retains caller-owned bytes.
type sealedCustodyHeldKeyring struct {
	manager *manager.Manager
}

func sealedStorageKeys(custodyMode string, mgr *manager.Manager) batch.HeldKeyring {
	if custodyMode != "dark" {
		return nil
	}
	return &sealedCustodyHeldKeyring{manager: mgr}
}

func (k *sealedCustodyHeldKeyring) keyring() *custody.Keyring {
	if k == nil || k.manager == nil {
		return nil
	}
	return k.manager.Keyring()
}

func (k *sealedCustodyHeldKeyring) Held() []batch.HeldEpoch {
	ring := k.keyring()
	if ring == nil {
		return nil
	}
	snapshot := ring.HeldSnapshot()
	held := make([]batch.HeldEpoch, len(snapshot))
	for i, epoch := range snapshot {
		held[i] = batch.HeldEpoch{
			ID:           format3.EpochID(epoch.Record.EpochID),
			CreatedAt:    epoch.Record.CreatedAt,
			SealNotAfter: epoch.Record.SealNotAfter,
			OpenNotAfter: epoch.Record.OpenNotAfter,
			Advertised:   epoch.Advertised,
			Preferred:    epoch.Preferred,
		}
	}
	return held
}

func (k *sealedCustodyHeldKeyring) Has(epoch format3.EpochID) bool {
	ring := k.keyring()
	return ring != nil && ring.Has(custody.EpochID(epoch))
}

// Each act checks before handing over even malformed bytes: custody checks
// some sizes and reads wrap randomness before checking whether it holds the
// epoch. A second check in custody covers expiry during the operation.
func (k *sealedCustodyHeldKeyring) forEpoch(epoch format3.EpochID) (*custody.Keyring, error) {
	ring := k.keyring()
	if ring == nil || !ring.Has(custody.EpochID(epoch)) {
		return nil, batch.ErrHeldEpochNotHeld
	}
	return ring, nil
}

func sealedCustodyHeldError(err error) error {
	if errors.Is(err, custody.ErrEpochNotHeld) || errors.Is(err, custody.ErrPermitEnded) {
		return batch.ErrHeldEpochNotHeld
	}
	return err
}

// sealedCustodyPermit hands the ends of the batch permission of an act to
// custody as values, one per clock, with the running clock to read. The
// custody end is a time of the keyring's own clock: the service reads its
// custody clock from the keyring (configureSealedStorage), and every
// keyring of the manager shares the one clock of the instance's custody
// state. Custody judges the ends with its own lock held, after any
// randomness, right before it uses the key, on one reading of its clock and
// then the running clock, which reads the system and waits for nothing, and
// asks last whether the act still stands (batch.HeldUntil.Stands), which
// waits for nothing either.
func sealedCustodyPermit(until batch.HeldUntil) custody.Permit {
	// The keyring supplies its own custody time. Still require the
	// complete pair of clocks promised by the batch permission.
	if until.Clocks.Custody == nil || until.Clocks.Running == nil {
		return custody.Permit{}
	}
	return custody.Permit{
		CustodyEnd: until.Custody,
		Running:    until.Clocks.Running,
		RunningEnd: until.Running,
		Stands:     until.Stands,
	}
}

func (k *sealedCustodyHeldKeyring) WrapDEK(epoch format3.EpochID, until batch.HeldUntil, dek, aad []byte) ([]byte, error) {
	ring, err := k.forEpoch(epoch)
	if err != nil {
		return nil, err
	}
	wrapped, err := ring.WrapDEK(custody.EpochID(epoch), sealedCustodyPermit(until), dek, aad)
	return wrapped, sealedCustodyHeldError(err)
}

func (k *sealedCustodyHeldKeyring) UnwrapDEK(epoch format3.EpochID, until batch.HeldUntil, wrapped, aad []byte) ([]byte, error) {
	ring, err := k.forEpoch(epoch)
	if err != nil {
		return nil, err
	}
	dek, err := ring.UnwrapDEK(custody.EpochID(epoch), sealedCustodyPermit(until), wrapped, aad)
	return dek, sealedCustodyHeldError(err)
}

func (k *sealedCustodyHeldKeyring) MAC(epoch format3.EpochID, until batch.HeldUntil, message []byte) ([]byte, error) {
	ring, err := k.forEpoch(epoch)
	if err != nil {
		return nil, err
	}
	mac, err := ring.MAC(custody.EpochID(epoch), sealedCustodyPermit(until), message)
	return mac, sealedCustodyHeldError(err)
}

func (k *sealedCustodyHeldKeyring) EpochOfKey(suite, keyID string) (batch.HeldEpoch, bool) {
	ring := k.keyring()
	if ring == nil {
		return batch.HeldEpoch{}, false
	}
	record, ok := ring.EpochOfKey(suite, keyID)
	if !ok {
		return batch.HeldEpoch{}, false
	}
	return batch.HeldEpoch{
		ID:           format3.EpochID(record.EpochID),
		CreatedAt:    record.CreatedAt,
		SealNotAfter: record.SealNotAfter,
		OpenNotAfter: record.OpenNotAfter,
	}, true
}

func (k *sealedCustodyHeldKeyring) OpenCreate(epoch format3.EpochID, until batch.HeldUntil, keyID string, enc, header []byte) (func(until batch.HeldUntil, aad, ciphertext []byte) ([]byte, error), error) {
	ring, err := k.forEpoch(epoch)
	if err != nil {
		return nil, err
	}
	recipient, err := ring.NewRecipient(custody.EpochID(epoch), keyID, sealedCustodyPermit(until), enc, header)
	if err != nil {
		switch {
		case errors.Is(err, custody.ErrEpochNotHeld), errors.Is(err, custody.ErrPermitEnded):
			return nil, batch.ErrHeldEpochNotHeld
		case errors.Is(err, custody.ErrUnknownKeyID):
			return nil, batch.ErrSealedKeyUnknown
		case errors.Is(err, custody.ErrSealWindowClosed):
			return nil, batch.ErrSealedWindowClosed
		default:
			return nil, batch.ErrSealedEncapsulation
		}
	}
	return func(until batch.HeldUntil, aad, ciphertext []byte) ([]byte, error) {
		plaintext, err := recipient.Open(sealedCustodyPermit(until), aad, ciphertext)
		return plaintext, sealedCustodyHeldError(err)
	}, nil
}

func (k *sealedCustodyHeldKeyring) ResultSigningPublicKey(epoch format3.EpochID, until batch.HeldUntil) ([]byte, error) {
	ring := k.keyring()
	if ring == nil {
		return nil, batch.ErrHeldEpochNotHeld
	}
	key, err := ring.ResultSigningPublicKey(custody.EpochID(epoch), sealedCustodyPermit(until))
	return key, sealedCustodyHeldError(err)
}

// Sign has no look of its own before the act: custody asks whether it holds
// the epoch, and judges the permission's end, before it does anything else
// with a signature.
func (k *sealedCustodyHeldKeyring) Sign(epoch format3.EpochID, until batch.HeldUntil, message []byte) ([]byte, error) {
	ring := k.keyring()
	if ring == nil {
		return nil, batch.ErrHeldEpochNotHeld
	}
	sig, err := ring.Sign(custody.EpochID(epoch), sealedCustodyPermit(until), message)
	return sig, sealedCustodyHeldError(err)
}

func configureSealedStorage(ctx context.Context, service *batch.Service, mgr *manager.Manager) error {
	// Pass the compiled switch even when custody did not start. In held
	// the service must refuse creates in that case.
	config := batch.HeldRuntime{Mode: sealedStorageMode, Shadow: batch.ShadowFactsObserver(&sealedShadowFacts)}
	if mgr == nil {
		return service.ConfigureHeldStorage(config)
	}
	config.Keys = sealedStorageKeys("dark", mgr)
	// The epoch's signature is handed over wherever custody runs: workers
	// sign each answer and the summary of a sealed job, and a read of a
	// running one signs its receipt, whatever the create switch says.
	config.Signer = &sealedCustodyHeldKeyring{manager: mgr}
	// The sealed key interface is the sealed create's alone: storage,
	// workers and reads use Keys and Signer. With the create off it is not
	// handed over, and the methods only the create calls are not linked into
	// the gateway.
	if sealedCreateMode != "off" {
		config.Sealed = &sealedCustodyHeldKeyring{manager: mgr}
	}
	config.Clocks = batch.HeldClocks{
		Running: batch.RunningClock,
		Custody: func() time.Time {
			if ring := mgr.Keyring(); ring != nil {
				return ring.CurrentTime()
			}
			return time.Now()
		},
	}
	config.AskPeers = mgr.AskPeers
	config.Ready = func() bool { return mgr.Keyring() != nil }
	if err := service.ConfigureHeldStorage(config); err != nil {
		return err
	}
	// In shadow the service keeps the facts, and this boot reports them; at
	// off and held it keeps none, and nothing starts.
	if facts := service.ShadowFacts(); facts != nil {
		startSealedShadowReports(ctx, service, mgr, facts)
	}
	return nil
}
