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
	if errors.Is(err, custody.ErrEpochNotHeld) {
		return batch.ErrHeldEpochNotHeld
	}
	return err
}

func (k *sealedCustodyHeldKeyring) WrapDEK(epoch format3.EpochID, dek, aad []byte) ([]byte, error) {
	ring, err := k.forEpoch(epoch)
	if err != nil {
		return nil, err
	}
	wrapped, err := ring.WrapDEK(custody.EpochID(epoch), dek, aad)
	return wrapped, sealedCustodyHeldError(err)
}

func (k *sealedCustodyHeldKeyring) UnwrapDEK(epoch format3.EpochID, wrapped, aad []byte) ([]byte, error) {
	ring, err := k.forEpoch(epoch)
	if err != nil {
		return nil, err
	}
	dek, err := ring.UnwrapDEK(custody.EpochID(epoch), wrapped, aad)
	return dek, sealedCustodyHeldError(err)
}

func (k *sealedCustodyHeldKeyring) MAC(epoch format3.EpochID, message []byte) ([]byte, error) {
	ring, err := k.forEpoch(epoch)
	if err != nil {
		return nil, err
	}
	mac, err := ring.MAC(custody.EpochID(epoch), message)
	return mac, sealedCustodyHeldError(err)
}

func configureSealedStorage(ctx context.Context, service *batch.Service, mgr *manager.Manager) error {
	if mgr == nil {
		return nil
	}
	keys := sealedStorageKeys("dark", mgr)
	// The storage switch reaches the service here and nowhere else: it decides
	// what a new job gets ("off": today's format; "shadow": today's format
	// and its side fields). The process's shadow facts are handed over with
	// it; the service tells their observer anything only in shadow.
	err := service.ConfigureHeldStorage(batch.HeldRuntime{Mode: sealedStorageMode, Keys: keys, Clocks: batch.HeldClocks{
		Running: batch.RunningClock,
		Custody: func() time.Time {
			if ring := mgr.Keyring(); ring != nil {
				return ring.CurrentTime()
			}
			return time.Now()
		},
	}, AskPeers: mgr.AskPeers, Ready: func() bool { return mgr.Keyring() != nil }, Shadow: batch.ShadowFactsObserver(&sealedShadowFacts)})
	if err != nil {
		return err
	}
	// In shadow the service keeps the facts, and this boot reports them; at
	// off it keeps none, and nothing starts.
	if facts := service.ShadowFacts(); facts != nil {
		startSealedShadowReports(ctx, service, mgr, facts)
	}
	return nil
}
