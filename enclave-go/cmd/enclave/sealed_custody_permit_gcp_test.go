//go:build cloud_gcp

package main

import (
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// The adapter hands the ends of the batch permission to the keyring, which
// judges them with its own lock held, right before it uses a key: an act
// whose permission has ended, on either clock or by its own word, uses no key,
// and the keyring's refusal is the batch package's "not held". The same acts
// with a lasting permission are made.
func TestHeldAdapterHandsThePermissionsEndsToTheKeyring(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHeldAdapterFixture(t)
		record := f.start(t)
		epoch := format3.EpochID(record.EpochID)
		key := f.mgr.Keyring().Public()[0].Keys[0]
		header, aad, plain := []byte("header"), []byte("0"), []byte("sealed request")
		enc, ciphertext := sealToTestKey(t, hpke.DHKEM(ecdh.X25519()), key.PublicKey, header, aad, plain)
		dek := make([]byte, format3.DEKSize)
		wrapped, err := f.keys.WrapDEK(epoch, heldAdapterLasting, dek, []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		open, err := f.keys.OpenCreate(epoch, heldAdapterLasting, key.KeyID, enc, header)
		if err != nil {
			t.Fatal(err)
		}
		acts := func(until batch.HeldUntil) map[string]func() error {
			return map[string]func() error{
				"WrapDEK": func() error {
					_, err := f.keys.WrapDEK(epoch, until, dek, []byte("aad"))
					return err
				},
				"UnwrapDEK": func() error {
					_, err := f.keys.UnwrapDEK(epoch, until, wrapped, []byte("aad"))
					return err
				},
				"MAC": func() error {
					_, err := f.keys.MAC(epoch, until, []byte("message"))
					return err
				},
				"ResultSigningPublicKey": func() error {
					_, err := f.keys.ResultSigningPublicKey(epoch, until)
					return err
				},
				"Sign": func() error {
					_, err := f.keys.Sign(epoch, until, []byte("message"))
					return err
				},
				"OpenCreate": func() error {
					_, err := f.keys.OpenCreate(epoch, until, key.KeyID, enc, header)
					return err
				},
				"open": func() error {
					_, err := open(until, aad, ciphertext)
					return err
				},
			}
		}
		ended := map[string]batch.HeldUntil{
			"on the running clock": {Clocks: heldAdapterLasting.Clocks, Custody: heldAdapterLasting.Custody, Running: 0},
			"on the custody clock": {Clocks: heldAdapterLasting.Clocks, Custody: time.Unix(record.CreatedAt, 0), Running: heldAdapterLasting.Running},
			"by its own word": {
				Clocks: heldAdapterLasting.Clocks, Custody: heldAdapterLasting.Custody, Running: heldAdapterLasting.Running,
				Stands: func() bool { return false },
			},
			"without a running clock": {
				Clocks:  batch.HeldClocks{Custody: heldAdapterLasting.Clocks.Custody},
				Custody: heldAdapterLasting.Custody, Running: heldAdapterLasting.Running,
			},
			"without a custody clock": {
				Clocks:  batch.HeldClocks{Running: heldAdapterLasting.Clocks.Running},
				Custody: heldAdapterLasting.Custody, Running: heldAdapterLasting.Running,
			},
		}
		for how, until := range ended {
			for act, do := range acts(until) {
				if err := do(); !errors.Is(err, batch.ErrHeldEpochNotHeld) {
					t.Errorf("%s with the permission ended %s: %v, want ErrHeldEpochNotHeld", act, how, err)
				}
			}
		}
		for act, do := range acts(heldAdapterLasting) {
			if err := do(); err != nil {
				t.Errorf("%s with the permission lasting: %v", act, err)
			}
		}
	})
}
