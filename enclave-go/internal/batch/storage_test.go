package batch

import (
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

type unusedHeldKeyring struct{ t *testing.T }

func (k *unusedHeldKeyring) Held() []HeldEpoch {
	k.t.Fatal("configuration called Held")
	return nil
}
func (k *unusedHeldKeyring) Has(format3.EpochID) bool {
	k.t.Fatal("configuration called Has")
	return false
}
func (k *unusedHeldKeyring) WrapDEK(format3.EpochID, HeldUntil, []byte, []byte) ([]byte, error) {
	k.t.Fatal("configuration called WrapDEK")
	return nil, nil
}
func (k *unusedHeldKeyring) UnwrapDEK(format3.EpochID, HeldUntil, []byte, []byte) ([]byte, error) {
	k.t.Fatal("configuration called UnwrapDEK")
	return nil, nil
}
func (k *unusedHeldKeyring) MAC(format3.EpochID, HeldUntil, []byte) ([]byte, error) {
	k.t.Fatal("configuration called MAC")
	return nil, nil
}

type unusedSealedKeyring struct{ t *testing.T }

func (k *unusedSealedKeyring) EpochOfKey(string, string) (HeldEpoch, bool) {
	k.t.Fatal("configuration called EpochOfKey")
	return HeldEpoch{}, false
}
func (k *unusedSealedKeyring) OpenCreate(format3.EpochID, HeldUntil, string, []byte, []byte) (func(HeldUntil, []byte, []byte) ([]byte, error), error) {
	k.t.Fatal("configuration called OpenCreate")
	return nil, nil
}
func (k *unusedSealedKeyring) ResultSigningPublicKey(format3.EpochID, HeldUntil) ([]byte, error) {
	k.t.Fatal("configuration called ResultSigningPublicKey")
	return nil, nil
}
func (k *unusedSealedKeyring) Sign(format3.EpochID, HeldUntil, []byte) ([]byte, error) {
	k.t.Fatal("configuration called Sign")
	return nil, nil
}
func (k *unusedSealedKeyring) ResultSigningKey(format3.EpochID) ([]byte, error) {
	k.t.Fatal("configuration called ResultSigningKey")
	return nil, nil
}

func TestHeldStorageConfigurationDoesNoKeyOperations(t *testing.T) {
	service := &Service{store: newFakeTimedStore()}
	if service.heldKeyring != nil {
		t.Fatal("new service has a held keyring")
	}
	keyring := &unusedHeldKeyring{t: t}
	sealed := &unusedSealedKeyring{t: t}
	if err := service.ConfigureHeldStorage(HeldRuntime{Keys: keyring, Sealed: sealed, Clocks: newFakeClocks().clocks()}); err != nil {
		t.Fatal(err)
	}
	if service.heldKeyring != keyring {
		t.Fatal("service did not keep the supplied keyring")
	}
	if service.storage == nil || service.storage.sealed == nil || service.storage.sealed.keyring != sealed {
		t.Fatal("service did not keep the supplied sealed keyring")
	}
}
