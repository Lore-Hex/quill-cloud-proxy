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
func (k *unusedHeldKeyring) WrapDEK(format3.EpochID, []byte, []byte) ([]byte, error) {
	k.t.Fatal("configuration called WrapDEK")
	return nil, nil
}
func (k *unusedHeldKeyring) UnwrapDEK(format3.EpochID, []byte, []byte) ([]byte, error) {
	k.t.Fatal("configuration called UnwrapDEK")
	return nil, nil
}
func (k *unusedHeldKeyring) MAC(format3.EpochID, []byte) ([]byte, error) {
	k.t.Fatal("configuration called MAC")
	return nil, nil
}

func TestHeldStorageConfigurationOnlyKeepsKeyring(t *testing.T) {
	service := &Service{}
	if service.heldKeyring != nil {
		t.Fatal("new service has a held keyring")
	}
	keyring := &unusedHeldKeyring{t: t}
	service.ConfigureHeldKeyring(keyring)
	if service.heldKeyring != keyring {
		t.Fatal("service did not keep the supplied keyring")
	}
}
