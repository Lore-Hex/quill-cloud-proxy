package batch

import "testing"

func TestHeldStorageConfigurationOnlyKeepsKeyring(t *testing.T) {
	service := &Service{}
	if service.heldKeyring != nil {
		t.Fatal("new service has a held keyring")
	}
	f := newMarksFixture(heldTestEpoch)
	service.ConfigureHeldKeyring(f.keyring)
	if service.heldKeyring != f.keyring {
		t.Fatal("service did not keep the supplied keyring")
	}
	if has, wraps, unwraps, macs := f.keyring.counts(); has+wraps+unwraps+macs != 0 {
		t.Fatal("configuration used the keyring")
	}
	if len(f.permissions.ends) != 0 {
		t.Fatal("configuration granted a permission")
	}
}
