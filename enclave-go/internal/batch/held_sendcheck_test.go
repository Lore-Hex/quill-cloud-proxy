package batch

import (
	"errors"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func TestSendCheckMarkerDuringPermissionWait(t *testing.T) {
	for _, tc := range []struct {
		name   string
		marked bool
		ends   bool
		want   error
	}{
		{"clear", false, false, nil},
		{"marker", true, false, errHeldNotClear},
		{"marker and permission ended", true, true, errHeldKeyUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			clearance := f.service.looks.clearance(heldTestID)
			if err := clearance.look(t.Context()); err != nil {
				t.Fatal(err)
			}
			p := f.service.storage.protector
			ctx := storageContext(t.Context(), &storageOperation{
				job: &heldJob{epoch: heldTestEpoch, batchID: heldTestID}, protector: p, clear: clearance,
			})
			keys := p.keys.(*permittedKeys)
			holding := make(chan struct{})
			keys.keyring = &lockingKeyring{
				HeldKeyring: keys.keyring, permissions: keys.permissions,
				asks: func(string) bool { return true }, nth: 1, holding: holding,
			}
			result := make(chan error, 1)
			go func() { result <- sendcheck.Check(ctx) }()
			select {
			case <-holding:
			case err := <-result:
				t.Fatalf("check returned %v without waiting for permission", err)
			}
			if tc.marked {
				f.service.looks.remember(heldTestID, heldMarkerLook{state: markerMarked})
			}
			if tc.ends {
				f.clocks.advance(heldPermissionFor)
			}
			keys.permissions.mu.Unlock()
			if err := <-result; !errors.Is(err, tc.want) {
				t.Errorf("waiting check = %v, want %v", err, tc.want)
			}
			if err := sendcheck.Check(ctx); !errors.Is(err, tc.want) {
				t.Errorf("next check = %v, want %v", err, tc.want)
			}
		})
	}
}
