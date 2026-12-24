package maple

import (
	"context"
	"errors"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// TestAdapterThatIsNotStarted: a check that refuses keeps the helper from being
// started at all. Otherwise a helper that cannot start is the same failure with
// a check as without one.
func TestAdapterThatIsNotStarted(t *testing.T) {
	for _, tc := range []struct {
		name     string
		check    func() error
		launches int
		want     error
	}{
		{"no check", nil, 1, ErrAdapterUnavailable},
		{"allowed", func() error { return nil }, 1, ErrAdapterUnavailable},
		{"refused", func() error { return errWorkerLostJob }, 0, errWorkerLostJob},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			if tc.check != nil {
				ctx = sendcheck.With(ctx, tc.check)
			}
			launches := 0
			status, body, err := start(ctx, "synthetic", "", testBody(), func(ctx context.Context, _ []byte, _ uint32) (process, error) {
				launches++
				if guarded := sendGuardOf(ctx) != nil; guarded != (tc.check != nil) {
					t.Errorf("the helper has a guard: %v", guarded)
				}
				return process{}, errors.New("no such process")
			})
			if status != 0 || body != nil || launches != tc.launches || !errors.Is(err, tc.want) || len(slots) != concurrency {
				t.Fatalf("start = %d, %v after %d launches, want %v after %d", status, err, launches, tc.want, tc.launches)
			}
		})
	}
}
