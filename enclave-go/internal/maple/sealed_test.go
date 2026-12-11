package maple

import (
	"context"
	"errors"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func TestSealedHelperRoute(t *testing.T) {
	for _, checked := range []bool{false, true} {
		ctx := t.Context()
		if checked {
			ctx = sendcheck.With(ctx, func() error { return nil })
		}
		launches := 0
		_, _, err := start(ctx, "synthetic", "", testBody(), func(context.Context, []byte, uint32) (process, error) {
			launches++
			return process{}, ErrAdapterUnavailable
		})
		if checked {
			if launches != 0 || !errors.Is(err, sendcheck.ErrHelperUnavailable) {
				t.Fatalf("launches=%d err=%v", launches, err)
			}
		} else if launches != 1 || !errors.Is(err, ErrAdapterUnavailable) {
			t.Fatalf("legacy launches=%d err=%v", launches, err)
		}
	}
}
