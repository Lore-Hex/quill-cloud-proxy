package privatemode

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func TestSealedProxyRoute(t *testing.T) {
	for _, checked := range []bool{false, true} {
		ctx := t.Context()
		if checked {
			ctx = sendcheck.With(ctx, func() error { return nil })
		}
		calls := 0
		sentinel := errors.New("offline dial")
		tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			calls++
			return nil, sentinel
		}}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, BaseURL+"/chat/completions", nil)
		_, err := (restrictedTransport{base: tr}).RoundTrip(req)
		if checked {
			if calls != 0 || !errors.Is(err, sendcheck.ErrHelperUnavailable) {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
		} else if calls != 1 || !errors.Is(err, sentinel) {
			t.Fatalf("legacy calls=%d err=%v", calls, err)
		}
	}
}
