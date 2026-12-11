package llm

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func TestProviderSendCheckAtConnection(t *testing.T) {
	for _, pinned := range []bool{false, true} {
		for _, checked := range []bool{false, true} {
			allowed, sends := true, 0
			refused := errors.New("permission ended during preparation")
			ctx := t.Context()
			if checked {
				ctx = sendcheck.With(ctx, func() error {
					if !allowed {
						return refused
					}
					return nil
				})
			}
			base := byokRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				allowed = false
				local, remote := net.Pipe()
				defer local.Close()
				defer remote.Close()
				if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.GotConn != nil {
					trace.GotConn(httptrace.GotConnInfo{Conn: local})
				}
				if req.Context().Err() != nil {
					return nil, req.Context().Err()
				}
				sends++
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
			})
			var tr http.RoundTripper = &providerEgressTransport{base: base}
			if pinned {
				tr = &pinnedProviderEgressTransport{base: base, host: "api.openai.com"}
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.openai.com/v1/chat/completions", strings.NewReader("payload"))
			response, err := tr.RoundTrip(req)
			if response != nil {
				_ = response.Body.Close()
			}
			if checked {
				if sends != 0 || !errors.Is(err, refused) {
					t.Fatalf("pinned=%t sends=%d err=%v", pinned, sends, err)
				}
			} else if sends != 1 || err != nil {
				t.Fatalf("legacy pinned=%t sends=%d err=%v", pinned, sends, err)
			}
		}
	}
}
