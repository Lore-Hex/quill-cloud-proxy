package llm

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func TestProviderSendCheckAtConnection(t *testing.T) {
	for _, pinned := range []bool{false, true} {
		for _, checked := range []bool{false, true} {
			var ended atomic.Bool
			var sends atomic.Int32
			refused := errors.New("permission ended during preparation")
			ctx := t.Context()
			if checked {
				ctx = sendcheck.With(ctx, func() error {
					if ended.Load() {
						return refused
					}
					return nil
				})
			}
			base := &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				ended.Store(true)
				local, remote := net.Pipe()
				go func() {
					defer remote.Close()
					req, err := http.ReadRequest(bufio.NewReader(remote))
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, req.Body)
					_ = req.Body.Close()
					sends.Add(1)
					_, _ = io.WriteString(remote, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
				}()
				return local, nil
			}}
			defer base.CloseIdleConnections()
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
				if sends.Load() != 0 || !errors.Is(err, refused) {
					t.Fatalf("pinned=%t sends=%d err=%v", pinned, sends.Load(), err)
				}
			} else if err != nil || sends.Load() != 1 {
				t.Fatalf("legacy pinned=%t sends=%d err=%v", pinned, sends.Load(), err)
			}
		}
	}
}
