//go:build !cloud_aws

package llm

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func TestImageFetchSendCheck(t *testing.T) {
	for _, mode := range []string{"before", "redirect", "format2"} {
		for _, status := range []int{307, 308} {
			t.Run(fmt.Sprintf("%s/%d", mode, status), func(t *testing.T) {
				client := safeImageHTTPClient()
				defer client.CloseIdleConnections()
				base := client.Transport
				if checked, ok := base.(sendcheck.Transport); ok {
					base = checked.Base
				}
				tr := base.(*http.Transport)
				if tr.DialContext == nil || client.CheckRedirect == nil {
					t.Fatal("image address or redirect policy missing")
				}
				var sends, dials atomic.Int32
				tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
					dials.Add(1)
					local, remote := net.Pipe()
					go func() {
						defer remote.Close()
						reader := bufio.NewReader(remote)
						for {
							req, err := http.ReadRequest(reader)
							if err != nil {
								return
							}
							_ = req.Body.Close()
							n := sends.Add(1)
							if n == 1 {
								_, _ = fmt.Fprintf(remote, "HTTP/1.1 %d Redirect\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n", status)
							} else {
								_, _ = io.WriteString(remote, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
							}
						}
					}()
					return local, nil
				}
				refused := errors.New("image permission ended")
				ctx := t.Context()
				if mode != "format2" {
					ctx = sendcheck.With(ctx, func() error {
						if mode == "before" || sends.Load() > 0 {
							return refused
						}
						return nil
					})
				}
				req, err := newImageFetchRequest(ctx, "http://example.invalid/image", true)
				if err != nil {
					t.Fatal(err)
				}
				response, err := client.Do(req)
				if response != nil {
					_ = response.Body.Close()
				}
				switch mode {
				case "before":
					if !errors.Is(err, refused) || sends.Load() != 0 || dials.Load() != 0 {
						t.Fatalf("sends=%d dials=%d err=%v", sends.Load(), dials.Load(), err)
					}
				case "redirect":
					if !errors.Is(err, refused) || sends.Load() != 1 {
						t.Fatalf("sends=%d err=%v", sends.Load(), err)
					}
				case "format2":
					if err != nil || sends.Load() != 2 {
						t.Fatalf("legacy sends=%d err=%v", sends.Load(), err)
					}
				}
			})
		}
	}
}
