package sendcheck

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRedirectAttempts(t *testing.T) {
	for _, status := range []int{307, 308} {
		for _, stop := range []string{"permission", "clearance", "format2"} {
			t.Run(fmt.Sprintf("%d/%s", status, stop), func(t *testing.T) {
				calls, checks := 0, 0
				ended := errors.New("send ended")
				ctx := t.Context()
				if stop != "format2" {
					ctx = With(ctx, func() error {
						checks++
						if calls > 0 {
							return ended
						}
						return nil
					})
				}
				client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
					calls++
					body, err := io.ReadAll(r.Body)
					if err != nil || string(body) != "payload" || r.Method != http.MethodPost {
						t.Fatal("POST replay changed")
					}
					code := status
					if calls > 1 {
						code = 200
					}
					return &http.Response{StatusCode: code, Header: http.Header{"Location": {"/next"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
				})}
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.invalid/start", strings.NewReader("payload"))
				response, err := Do(client, req)
				if response != nil {
					_ = response.Body.Close()
				}
				if stop == "format2" {
					if err != nil || calls != 2 || checks != 0 {
						t.Fatalf("legacy calls=%d checks=%d err=%v", calls, checks, err)
					}
				} else if !errors.Is(err, ended) || calls != 1 || checks != 2 {
					t.Fatalf("calls=%d checks=%d err=%v", calls, checks, err)
				}
			})
		}
	}
}

// Exercise the real HTTP/1 retry loop on a reused connection without a listener.
func TestTransportInternalRetry(t *testing.T) {
	for _, checked := range []bool{false, true} {
		t.Run(fmt.Sprint(checked), func(t *testing.T) {
			var ended atomic.Bool
			var sends, dials atomic.Int32
			stopped := errors.New("permission ended")
			tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
				client, server := net.Pipe()
				d := dials.Add(1)
				go func() {
					defer server.Close()
					reader := bufio.NewReader(server)
					for {
						req, err := http.ReadRequest(reader)
						if err != nil {
							return
						}
						_ = req.Body.Close()
						n := sends.Add(1)
						if d == 1 && n == 2 {
							ended.Store(true)
							return
						}
						_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
					}
				}()
				return client, nil
			}}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: NewTransport(tr)}
			ctx := t.Context()
			if checked {
				ctx = With(ctx, func() error {
					if ended.Load() {
						return stopped
					}
					return nil
				})
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.invalid/", nil)
			response, err := Do(client, req)
			if err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
			response, err = Do(client, req)
			if response != nil {
				_ = response.Body.Close()
			}
			if checked {
				if !errors.Is(err, stopped) || sends.Load() != 2 {
					t.Fatalf("sends=%d err=%v", sends.Load(), err)
				}
			} else if err != nil || sends.Load() != 3 {
				t.Fatalf("legacy sends=%d err=%v", sends.Load(), err)
			}
			if dials.Load() != 2 {
				t.Fatalf("dials=%d", dials.Load())
			}
		})
	}
}

func TestCheckedClientKeepsRedirectPolicyAndPool(t *testing.T) {
	calls, redirects := 0, 0
	tr := transportFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"/next"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { redirects++; return http.ErrUseLastResponse }}
	ctx := With(t.Context(), func() error { return nil })
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.invalid/start", strings.NewReader("payload"))
	response, err := Do(client, req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != 307 || calls != 1 || redirects != 1 {
		t.Fatal("redirect policy changed")
	}
	if _, ok := client.Transport.(transportFunc); !ok {
		t.Fatal("original transport replaced")
	}
}
