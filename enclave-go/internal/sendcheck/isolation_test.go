package sendcheck

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Keep an unchecked HTTP/2 response open while a checked request waits in dial.
// The checked request must acquire its own HTTP/1 connection and recheck there.
func TestMixedFormatsIsolateRefusal(t *testing.T) {
	for _, name := range []string{"response_pending", "headers_pending", "refusal_on_acquire"} {
		queuedHeaders := name == "headers_pending"
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var ended atomic.Bool
			var dials, sends, checks atomic.Int32
			refused := errors.New("clearance ended")
			firstHeaders := make(chan struct{})
			resume := make(chan struct{})
			checkedDial := make(chan struct{})
			acquired := make(chan struct{}, 1)
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(true)
			tr := &http.Transport{Protocols: protocols, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				client, server := net.Pipe()
				if dials.Add(1) == 1 {
					go func() {
						defer server.Close()
						reader := bufio.NewReader(server)
						preface := make([]byte, len(http2.ClientPreface))
						if _, err := io.ReadFull(reader, preface); err != nil {
							return
						}
						framer := http2.NewFramer(server, reader)
						if _, err := framer.ReadFrame(); err != nil {
							return
						}
						replies := make(chan uint32, 8)
						defer close(replies)
						go func() {
							if err := framer.WriteSettings(); err != nil {
								return
							}
							for stream := range replies {
								var block strings.Builder
								encoder := hpack.NewEncoder(&block)
								_ = encoder.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
								_ = encoder.WriteField(hpack.HeaderField{Name: "content-length", Value: "2"})
								if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: stream, BlockFragment: []byte(block.String()), EndHeaders: true}); err != nil {
									return
								}
								select {
								case <-resume:
								case <-ctx.Done():
									return
								}
								if err := framer.WriteData(stream, true, []byte("ok")); err != nil {
									return
								}
							}
						}()
						for {
							frame, err := framer.ReadFrame()
							if err != nil {
								return
							}
							if h, ok := frame.(*http2.HeadersFrame); ok {
								if sends.Add(1) == 1 {
									close(firstHeaders)
									if queuedHeaders {
										select {
										case <-resume:
										case <-ctx.Done():
											return
										}
									}
								}
								replies <- h.StreamID
							}
						}
					}()
				} else {
					close(checkedDial)
					select {
					case <-resume:
					case <-ctx.Done():
						_ = client.Close()
						_ = server.Close()
						return nil, ctx.Err()
					}
					go func() {
						defer server.Close()
						if req, err := http.ReadRequest(bufio.NewReader(server)); err == nil {
							sends.Add(1)
							_ = req.Body.Close()
							_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
						}
					}()
				}
				return client, nil
			}}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr}
			legacyDone := make(chan error, 1)
			go func() {
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.invalid/legacy", nil)
				if queuedHeaders {
					req.Header.Set("X-Large", strings.Repeat("abcdefgh", 32000))
				}
				resp, err := Do(client, req)
				if err == nil {
					var body []byte
					body, err = io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if err == nil && (string(body) != "ok" || resp.ProtoMajor != 2) {
						err = errors.New("legacy response changed")
					}
				}
				legacyDone <- err
			}()
			select {
			case <-firstHeaders:
			case <-ctx.Done():
				t.Fatal("first request did not start")
			}
			checkedCtx := With(ctx, func() error {
				if (checks.Add(1) > 1 && name == "refusal_on_acquire") || ended.Load() {
					return refused
				}
				return nil
			})
			checkedCtx = httptrace.WithClientTrace(checkedCtx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
				select {
				case acquired <- struct{}{}:
				default:
				}
			}})
			done := make(chan error, 1)
			go func() {
				req, _ := http.NewRequestWithContext(checkedCtx, http.MethodGet, "http://example.invalid/checked", nil)
				resp, err := Do(client, req)
				if resp != nil {
					_ = resp.Body.Close()
				}
				done <- err
			}()
			// With the former shared transport the checked request acquires the HTTP/2
			// connection; with isolation it waits for its own dial to complete.
			select {
			case <-checkedDial:
			case <-acquired:
			case <-ctx.Done():
				t.Fatal("checked request did not start")
			}
			ended.Store(true)
			close(resume)
			if err := <-done; !errors.Is(err, refused) {
				t.Errorf("checked result: %v", err)
			}
			if err := <-legacyDone; err != nil {
				t.Errorf("unchecked response: %v", err)
			}
			if dials.Load() != 2 || sends.Load() != 1 {
				t.Fatalf("dials=%d sends=%d", dials.Load(), sends.Load())
			}
		})
	}
}

func TestCheckedRetryAfterDialWait(t *testing.T) {
	var attempts atomic.Int32
	var ended atomic.Bool
	refused := errors.New("permission ended")
	failed := errors.New("connection unavailable")
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		attempts.Add(1)
		ended.Store(true)
		return nil, failed
	}}
	ctx := With(t.Context(), func() error {
		if ended.Load() {
			return refused
		}
		return nil
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.invalid/", nil)
	client := &http.Client{Transport: tr}
	if _, err := Do(client, req); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if _, err := Do(client, req); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if attempts.Load() != 1 {
		t.Fatal("retry dialed after expiry")
	}
}

func TestCheckFollowsConnectionHooks(t *testing.T) {
	var ended atomic.Bool
	var sends atomic.Int32
	refused := errors.New("permission ended in connection hook")
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		local, remote := net.Pipe()
		go func() {
			defer remote.Close()
			if req, err := http.ReadRequest(bufio.NewReader(remote)); err == nil {
				_ = req.Body.Close()
				sends.Add(1)
				_, _ = io.WriteString(remote, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
			}
		}()
		return local, nil
	}}
	ctx := With(t.Context(), func() error {
		if ended.Load() {
			return refused
		}
		return nil
	})
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { ended.Store(true) }})
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.invalid/", nil)
	response, err := Do(&http.Client{Transport: tr}, req)
	if response != nil {
		_ = response.Body.Close()
	}
	if !errors.Is(err, refused) || sends.Load() != 0 {
		t.Fatalf("sends=%d err=%v", sends.Load(), err)
	}
}
