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

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestHTTP2InternalRetry(t *testing.T) {
	for _, checked := range []bool{false, true} {
		t.Run(fmt.Sprint(checked), func(t *testing.T) {
			var ended atomic.Bool
			var sends atomic.Int32
			stopped := errors.New("clearance ended")
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(true)
			tr := &http.Transport{Protocols: protocols, DialContext: func(context.Context, string, string) (net.Conn, error) {
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					reader := bufio.NewReader(server)
					preface := make([]byte, len(http2.ClientPreface))
					if _, err := io.ReadFull(reader, preface); err != nil {
						return
					}
					framer := http2.NewFramer(server, reader)
					// The client's initial settings are written before it starts reading.
					if _, err := framer.ReadFrame(); err != nil {
						return
					}
					if err := framer.WriteSettings(); err != nil {
						return
					}

					replies := make(chan uint32, 8)
					defer close(replies)
					go func() {
						for stream := range replies {
							if sends.Add(1) == 1 {
								ended.Store(true)
								if err := framer.WriteRSTStream(stream, http2.ErrCodeRefusedStream); err != nil {
									return
								}
							} else {
								var block strings.Builder
								encoder := hpack.NewEncoder(&block)
								_ = encoder.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
								if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: stream, BlockFragment: []byte(block.String()), EndHeaders: true, EndStream: true}); err != nil {
									return
								}
							}
						}
					}()
					for {
						frame, err := framer.ReadFrame()
						if err != nil {
							return
						}
						if f, ok := frame.(*http2.HeadersFrame); ok {
							replies <- f.StreamID
						}
					}

				}()
				return client, nil
			}}
			defer tr.CloseIdleConnections()
			ctx := t.Context()
			if checked {
				ctx = With(ctx, func() error {
					if ended.Load() {
						return stopped
					}
					return nil
				})
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://example.invalid/", strings.NewReader("payload"))
			response, err := Do(&http.Client{Transport: tr}, req)
			if response != nil {
				_ = response.Body.Close()
			}
			if checked {
				if !errors.Is(err, stopped) || sends.Load() != 1 {
					t.Fatalf("sends=%d err=%v", sends.Load(), err)
				}
			} else if err != nil || sends.Load() != 2 {
				t.Fatalf("legacy sends=%d err=%v", sends.Load(), err)
			}
		})
	}
}
