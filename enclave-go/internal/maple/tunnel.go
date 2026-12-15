package maple

import (
	"context"
	"io"
	"net"
	"net/http"
	"time"
)

// Each parent port has a fixed destination. TLS stays inside the helper;
// the pinned Maple SDK chooses the production history URL and verifies PCRs.
func tunnelHandler(ctx context.Context, dial func(uint32) (net.Conn, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.URL.Host != r.Host || r.RequestURI != r.Host {
			http.Error(w, "destination denied", http.StatusForbidden)
			return
		}
		var port uint32
		switch r.Host {
		case "enclave.trymaple.ai:443":
			port = 8136
		case "raw.githubusercontent.com:443":
			port = 8146
		default:
			http.Error(w, "destination denied", http.StatusForbidden)
			return
		}
		if ctx.Err() != nil {
			http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
			return
		}
		upstream, err := dial(port)
		if err != nil {
			http.Error(w, "tunnel unavailable", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "tunnel unavailable", http.StatusBadGateway)
			return
		}
		conn, buffered, err := hijacker.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		deadline := time.Now().Add(10 * time.Minute)
		_ = conn.SetDeadline(deadline)
		_ = upstream.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { _ = conn.Close(); _ = upstream.Close() })
		defer stop()
		if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if buffered.Flush() != nil {
			return
		}
		done := make(chan struct{})
		go func() { _, _ = io.Copy(upstream, buffered); _ = upstream.Close(); close(done) }()
		_, _ = io.Copy(conn, upstream)
		_ = conn.Close()
		<-done
	})
}
