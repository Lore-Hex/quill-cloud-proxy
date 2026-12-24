package maple

import (
	"context"
	"io"
	"net"
	"net/http"
	"time"
)

const mapleFront = "enclave.trymaple.ai:443"

// Each parent port has a fixed destination. TLS stays inside the helper;
// the pinned Maple SDK chooses the production history URL and verifies PCRs.
// tools/test_vsock_port_map.py reads the names and ports in this form.
var tunnelPorts = map[string]uint32{
	"enclave.trymaple.ai:443":       8136,
	"raw.githubusercontent.com:443": 8146,
}

// startTunnel serves the tunnel on a loopback address of its own. It returns
// the setting that has the helper use it, and stop, which closes the address.
// The connections made through it end with ctx.
func startTunnel(ctx context.Context, dial func(uint32) (net.Conn, error)) (setting string, stop func(), err error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 4096, Handler: tunnelHandler(ctx, dial)}
	go func() { _ = server.Serve(listener) }()
	return "HTTPS_PROXY=http://" + listener.Addr().String(), func() { _ = server.Close() }, nil
}

// tunnelHandler lets the helper connect to the fixed destinations. If ctx has a
// guard, it is asked for each connection and before each piece sent.
func tunnelHandler(ctx context.Context, dial func(uint32) (net.Conn, error)) http.Handler {
	guard := sendGuardOf(ctx)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		port, allowed := tunnelPorts[r.Host]
		if !allowed || r.Method != http.MethodConnect || r.URL.Host != r.Host || r.RequestURI != r.Host {
			http.Error(w, "destination denied", http.StatusForbidden)
			return
		}
		if ctx.Err() != nil || guard.mayConnect() != nil {
			http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
			return
		}
		upstream, err := dial(port)
		if err != nil {
			http.Error(w, "tunnel unavailable", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		if guard.mayConnect() != nil {
			http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
			return
		}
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
		out := guard.guarded(upstream, r.Host == mapleFront)
		go func() { _, _ = io.Copy(out, buffered); _ = upstream.Close(); close(done) }()
		_, _ = io.Copy(conn, upstream)
		_ = conn.Close()
		<-done
	})
}
