package maple

import (
	"context"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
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
		// net/http would log what a panic says. Once the helper has the connection, it
		// is closed, and this writes nothing.
		defer panicguard.Catch("maple_tunnel", "", func(error) { http.Error(w, "tunnel unavailable", http.StatusBadGateway) })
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
		stop := context.AfterFunc(ctx, func() {
			defer panicguard.Catch("maple_tunnel", "", nil)
			defer upstream.Close()
			_ = conn.Close()
		})
		defer stop()
		if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if buffered.Flush() != nil {
			return
		}
		splice(conn, buffered, upstream, guard.guarded(upstream, r.Host == mapleFront))
	})
}

// tunnelIdle is how long a connection may carry nothing. The shared helper's
// connection serves many requests, so it has no limit as a whole.
const tunnelIdle = 10 * time.Minute

// tunnelStuck is how long one piece may take to get out. A side that closed while
// a piece for the other was stuck shows only then.
const tunnelStuck = time.Minute

// splice copies what the helper sends (in) to out, which writes to upstream, and
// upstream's answers to conn, until one side ends or neither says anything.
func splice(conn net.Conn, in io.Reader, upstream net.Conn, out io.Writer) {
	alive := func() {
		deadline := time.Now().Add(tunnelIdle)
		_ = conn.SetReadDeadline(deadline)
		_ = upstream.SetReadDeadline(deadline)
	}
	alive()
	copyAll := func(side net.Conn, to io.Writer, from io.Reader) {
		// Both: the other copy may be waiting for either.
		defer upstream.Close()
		defer conn.Close()
		_, _ = io.Copy(pieceWriter{to, func() {
			alive()
			_ = side.SetWriteDeadline(time.Now().Add(tunnelStuck))
		}}, onlyReader{from})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer panicguard.Catch("maple_tunnel", "", nil)
		copyAll(upstream, out, in)
	}()
	copyAll(conn, conn, upstream)
	<-done
}

// pieceWriter notes each piece before it goes on.
type pieceWriter struct {
	io.Writer
	note func()
}

func (w pieceWriter) Write(piece []byte) (int, error) {
	w.note()
	return w.Writer.Write(piece)
}

// onlyReader keeps io.Copy from handing the copy to the reader or the kernel,
// which would write many pieces as one.
type onlyReader struct{ io.Reader }
