package maple

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

func TestTunnelRejectsEveryOtherDestination(t *testing.T) {
	for _, target := range []string{
		"evil.example:443", "enclave.trymaple.ai:80", "enclave.trymaple.ai.evil:443",
		"https://enclave.trymaple.ai:443/", "enclave.trymaple.ai:443?x=1",
		"raw.githubusercontent.com:80", "raw.githubusercontent.com.evil:443",
		"raw.githubusercontent.com:443/path", "raw.githubusercontent.com:443?x=1",
	} {
		r := httptest.NewRequest(http.MethodConnect, target, nil)
		w := httptest.NewRecorder()
		tunnelHandler(t.Context(), func(uint32) (net.Conn, error) { t.Fatal("forbidden dial"); return nil, nil }).ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("target=%s status=%d", target, w.Code)
		}
	}
	w := httptest.NewRecorder()
	tunnelHandler(t.Context(), func(uint32) (net.Conn, error) { t.Fatal("plain HTTP dial"); return nil, nil }).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://enclave.trymaple.ai:443/", nil))
	if w.Code != http.StatusForbidden {
		t.Fatal(w.Code)
	}
}

func TestTunnelRelaysOpaqueBytesAndCancels(t *testing.T) {
	for host, port := range map[string]uint32{"enclave.trymaple.ai:443": 8136, "raw.githubusercontent.com:443": 8146} {
		t.Run(host, func(t *testing.T) { testTunnel(t, host, port) })
	}
}

func testTunnel(t *testing.T, host string, want uint32) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	upstream, peer := net.Pipe()
	defer peer.Close()
	server := httptest.NewServer(tunnelHandler(ctx, func(port uint32) (net.Conn, error) {
		if port != want {
			t.Errorf("dial port %d, want %d", port, want)
		}
		return upstream, nil
	}))
	defer server.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "CONNECT "+host+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("response=%v err=%v", response, err)
	}
	done := make(chan error, 1)
	go func() { _, err := io.WriteString(conn, "opaque-tls"); done <- err }()
	buf := make([]byte, len("opaque-tls"))
	if _, err := io.ReadFull(peer, buf); err != nil || string(buf) != "opaque-tls" {
		t.Fatalf("got=%q err=%v", buf, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := reader.ReadByte(); err == nil {
		t.Fatal("cancelled tunnel remained open")
	}
}

// The tunnel copies and asks in goroutines of its own: a defect there ends the one
// connection, on both sides.
func TestATunnelThatPanicsEndsItsConnectionOnly(t *testing.T) {
	for _, side := range []string{"to the front", "to the helper"} {
		t.Run(side, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				helper, conn := net.Pipe()
				upstream, front := net.Pipe()
				ended := make(chan struct{})
				go func() {
					defer close(ended)
					defer panicguard.Catch("handler", "", nil)
					if side == "to the front" {
						splice(conn, conn, upstream, panickingWriter{})
					} else {
						splice(panickingConn{conn}, conn, upstream, upstream)
					}
				}()
				if side == "to the front" {
					_, _ = helper.Write([]byte("a piece"))
				} else {
					_, _ = front.Write([]byte("a piece"))
				}
				<-ended
				for name, end := range map[string]net.Conn{"helper": helper, "front": front} {
					if _, err := end.Read(make([]byte, 1)); err != io.EOF {
						t.Errorf("the %s's connection: %v, want it closed", name, err)
					}
				}
			})
		})
	}
	w := httptest.NewRecorder()
	tunnelHandler(t.Context(), func(uint32) (net.Conn, error) { panic("private-content") }).ServeHTTP(w, httptest.NewRequest(http.MethodConnect, mapleFront, nil))
	if w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "private-content") {
		t.Fatalf("status=%d body=%q, want no tunnel", w.Code, w.Body)
	}
}

type panickingWriter struct{}

func (panickingWriter) Write([]byte) (int, error) { panic("private-content") }

type panickingConn struct{ net.Conn }

func (panickingConn) Write([]byte) (int, error) { panic("private-content") }
