package main

import (
	"fmt"
	"io"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

// sealedCustodyManager holds the running key custody manager, or nil when
// custody is off or unavailable. main sets it once before the listener is
// created and nothing writes it while the gateway serves, so serveSealingKey
// reads it plainly and Manager.SealingKey performs the single atomic load on
// the request path.
var sealedCustodyManager *manager.Manager

// isSealingKeyRoute reports whether method and routePath match the anonymous
// GET /sealing-key route under mode. Only the exact value "dark" matches;
// "off" and any other value return false.
func isSealingKeyRoute(mode, method, routePath string) bool {
	return mode == "dark" && method == "GET" && routePath == "/sealing-key"
}

// maybeServeSealingKey handles GET /sealing-key when mode is "dark".
// Under any other mode or when the request does not match, it writes nothing
// and returns handled=false so the request continues down the route chain
// identically to an unknown path.
func maybeServeSealingKey(
	mode string,
	conn io.Writer,
	method string,
	routePath string,
	allowKeepAlive bool,
	setKeepAlive func(bool),
) (handled bool, keepAlive bool) {
	if !isSealingKeyRoute(mode, method, routePath) {
		return false, false
	}
	if setKeepAlive != nil {
		setKeepAlive(allowKeepAlive)
	}
	if !serveSealingKey(conn) {
		return true, false
	}
	return true, allowKeepAlive
}

// serveSealingKey writes the current attested sealing-key envelope, or a 503
// with Retry-After: 30 when no manager is running or no attested answer exists
// yet. It follows serveReceiptKey for keep-alive handling and response framing
// and adds the public CORS origin header so browser clients can read it.
func serveSealingKey(conn io.Writer) bool {
	mgr := sealedCustodyManager
	if mgr == nil {
		disableResponseReuse(conn)
		writeErrorWithSourceHeaders(conn, 503, "sealing key not ready", "router", map[string]string{
			"Retry-After":          "30",
			publicCORSOriginHeader: "*",
		})
		return false
	}
	body, ok := mgr.SealingKey()
	if !ok || len(body) == 0 {
		disableResponseReuse(conn)
		writeErrorWithSourceHeaders(conn, 503, "sealing key not ready", "router", map[string]string{
			"Retry-After":          "30",
			publicCORSOriginHeader: "*",
		})
		return false
	}
	if _, err := fmt.Fprintf(conn,
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: %s\r\n\r\n",
		len(body), responseConnection(conn)); err != nil {
		return false
	}
	if _, err := io.WriteString(conn, body); err != nil {
		return false
	}
	return true
}
