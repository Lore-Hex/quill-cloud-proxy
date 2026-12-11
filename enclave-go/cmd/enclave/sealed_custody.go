package main

import (
	"fmt"
	"io"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

// sealedCustodyManager holds the running key custody manager, or nil when
// custody is off or unavailable. main sets it once before the listener is
// created and nothing writes it while the gateway serves, so serveSealingKey
// reads it plainly. Proof requests additionally use bounded local signing.
var sealedCustodyManager *manager.Manager

// Startup writes this before the listener exists, just like the manager pointer.
var sealedCustodyStartError string

const (
	sealingKeyStateHeader = "X-TR-Sealing-Key-State"
	sealingKeyErrorHeader = "X-TR-Sealing-Key-Error"
)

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
		return sealingKeyUnavailable(conn, "no_manager", sealedCustodyStartError)
	}
	body, ok := mgr.SealingKey()
	if !ok || len(body) == 0 {
		state, lastError := mgr.Status()
		if state == "ready" {
			// Publication raced the first load. Serve it if it is still
			// there; a withdrawal in between leaves no document to serve.
			body, ok = mgr.SealingKey()
			state = "no_document"
		}
		if !ok || len(body) == 0 {
			return sealingKeyUnavailable(conn, state, lastError)
		}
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

func sealingKeyUnavailable(conn io.Writer, state, lastError string) bool {
	headers := map[string]string{
		"Retry-After":          "30",
		"Cache-Control":        "no-store",
		publicCORSOriginHeader: "*",
	}
	for name, value := range map[string]string{
		sealingKeyStateHeader: state,
		sealingKeyErrorHeader: lastError,
	} {
		if validSealingKeyStatus(value) {
			headers[name] = value
		}
	}
	disableResponseReuse(conn)
	writeErrorWithSourceHeaders(conn, 503, "sealing key not ready", "router", headers)
	return false
}

// validSealingKeyStatus accepts exactly [a-z_]{1,48}, without regexp init work.
func validSealingKeyStatus(value string) bool {
	if len(value) < 1 || len(value) > 48 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if (value[i] < 'a' || value[i] > 'z') && value[i] != '_' {
			return false
		}
	}
	return true
}
