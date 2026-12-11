package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync/atomic"
)

const sealingProofLimit = 4

var sealingProofActive atomic.Int32

// maybeServeSealingProof bounds signing work without a waiting queue. Raw query
// syntax is deliberately exact: no escaped names, extra fields or duplicates.
func maybeServeSealingProof(mode string, conn io.Writer, method, routePath, target string, allowKeepAlive bool, setKeepAlive func(bool)) (bool, bool) {
	if mode != "dark" || method != "GET" || routePath != "/sealing-key/proof" {
		return false, false
	}
	if setKeepAlive != nil {
		setKeepAlive(allowKeepAlive)
	}
	_, query, found := strings.Cut(target, "?")
	nonce, ok := sealingProofNonce(query)
	if !found || !ok {
		disableResponseReuse(conn)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n")
		return true, false
	}
	mgr := sealedCustodyManager
	lastError := sealedCustodyStartError
	if mgr != nil {
		_, lastError = mgr.Status()
	}
	// A failed CAS also refuses immediately; no caller waits for a slot.
	active := sealingProofActive.Load()
	if active >= sealingProofLimit || !sealingProofActive.CompareAndSwap(active, active+1) {
		return true, sealingKeyUnavailable(conn, "proof_busy", lastError)
	}
	defer sealingProofActive.Add(-1)
	if mgr == nil {
		return true, sealingKeyUnavailable(conn, "no_manager", lastError)
	}
	body, state := buildSealingProof(mgr, nonce)
	if state != "" {
		return true, sealingKeyUnavailable(conn, state, lastError)
	}
	if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: %s\r\n\r\n", len(body), responseConnection(conn)); err != nil {
		return true, false
	}
	if _, err := conn.Write(body); err != nil {
		return true, false
	}
	return true, allowKeepAlive
}

func sealingProofNonce(query string) ([32]byte, bool) {
	var nonce [32]byte
	if len(query) != len("nonce=")+64 || !strings.HasPrefix(query, "nonce=") {
		return nonce, false
	}
	value := query[len("nonce="):]
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nonce, false
		}
	}
	_, err := hex.Decode(nonce[:], []byte(value))
	return nonce, err == nil
}

// isSealingProofTarget recognizes the path before the shared attestation nonce
// parser can return query details. It also covers URL-escaped path letters.
func isSealingProofTarget(target string) bool {
	path, _, _ := strings.Cut(target, "?")
	u, err := url.ParseRequestURI(path)
	return err == nil && u.Path == "/sealing-key/proof"
}
