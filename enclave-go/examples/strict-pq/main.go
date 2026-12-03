// By default this checks /health without credentials. -route sends JSON
// from stdin on the verified connection, with no ordinary TLS fallback.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
)

func main() {
	chat := flag.Bool("chat", false, "send a strict chat request from stdin")
	route := flag.String("route", "", "chat/completions, messages, responses, embeddings, or rerank")
	flag.Parse()
	if *chat && *route == "" {
		*route = "chat/completions"
	}
	if err := run(*route); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(route string) error {
	switch route {
	case "", "chat/completions", "messages", "responses", "embeddings", "rerank":
	default:
		return fmt.Errorf("unknown strict route")
	}
	const host = "api.trustedrouter.com"
	cfg := pqtransport.Restrict(&tls.Config{MinVersion: tls.VersionTLS13, ServerName: host, NextProtos: []string{pqtransport.Protocol}})
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", host+":443", cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	s := conn.ConnectionState()
	if !pqtransport.Accepted(s) || s.NegotiatedProtocol != pqtransport.Protocol {
		return fmt.Errorf("gateway did not negotiate strict PQ transport")
	}
	// Do not give an HTTP library an opportunity to reconnect on a different
	// socket. This example checks WebPKI; it is not a hardware attestation client.
	if err := conn.SetDeadline(time.Now().Add(3 * time.Minute)); err != nil {
		return err
	}
	method, path := "GET", "/health"
	var body []byte
	if route != "" {
		method, path = "POST", "/v1/pq/"+route
		const limit = 1 << 20
		body, err = io.ReadAll(io.LimitReader(os.Stdin, limit+1))
		if err != nil {
			return err
		}
		if len(body) > limit {
			return fmt.Errorf("example input exceeds 1 MiB")
		}
	}
	req, err := http.NewRequest(method, "https://"+host+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Close = true
	if route != "" {
		token := os.Getenv("TRUSTEDROUTER_API_KEY")
		if token == "" {
			return fmt.Errorf("TRUSTEDROUTER_API_KEY is required for inference")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
	}
	if err := req.Write(conn); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gateway returned HTTP %d", resp.StatusCode)
	}
	_, err = io.Copy(os.Stdout, resp.Body)
	return err
}
