package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/attestation"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/enclavetls"
)

func TestAttestationResponseBudgetAnswersBeforeA20SecondClientTimeout(t *testing.T) {
	// Queue wait plus the caller's own mint must fit one budget that leaves a
	// 20 s client (the synthetic attestation probe) time to read the answer.
	if attestationResponseBudget <= 15*time.Second || attestationResponseBudget >= 20*time.Second {
		t.Fatalf("response budget %s must exceed the 15 s queue wait and stay under 20 s", attestationResponseBudget)
	}
	old := getAttestation
	defer func() { getAttestation = old }()
	getAttestation = func(got context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		deadline, ok := got.Deadline()
		if !ok {
			t.Fatal("issuer call has no deadline")
		}
		if left := time.Until(deadline); left > attestationResponseBudget || left < attestationResponseBudget-5*time.Second {
			t.Fatalf("issuer deadline %s away; want about %s", left, attestationResponseBudget)
		}
		return []byte("doc"), nil
	}
	var response bytes.Buffer
	if !serveAttestationContext(t.Context(), &response, []byte("leaf"), nil, []byte("nonce"), nil) {
		t.Fatalf("response: %s", response.String())
	}
}

func TestAttestationBudgetExpiryIsTheRetryable503(t *testing.T) {
	onTestClock(testAttestationBudgetExpiryIsTheRetryable503)(t)
}

func testAttestationBudgetExpiryIsTheRetryable503(t *testing.T) {
	old, oldBudget := getAttestation, attestationResponseBudget
	defer func() { getAttestation, attestationResponseBudget = old, oldBudget }()
	attestationResponseBudget = 20 * time.Millisecond
	getAttestation = func(got context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		// A launcher stuck behind a slow mint: the queue gives up when the
		// caller's deadline passes, as attestation.tokenQueue does.
		select {
		case <-got.Done():
			return nil, errors.Join(attestation.ErrIssuerUnavailable, got.Err())
		case <-time.After(hang):
			return nil, errors.New("no response budget reached the issuer call")
		}
	}
	var response bytes.Buffer
	started := time.Now()
	if serveAttestationContext(t.Context(), &response, []byte("leaf"), nil, []byte("nonce"), nil) {
		t.Fatal("expired budget accepted")
	}
	if !strings.HasPrefix(response.String(), "HTTP/1.1 503") {
		t.Fatalf("response: %s", response.String())
	}
	if elapsed := time.Since(started); elapsed != attestationResponseBudget {
		t.Fatalf("answered after %s, want the budget of %s", elapsed, attestationResponseBudget)
	}
}

func TestAttestationIssuerUnavailableIsRetryableAndRedacted(t *testing.T) {
	old := getAttestation
	defer func() { getAttestation = old }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	getAttestation = func(got context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		// The handler adds its response budget on top of the request context;
		// the parent's cancellation must still reach the issuer.
		if !errors.Is(got.Err(), context.Canceled) {
			t.Fatal("request context not forwarded")
		}
		return nil, fmt.Errorf("%w: private issuer evidence", attestation.ErrIssuerUnavailable)
	}
	var response bytes.Buffer
	if serveAttestationContext(ctx, &response, []byte("leaf"), nil, []byte("nonce"), nil) {
		t.Fatal("issuer failure accepted")
	}
	if !strings.HasPrefix(response.String(), "HTTP/1.1 503") {
		t.Fatalf("response: %s", response.String())
	}
	if strings.Contains(response.String(), "private issuer evidence") {
		t.Fatal("issuer detail exposed")
	}
}

// The health port's readiness answer turns on only when an attestation was
// actually served over TLS: not for a connection without a certificate, not
// for an issuer that failed, and only for a document that was minted.
func TestOnlyAServedAttestationMakesTheGatewayReady(t *testing.T) {
	old, oldIssuer := attestationServed.Load(), getAttestation
	defer func() { attestationServed.Store(old); getAttestation = oldIssuer }()
	attestationServed.Store(false)
	failures := []func(context.Context, []byte, []byte, []byte, []byte, []byte) ([]byte, error){
		func(context.Context, []byte, []byte, []byte, []byte, []byte) ([]byte, error) {
			return nil, attestation.ErrIssuerUnavailable
		},
		func(context.Context, []byte, []byte, []byte, []byte, []byte) ([]byte, error) {
			return nil, errors.New("launcher refused")
		},
	}
	for _, issuer := range failures {
		getAttestation = issuer
		var response bytes.Buffer
		if serveAttestationContext(t.Context(), &response, []byte("leaf"), nil, []byte("nonce"), nil) {
			t.Fatal("a failed issuer served a document")
		}
		if attestationServed.Load() {
			t.Fatalf("a failed attestation made the gateway ready: %s", response.String())
		}
	}
	getAttestation = func(context.Context, []byte, []byte, []byte, []byte, []byte) ([]byte, error) {
		return []byte("doc"), nil
	}
	var untls bytes.Buffer
	if serveAttestationContext(t.Context(), &untls, nil, nil, []byte("nonce"), nil) || attestationServed.Load() {
		t.Fatal("a connection without a certificate made the gateway ready")
	}
	// A TLS leaf without the RFC 9266 exporter answers 503 before any
	// document is minted (the G6 fail-closed branch of the /attestation
	// route), with an exporter that cannot be read and with an empty one.
	request := "GET /attestation HTTP/1.1\r\nHost: test\r\n\r\n"
	unreadable := &attestationTLS12Conn{scriptedConn: newScriptedConn(request, []byte("leaf"))}
	empty := &attestationExporterConn{scriptedConn: newScriptedConn(request, []byte("leaf"))}
	for _, c := range []struct {
		name   string
		conn   net.Conn
		writes *bytes.Buffer
	}{
		{"exporter error", unreadable, &unreadable.writes},
		{"empty exporter", empty, &empty.writes},
	} {
		serveOne(context.Background(), c.conn, nil, nil, nil, []byte("devices"), nil, nil)
		if !strings.Contains(c.writes.String(), "attestation: exporter channel binding unavailable") {
			t.Fatalf("%s: response: %s", c.name, c.writes.String())
		}
		if attestationServed.Load() {
			t.Fatalf("%s: a TLS leaf without an exporter made the gateway ready", c.name)
		}
	}
	var response bytes.Buffer
	if !serveAttestationContext(t.Context(), &response, []byte("leaf"), nil, []byte("nonce"), nil) {
		t.Fatalf("response: %s", response.String())
	}
	if !attestationServed.Load() {
		t.Fatal("a served attestation did not make the gateway ready")
	}
	// And through the route itself, with the exporter bound.
	attestationServed.Store(false)
	bound := &attestationExporterConn{
		scriptedConn: newScriptedConn(request, []byte("leaf")),
		exporter:     bytes.Repeat([]byte{0x42}, enclavetls.ExporterLength),
	}
	serveOne(context.Background(), bound, nil, nil, nil, []byte("devices"), nil, nil)
	if !strings.HasPrefix(bound.writes.String(), "HTTP/1.1 200") || !attestationServed.Load() {
		t.Fatalf("a bound attestation through the route did not make the gateway ready: %s", bound.writes.String())
	}
}
