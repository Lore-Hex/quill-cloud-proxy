package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/attestation"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/enclavetls"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestReceiptKeyRouteServesStableEnvelope(t *testing.T) {
	resetReceiptTestState(t)
	signer, err := receipt.NewSigner()
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	receiptSigner = signer
	attestationDocument := []byte("header.payload.signature")
	if attestation.Kind == "aws-nitro-cose" {
		attestationDocument = []byte{0xd2, 0x84, 0x43, 0xa1, 0x01, 0x26}
	}
	switch attestation.Kind {
	case "gcp-cs-jwt", "aws-nitro-cose", "azure-maa-jwt":
	default:
		t.Fatalf("unexpected compiled attestation kind %q", attestation.Kind)
	}
	receiptAttestationCache.Store(newCachedReceiptAttestation(attestationDocument, attestation.Kind))

	request := func() (*http.Response, []byte) {
		t.Helper()
		conn := newScriptedConn("GET /receipt-key HTTP/1.1\r\nHost: test\r\n\r\n", nil)
		serveOne(context.Background(), conn, nil, nil, nil, []byte("devices"), nil, nil)
		return readRawHTTPResponse(t, conn.writes.Bytes())
	}
	resp, body := request()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if bytes.Contains(body, []byte{'\n'}) {
		t.Fatalf("envelope contains LF: %q", body)
	}

	var envelope receiptKeyEnvelope
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if envelope.JWK.KeyType != "OKP" || envelope.JWK.Curve != "Ed25519" {
		t.Fatalf("jwk = %#v", envelope.JWK)
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(envelope.JWK.X)
	if err != nil {
		t.Fatalf("decode jwk.x: %v", err)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		t.Fatalf("decoded jwk.x length = %d, want %d", len(publicKey), ed25519.PublicKeySize)
	}
	digest := sha256.Sum256(publicKey)
	if want := base64.RawURLEncoding.EncodeToString(digest[:]); envelope.KID != want {
		t.Fatalf("kid = %q, want SHA-256(jwk.x) %q", envelope.KID, want)
	}
	if envelope.KID != signer.Kid() {
		t.Fatalf("kid = %q, want signer kid %q", envelope.KID, signer.Kid())
	}
	wantAttestation := string(attestationDocument)
	if attestation.Kind == "aws-nitro-cose" {
		wantAttestation = base64.RawURLEncoding.EncodeToString(attestationDocument)
	}
	if envelope.Attestation != wantAttestation {
		t.Fatalf("att = %q, want %q", envelope.Attestation, wantAttestation)
	}
	if envelope.AttestationKind != attestation.Kind {
		t.Fatalf("att_kind = %q, want compiled kind %q", envelope.AttestationKind, attestation.Kind)
	}
	wantAttestationSHA256 := receiptAttestationDigest(attestationDocument)
	if envelope.AttestationSHA256 != wantAttestationSHA256 {
		t.Fatalf("att_sha256 = %q, want %q", envelope.AttestationSHA256, wantAttestationSHA256)
	}
	if len(envelope.AttestationHistory) != 0 {
		t.Fatalf("att_history = %#v, want empty", envelope.AttestationHistory)
	}
	flattened, err := signer.SignFlattened(receipt.Claims{}, attestationDocument, attestation.Kind)
	if err != nil {
		t.Fatalf("SignFlattened: %v", err)
	}
	var flattenedEnvelope struct {
		Protected string `json:"protected"`
	}
	if err := json.Unmarshal(flattened, &flattenedEnvelope); err != nil {
		t.Fatalf("unmarshal flattened receipt: %v", err)
	}
	protectedJSON, err := base64.RawURLEncoding.DecodeString(flattenedEnvelope.Protected)
	if err != nil {
		t.Fatalf("decode flattened protected header: %v", err)
	}
	var protectedHeader struct {
		Attestation     string `json:"att"`
		AttestationKind string `json:"att_kind"`
	}
	if err := json.Unmarshal(protectedJSON, &protectedHeader); err != nil {
		t.Fatalf("unmarshal flattened protected header: %v", err)
	}
	if envelope.Attestation != protectedHeader.Attestation || envelope.AttestationKind != protectedHeader.AttestationKind {
		t.Fatalf("receipt-key attestation (%q, %q) differs from flattened header (%q, %q)", envelope.Attestation, envelope.AttestationKind, protectedHeader.Attestation, protectedHeader.AttestationKind)
	}
	wantBody := []byte(`{"kid":"` + envelope.KID + `","jwk":{"kty":"OKP","crv":"Ed25519","x":"` + envelope.JWK.X + `"},"att":"` + envelope.Attestation + `","att_kind":"` + envelope.AttestationKind + `","att_sha256":"` + envelope.AttestationSHA256 + `","att_history":[]}`)
	if !bytes.Equal(body, wantBody) {
		t.Fatalf("body field order or encoding changed:\n got %s\nwant %s", body, wantBody)
	}

	secondResp, secondBody := request()
	if secondResp.StatusCode != http.StatusOK {
		t.Fatalf("second status = %d body=%s", secondResp.StatusCode, secondBody)
	}
	if !bytes.Equal(body, secondBody) {
		t.Fatalf("envelope is not byte-stable:\nfirst  %s\nsecond %s", body, secondBody)
	}
}

func TestReceiptAttestationRouteServesCachedDocument(t *testing.T) {
	resetReceiptTestState(t)
	signer, err := receipt.NewSigner()
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	receiptSigner = signer
	wantDocument := []byte("cached-key-binding-document")
	receiptAttestationCache.Store(newCachedReceiptAttestation(wantDocument, attestation.Kind))

	conn := newScriptedConn("GET /receipt-attestation HTTP/1.1\r\nHost: test\r\n\r\n", nil)
	serveOne(context.Background(), conn, nil, nil, nil, []byte("devices"), nil, nil)
	resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !bytes.Equal(body, wantDocument) {
		t.Fatalf("body = %q, want cached document %q", body, wantDocument)
	}
	wantContentType := map[string]string{
		"gcp-cs-jwt":     "application/jwt",
		"azure-maa-jwt":  "application/jwt",
		"aws-nitro-cose": "application/cbor",
	}[attestation.Kind]
	if got := resp.Header.Get("Content-Type"); got != wantContentType {
		t.Fatalf("Content-Type = %q, want %q for %q", got, wantContentType, attestation.Kind)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := resp.Header.Get("x-receipt-att-kind"); got != attestation.Kind {
		t.Fatalf("x-receipt-att-kind = %q, want %q", got, attestation.Kind)
	}
}

func TestReceiptAttestationHistoryRetainsNewestFirstAndCapsMemory(t *testing.T) {
	resetReceiptTestState(t)
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()

	const documentSize = 20 * 1024
	initial := bytes.Repeat([]byte{0}, documentSize)
	receiptAttestationCache.Store(newCachedReceiptAttestation(initial, attestation.Kind))
	remint := 0
	getAttestation = func(_ context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		remint++
		document := bytes.Repeat([]byte{byte(remint)}, documentSize)
		return document, nil
	}

	for i := 1; i <= receiptAttestationHistoryCapacity+6; i++ {
		if err := remintReceiptAttestation(nil, nil, bytes.Repeat([]byte{1}, sha256.Size)); err != nil {
			t.Fatalf("remint %d: %v", i, err)
		}
		cached := receiptAttestationCache.Load()
		if got, want := len(cached.previous), min(i, receiptAttestationHistoryCapacity); got != want {
			t.Fatalf("after %d re-mints history length = %d, want %d", i, got, want)
		}
		if got := cached.document[0]; got != byte(i) {
			t.Fatalf("after %d re-mints current marker = %d", i, got)
		}
		for historyIndex, previous := range cached.previous {
			wantMarker := byte(i - historyIndex - 1)
			if got := previous.document[0]; got != wantMarker {
				t.Fatalf("after %d re-mints history[%d] marker = %d, want %d", i, historyIndex, got, wantMarker)
			}
			if previous.sha256 != receiptAttestationDigest(previous.document) {
				t.Fatalf("after %d re-mints history[%d] hash = %q", i, historyIndex, previous.sha256)
			}
		}
	}

	cached := receiptAttestationCache.Load()
	retainedBytes := 0
	for _, previous := range cached.previous {
		retainedBytes += len(previous.document)
	}
	if retainedBytes != receiptAttestationHistoryCapacity*documentSize {
		t.Fatalf("historical document bytes = %d, want bounded %d", retainedBytes, receiptAttestationHistoryCapacity*documentSize)
	}
}

func TestReceiptAttestationRouteServesCurrentAndHistoryBySHA256(t *testing.T) {
	resetReceiptTestState(t)
	signer, err := receipt.NewSigner()
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	receiptSigner = signer

	documents := [][]byte{[]byte("attestation-0"), []byte("attestation-1"), []byte("attestation-2")}
	receiptAttestationCache.Store(newCachedReceiptAttestation(documents[0], attestation.Kind))
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()
	next := 1
	getAttestation = func(_ context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		document := documents[next]
		next++
		return document, nil
	}
	for range documents[1:] {
		if err := remintReceiptAttestation(nil, nil, bytes.Repeat([]byte{1}, sha256.Size)); err != nil {
			t.Fatal(err)
		}
	}

	for _, document := range documents {
		wantHash := receiptAttestationDigest(document)
		conn := newScriptedConn("GET /receipt-attestation?sha256="+wantHash+" HTTP/1.1\r\nHost: test\r\n\r\n", nil)
		serveOne(context.Background(), conn, nil, nil, nil, nil, nil, nil)
		resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("hash %q status = %d body=%s", wantHash, resp.StatusCode, body)
		}
		if !bytes.Equal(body, document) {
			t.Fatalf("hash %q body = %q, want %q", wantHash, body, document)
		}
		servedDigest := sha256.Sum256(body)
		if got := base64.RawURLEncoding.EncodeToString(servedDigest[:]); got != wantHash {
			t.Fatalf("served body hash = %q, want query %q", got, wantHash)
		}
	}

	unknown := receiptAttestationDigest([]byte("unknown-attestation"))
	conn := newScriptedConn("GET /receipt-attestation?sha256="+unknown+" HTTP/1.1\r\nHost: test\r\n\r\n", nil)
	serveOne(context.Background(), conn, nil, nil, nil, nil, nil, nil)
	resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
	if resp.StatusCode != http.StatusNotFound || !bytes.Contains(body, []byte(`"message":"unknown receipt attestation"`)) {
		t.Fatalf("unknown hash status=%d body=%s", resp.StatusCode, body)
	}

	for _, malformed := range []string{
		"",
		"not-base64!",
		base64.RawURLEncoding.EncodeToString([]byte("too-short")),
		"%GG",
		unknown + "&sha256=" + unknown,
	} {
		t.Run(fmt.Sprintf("malformed_%d", len(malformed)), func(t *testing.T) {
			conn := newScriptedConn("GET /receipt-attestation?sha256="+malformed+" HTTP/1.1\r\nHost: test\r\n\r\n", nil)
			serveOne(context.Background(), conn, nil, nil, nil, nil, nil, nil)
			resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("malformed hash %q status=%d body=%s", malformed, resp.StatusCode, body)
			}
		})
	}
}

func TestReceiptKeyRouteIncludesNewestHistoricalAttestationsUpToTheCap(t *testing.T) {
	resetReceiptTestState(t)
	signer, err := receipt.NewSigner()
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	receiptSigner = signer
	receiptAttestationCache.Store(newCachedReceiptAttestation([]byte("attestation-0"), attestation.Kind))
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()
	next := 1
	getAttestation = func(_ context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		document := []byte(fmt.Sprintf("attestation-%d", next))
		next++
		return document, nil
	}
	// More distinct documents than the cap, so the envelope must truncate to the newest.
	total := receiptKeyAttestationHistoryCapacity + 8
	for i := 0; i < total; i++ {
		if err := remintReceiptAttestation(nil, nil, bytes.Repeat([]byte{1}, sha256.Size)); err != nil {
			t.Fatal(err)
		}
	}

	conn := newScriptedConn("GET /receipt-key HTTP/1.1\r\nHost: test\r\n\r\n", nil)
	serveOne(context.Background(), conn, nil, nil, nil, nil, nil, nil)
	resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	var envelope receiptKeyEnvelope
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatal(err)
	}
	current := []byte(fmt.Sprintf("attestation-%d", total))
	wantEncodedCurrent, err := receipt.EncodeAttestation(current, attestation.Kind)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Attestation != wantEncodedCurrent || envelope.AttestationSHA256 != receiptAttestationDigest(current) {
		t.Fatalf("current att=%q sha256=%q", envelope.Attestation, envelope.AttestationSHA256)
	}
	if got := len(envelope.AttestationHistory); got != receiptKeyAttestationHistoryCapacity {
		t.Fatalf("att_history length = %d, want %d", got, receiptKeyAttestationHistoryCapacity)
	}
	for i, entry := range envelope.AttestationHistory {
		wantDocument := []byte(fmt.Sprintf("attestation-%d", total-1-i))
		wantAttestation, err := receipt.EncodeAttestation(wantDocument, attestation.Kind)
		if err != nil {
			t.Fatal(err)
		}
		if entry.Attestation != wantAttestation || entry.AttestationKind != attestation.Kind || entry.AttestationSHA256 != receiptAttestationDigest(wantDocument) {
			t.Fatalf("att_history[%d] = %#v", i, entry)
		}
	}
}

func TestReceiptAttestationContentTypePerKind(t *testing.T) {
	for _, tc := range []struct {
		kind string
		want string
	}{
		{kind: "gcp-cs-jwt", want: "application/jwt"},
		{kind: "azure-maa-jwt", want: "application/jwt"},
		{kind: "aws-nitro-cose", want: "application/cbor"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			if got := receiptAttestationContentType(tc.kind); got != tc.want {
				t.Fatalf("content type = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestReceiptsOffReturns404AndKeepsLiveAttestationLegacyShaped(t *testing.T) {
	resetReceiptTestState(t)
	t.Setenv("QUILL_RECEIPTS", "off")
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()
	getAttestation = func(_ context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		t.Fatal("disabled receipt initialization must not mint an attestation")
		return nil, nil
	}
	if err := initializeReceiptSigner(t.Context(), nil, []byte("devices")); err != nil {
		t.Fatalf("initializeReceiptSigner: %v", err)
	}
	if receiptSigner != nil || receiptAttestationCache.Load() != nil {
		t.Fatal("QUILL_RECEIPTS=off left receipt state enabled")
	}

	for _, path := range []string{"/receipt-attestation", "/receipt-key"} {
		receiptConn := newScriptedConn("GET "+path+" HTTP/1.1\r\nHost: test\r\n\r\n", nil)
		serveOne(context.Background(), receiptConn, nil, nil, nil, []byte("devices"), nil, nil)
		receiptResp, receiptBody := readRawHTTPResponse(t, receiptConn.writes.Bytes())
		if receiptResp.StatusCode != http.StatusNotFound || !bytes.Contains(receiptBody, []byte(`"message":"route not found"`)) {
			t.Fatalf("disabled %s response status=%d body=%s", path, receiptResp.StatusCode, receiptBody)
		}
	}

	getAttestation = func(_ context.Context, _, _, _, channelBinding, receiptKeyFP []byte) ([]byte, error) {
		if receiptKeyFP != nil {
			t.Fatalf("live /attestation receiptKeyFP = %x, want nil", receiptKeyFP)
		}
		if len(channelBinding) != enclavetls.ExporterLength {
			t.Fatalf("channel binding length = %d", len(channelBinding))
		}
		return []byte("legacy-live-attestation"), nil
	}
	liveConn := &attestationExporterConn{
		scriptedConn: newScriptedConn("GET /attestation HTTP/1.1\r\nHost: test\r\n\r\n", []byte("leaf")),
		exporter:     bytes.Repeat([]byte{0x42}, enclavetls.ExporterLength),
	}
	serveOne(context.Background(), liveConn, nil, nil, nil, []byte("devices"), nil, nil)
	liveResp, liveBody := readRawHTTPResponse(t, liveConn.writes.Bytes())
	if liveResp.StatusCode != http.StatusOK || string(liveBody) != "legacy-live-attestation" {
		t.Fatalf("legacy attestation status=%d body=%s", liveResp.StatusCode, liveBody)
	}
}

func TestSpendLeaseBootKeyDoesNotReenablePublicReceipts(t *testing.T) {
	resetReceiptTestState(t)
	t.Setenv("QUILL_RECEIPTS", "off")
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()
	getAttestation = func(_ context.Context, _, _, _, _, receiptKeyFP []byte) ([]byte, error) {
		if len(receiptKeyFP) != sha256.Size {
			t.Fatalf("receipt key fingerprint length = %d", len(receiptKeyFP))
		}
		return []byte("spend-lease-boot-evidence"), nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := initializeReceiptSignerWithSpendLease(ctx, nil, []byte("devices"), true, nil, "api.example"); err != nil {
		t.Fatal(err)
	}
	if receiptSigner == nil {
		t.Fatal("spend-lease shadow did not get a boot signer")
	}
	if inferenceReceiptsEnabled() {
		t.Fatal("spend-lease boot signer re-enabled public inference receipts")
	}
}

func TestReceiptKeyRouteReturns503WhenAttestationCacheIsEmpty(t *testing.T) {
	resetReceiptTestState(t)
	signer, err := receipt.NewSigner()
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	receiptSigner = signer

	conn := newScriptedConn("GET /receipt-key HTTP/1.1\r\nHost: test\r\n\r\n", nil)
	serveOne(context.Background(), conn, nil, nil, nil, []byte("devices"), nil, nil)
	resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
	if resp.StatusCode != http.StatusServiceUnavailable || !bytes.Contains(body, []byte(`"message":"receipt attestation unavailable"`)) {
		t.Fatalf("empty-cache response status=%d body=%s", resp.StatusCode, body)
	}
}

func TestReceiptAttestationReminterSwapsAtomicPointer(t *testing.T) {
	onTestClock(testReceiptAttestationReminterSwapsAtomicPointer)(t)
}

func testReceiptAttestationReminterSwapsAtomicPointer(t *testing.T) {
	resetReceiptTestState(t)
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()

	initial := newCachedReceiptAttestation([]byte("old"), attestation.Kind)
	receiptAttestationCache.Store(initial)
	var calls atomic.Int32
	getAttestation = func(_ context.Context, _, _, nonce, channelBinding, receiptKeyFP []byte) ([]byte, error) {
		if nonce != nil || channelBinding != nil {
			t.Fatalf("key-binding remint included nonce=%x exporter=%x", nonce, channelBinding)
		}
		if len(receiptKeyFP) != 32 {
			t.Fatalf("receipt key fingerprint length = %d", len(receiptKeyFP))
		}
		calls.Add(1)
		return []byte("new"), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runReceiptAttestationReminter(ctx, nil, []byte("devices"), [32]byte{1}, &bytes.Buffer{})
	}()

	// Every half hour, give or take a tenth.
	time.Sleep(27*time.Minute - time.Nanosecond)
	synctest.Wait()
	if calls.Load() != 0 {
		t.Fatal("reminter minted before its time")
	}
	time.Sleep(6*time.Minute + time.Nanosecond)
	synctest.Wait()
	cancel()
	<-done
	got := receiptAttestationCache.Load()
	if got == initial || got == nil || string(got.document) != "new" {
		t.Fatalf("cache = %#v, want a newly stored document", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("reminter minted %d times in one interval", calls.Load())
	}
}

func TestReceiptAttestationMintFailureKeepsLastGood(t *testing.T) {
	resetReceiptTestState(t)
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()
	lastGood := newCachedReceiptAttestation([]byte("last-good"), attestation.Kind)
	receiptAttestationCache.Store(lastGood)
	getAttestation = func(_ context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		return nil, errors.New("issuer unavailable")
	}
	if err := remintReceiptAttestation(nil, []byte("devices"), bytes.Repeat([]byte{1}, 32)); err == nil {
		t.Fatal("remintReceiptAttestation returned nil error")
	}
	if got := receiptAttestationCache.Load(); got != lastGood {
		t.Fatalf("failed remint replaced last-good pointer: got %#v want %#v", got, lastGood)
	}
}

// A boot mint the issuer refuses does not stop the gateway from starting. The
// refusal is logged and retried later: the signer is kept, no document is
// cached, and the two receipt routes answer 503 until a mint succeeds.
func TestReceiptSignerInitializationSurvivesARefusedBootMint(t *testing.T) {
	resetReceiptTestState(t)
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()

	var fingerprints [][]byte
	getAttestation = func(_ context.Context, _, _, _, _, receiptKeyFP []byte) ([]byte, error) {
		fingerprints = append(fingerprints, bytes.Clone(receiptKeyFP))
		return nil, errors.New("issuer refused the token request")
	}

	// Cancelled before the call, so no background renewal runs in this test.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := initializeReceiptSigner(ctx, nil, []byte("devices"), "api.example"); err != nil {
		t.Fatalf("initializeReceiptSigner = %v after a refused boot mint; the gateway must still start", err)
	}
	if receiptSigner == nil {
		t.Fatal("receiptSigner was dropped after a refused boot mint")
	}
	if !inferenceReceiptsEnabled() {
		t.Fatal("receipts were switched off after a refused boot mint")
	}
	commitment := receiptSigner.KeyCommitment()
	if len(fingerprints) != 1 || !bytes.Equal(fingerprints[0], commitment[:]) {
		t.Fatalf("boot mint fingerprints = %x, want one call with %x", fingerprints, commitment)
	}
	if cached := receiptAttestationCache.Load(); cached != nil {
		t.Fatalf("cache = %#v after a refused boot mint, want none", cached)
	}
	for _, path := range []string{"/receipt-attestation", "/receipt-key"} {
		conn := newScriptedConn("GET "+path+" HTTP/1.1\r\nHost: test\r\n\r\n", nil)
		serveOne(context.Background(), conn, nil, nil, nil, []byte("devices"), nil, nil)
		resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
		if resp.StatusCode != http.StatusServiceUnavailable || !bytes.Contains(body, []byte(`"message":"receipt attestation unavailable"`)) {
			t.Fatalf("GET %s without a document: status=%d body=%s, want 503", path, resp.StatusCode, body)
		}
	}
	if len(fingerprints) != 1 {
		t.Fatalf("mint calls = %d after the two routes, want 1: a route must not mint", len(fingerprints))
	}
	// Requests are still served, and one that asks for a receipt is answered
	// without one: no header on the buffered answer, no receipt event on the
	// stream. A receipt with no document to point at could not be verified.
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "buffered", body: `{"model":"requested-model","messages":[{"role":"user","content":"no document yet"}]}`},
		{name: "streamed", body: `{"model":"requested-model","messages":[{"role":"user","content":"no document yet"}],"stream":true}`},
	} {
		raw := fmt.Sprintf(
			"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer receipt-key\r\nx-inference-receipt: true\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			len(tc.body), tc.body,
		)
		conn := newScriptedConn(raw, nil)
		serveOne(context.Background(), conn, registryForBearer("receipt-key"), &fakeStreamingLLM{}, nil, nil, nil, nil)
		resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s request that asks for a receipt, with no document: status=%d body=%s, want 200", tc.name, resp.StatusCode, body)
		}
		if got := resp.Header.Get("x-inference-receipt"); got != "" {
			t.Fatalf("%s answer carried a receipt with no document to point at: %q", tc.name, got)
		}
		if bytes.Contains(body, []byte("inference_receipt")) {
			t.Fatalf("%s answer carried a receipt event with no document to point at: %s", tc.name, body)
		}
		if tc.name == "streamed" && !bytes.Contains(body, []byte("data: [DONE]")) {
			t.Fatalf("stream did not end normally: %s", body)
		}
	}
	if len(fingerprints) != 1 {
		t.Fatalf("mint calls = %d after two served requests, want 1: a request must not mint", len(fingerprints))
	}
}

// After a refused boot mint the gateway keeps asking: with a context that is
// still live, initialization starts the renewal loop, and the first mint the
// issuer grants is cached and served. The first retry comes about five seconds
// after boot (receiptAttestationRetryInitial), so this test takes that long.
//
// The loop runs in a goroutine the test cannot join, and after a granted mint
// it reads receiptAttestationRemintInterval once more. So the stand-in holds
// the loop inside its next scheduled mint until the test is over: everything
// the loop read before that call is then ordered before the test's cleanup.
func TestReceiptAttestationIsMintedAfterARefusedBootMintOnceTheIssuerAnswers(t *testing.T) {
	resetReceiptTestState(t)
	oldGetAttestation := getAttestation
	oldInterval := receiptAttestationRemintInterval
	defer func() {
		getAttestation = oldGetAttestation
		receiptAttestationRemintInterval = oldInterval
	}()
	// After the granted mint the loop asks again at once, and is held there.
	receiptAttestationRemintInterval = 5 * time.Millisecond

	type mintCall struct {
		leaf, device, nonce, channelBinding, receiptKeyFP []byte
	}
	deviceBlob := []byte("devices")
	recovered := []byte("document-minted-after-the-refusal")
	if attestation.Kind == "aws-nitro-cose" {
		recovered = []byte{0xd2, 0x84, 0x43, 0xa1, 0x01, 0x26, 0x40}
	}
	calls := make(chan mintCall, 8)
	release := make(chan struct{})
	var ordinal atomic.Int32
	getAttestation = func(_ context.Context, leaf, device, nonce, channelBinding, receiptKeyFP []byte) ([]byte, error) {
		number := ordinal.Add(1)
		calls <- mintCall{bytes.Clone(leaf), bytes.Clone(device), bytes.Clone(nonce), bytes.Clone(channelBinding), bytes.Clone(receiptKeyFP)}
		switch number {
		case 1:
			return nil, errors.New("issuer refused the token request")
		case 2:
			return recovered, nil
		default:
			<-release
			return nil, errors.New("the test is over")
		}
	}

	// With a TLS server, as in production: the boot mint and every later one
	// are asked for with the server's current leaf certificate.
	tlsServer, err := enclavetls.NewSelfSigned("api.example")
	if err != nil {
		t.Fatalf("NewSelfSigned: %v", err)
	}
	wantLeaf := tlsServer.CurrentLeafDER()
	if len(wantLeaf) == 0 {
		t.Fatal("the test TLS server has no leaf certificate")
	}
	ctx, cancel := context.WithCancel(t.Context())
	// Deferred calls run last-registered first: the context is cancelled, then
	// the held mint returns and the loop sees the cancelled context and stops.
	defer close(release)
	defer cancel()
	if err := initializeReceiptSigner(ctx, tlsServer, deviceBlob, "api.example"); err != nil {
		t.Fatalf("initializeReceiptSigner = %v after a refused boot mint; the gateway must still start", err)
	}
	commitment := receiptSigner.KeyCommitment()
	wantCall := func(what string, got mintCall) {
		t.Helper()
		if !bytes.Equal(got.leaf, wantLeaf) {
			t.Fatalf("%s passed a leaf of %d bytes, want the TLS server's current leaf (%d bytes)", what, len(got.leaf), len(wantLeaf))
		}
		if got.nonce != nil || got.channelBinding != nil {
			t.Fatalf("%s passed nonce=%x channelBinding=%x, want neither", what, got.nonce, got.channelBinding)
		}
		if !bytes.Equal(got.device, deviceBlob) || !bytes.Equal(got.receiptKeyFP, commitment[:]) {
			t.Fatalf("%s passed device=%q receiptKeyFP=%x, want %q and %x", what, got.device, got.receiptKeyFP, deviceBlob, commitment)
		}
	}
	nextCall := func(what string, within time.Duration) mintCall {
		t.Helper()
		select {
		case got := <-calls:
			return got
		case <-time.After(within):
			t.Fatalf("%s was not asked for within %s", what, within)
			return mintCall{}
		}
	}
	wantCall("boot mint", nextCall("the boot mint", time.Millisecond))
	if cached := receiptAttestationCache.Load(); cached != nil {
		t.Fatalf("cache = %#v right after a refused boot mint, want none", cached)
	}

	wantCall("first retry", nextCall("a retry after the refused boot mint", 20*time.Second))
	// The loop stores what it was granted before it asks again.
	wantCall("next scheduled mint", nextCall("the mint after the granted one", 10*time.Second))
	cached := receiptAttestationCache.Load()
	if cached == nil || !bytes.Equal(cached.document, recovered) {
		t.Fatalf("cache after the issuer answered = %#v, want the granted document", cached)
	}
	conn := newScriptedConn("GET /receipt-attestation HTTP/1.1\r\nHost: test\r\n\r\n", nil)
	serveOne(context.Background(), conn, nil, nil, nil, deviceBlob, nil, nil)
	resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, recovered) {
		t.Fatalf("GET /receipt-attestation after the issuer answered: status=%d body=%q, want 200 and the granted document", resp.StatusCode, body)
	}
	conn = newScriptedConn("GET /receipt-key HTTP/1.1\r\nHost: test\r\n\r\n", nil)
	serveOne(context.Background(), conn, nil, nil, nil, deviceBlob, nil, nil)
	resp, body = readRawHTTPResponse(t, conn.writes.Bytes())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /receipt-key after the issuer answered: status=%d body=%s, want 200", resp.StatusCode, body)
	}
}

// A scheduled renewal asks for a document with exactly what it was started
// with: the device blob, the whole receipt-key fingerprint and, when the
// gateway has one, the whole launch-config commitment in the nonce slot. It
// never passes a channel binding.
func TestScheduledReceiptAttestationRenewalPassesItsInputsWhole(t *testing.T) {
	var fingerprint [32]byte
	for i := range fingerprint {
		fingerprint[i] = byte(0xc0 + i)
	}
	launchConfig := sha256.Sum256([]byte(`{"version":1,"keys":[]}`))
	deviceBlob := []byte("devices-in-test")
	type mintCall struct {
		leaf, device, nonce, channelBinding, receiptKeyFP []byte
	}
	tlsServer, err := enclavetls.NewSelfSigned("api.example")
	if err != nil {
		t.Fatalf("NewSelfSigned: %v", err)
	}
	serverLeaf := tlsServer.CurrentLeafDER()
	if len(serverLeaf) == 0 {
		t.Fatal("the test TLS server has no leaf certificate")
	}
	for _, tc := range []struct {
		name      string
		wantNonce []byte
		wantLeaf  []byte
		run       func(ctx context.Context)
	}{
		{
			name: "without a launch-config commitment",
			run: func(ctx context.Context) {
				runReceiptAttestationReminter(ctx, nil, deviceBlob, fingerprint, &bytes.Buffer{})
			},
		},
		{
			name:      "with a launch-config commitment",
			wantNonce: launchConfig[:],
			run: func(ctx context.Context) {
				runReceiptAttestationReminterBound(ctx, nil, deviceBlob, fingerprint, launchConfig[:], &bytes.Buffer{})
			},
		},
		{
			name:     "with a TLS server",
			wantLeaf: serverLeaf,
			run: func(ctx context.Context) {
				runReceiptAttestationReminter(ctx, tlsServer, deviceBlob, fingerprint, &bytes.Buffer{})
			},
		},
		{
			name:      "with a TLS server and a launch-config commitment",
			wantNonce: launchConfig[:],
			wantLeaf:  serverLeaf,
			run: func(ctx context.Context) {
				runReceiptAttestationReminterBound(ctx, tlsServer, deviceBlob, fingerprint, launchConfig[:], &bytes.Buffer{})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetReceiptTestState(t)
			oldGetAttestation := getAttestation
			oldInterval := receiptAttestationRemintInterval
			defer func() {
				getAttestation = oldGetAttestation
				receiptAttestationRemintInterval = oldInterval
			}()
			receiptAttestationCache.Store(newCachedReceiptAttestation([]byte("old"), attestation.Kind))
			seen := make(chan mintCall, 1)
			getAttestation = func(_ context.Context, leaf, device, nonce, channelBinding, receiptKeyFP []byte) ([]byte, error) {
				select {
				case seen <- mintCall{bytes.Clone(leaf), bytes.Clone(device), bytes.Clone(nonce), bytes.Clone(channelBinding), bytes.Clone(receiptKeyFP)}:
				default:
				}
				return []byte("new"), nil
			}
			receiptAttestationRemintInterval = 5 * time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				tc.run(ctx)
			}()
			var got mintCall
			minted := false
			select {
			case got = <-seen:
				minted = true
			case <-time.After(hang):
			}
			cancel()
			<-done
			if !minted {
				t.Fatal("the scheduled renewal did not mint")
			}
			// The leaf is the TLS server's current one, and none without a server.
			if (got.leaf == nil) != (tc.wantLeaf == nil) || !bytes.Equal(got.leaf, tc.wantLeaf) {
				t.Fatalf("scheduled renewal passed a leaf of %d bytes, want %d", len(got.leaf), len(tc.wantLeaf))
			}
			if got.channelBinding != nil {
				t.Fatalf("scheduled renewal passed channelBinding=%x, want none", got.channelBinding)
			}
			if !bytes.Equal(got.device, deviceBlob) {
				t.Fatalf("scheduled renewal device blob = %q, want %q", got.device, deviceBlob)
			}
			if !bytes.Equal(got.receiptKeyFP, fingerprint[:]) {
				t.Fatalf("scheduled renewal receiptKeyFP = %x, want %x", got.receiptKeyFP, fingerprint)
			}
			if (got.nonce == nil) != (tc.wantNonce == nil) || !bytes.Equal(got.nonce, tc.wantNonce) {
				t.Fatalf("scheduled renewal nonce = %x, want %x", got.nonce, tc.wantNonce)
			}
		})
	}
}

func TestLiveAttestationOmitsReceiptKeyFingerprintAndReceiptMintNeverTakesCallerNonce(t *testing.T) {
	resetReceiptTestState(t)
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()

	type capturedCall struct {
		leaf           []byte
		device         []byte
		nonce          []byte
		channelBinding []byte
		receiptKeyFP   []byte
	}
	var calls []capturedCall
	getAttestation = func(_ context.Context, leaf, device, nonce, channelBinding, receiptKeyFP []byte) ([]byte, error) {
		calls = append(calls, capturedCall{
			leaf:           bytes.Clone(leaf),
			device:         bytes.Clone(device),
			nonce:          bytes.Clone(nonce),
			channelBinding: bytes.Clone(channelBinding),
			receiptKeyFP:   bytes.Clone(receiptKeyFP),
		})
		return []byte("stub-attestation-doc"), nil
	}

	deviceBlob := []byte("devices")
	// Each mint is asked for with the leaf and the device blob in their own
	// places: either one in the other's place would bind the wrong hashes.
	wantLeafAndDevice := func(t *testing.T, what string, got capturedCall, wantLeaf []byte) {
		t.Helper()
		if (got.leaf == nil) != (wantLeaf == nil) || !bytes.Equal(got.leaf, wantLeaf) {
			t.Fatalf("%s leaf = %q, want %q", what, got.leaf, wantLeaf)
		}
		if !bytes.Equal(got.device, deviceBlob) {
			t.Fatalf("%s device blob = %q, want %q", what, got.device, deviceBlob)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := initializeReceiptSigner(ctx, nil, deviceBlob, "api.example"); err != nil {
		t.Fatalf("initializeReceiptSigner: %v", err)
	}
	if receiptSigner == nil {
		t.Fatal("receiptSigner was not initialized")
	}
	instanceCommitment := receiptSigner.KeyCommitment()
	if len(calls) != 1 {
		t.Fatalf("initial receipt-key mint calls = %d, want 1", len(calls))
	}
	if !bytes.Equal(calls[0].receiptKeyFP, instanceCommitment[:]) {
		t.Fatalf("initial receipt-key mint receiptKeyFP = %x, want %x", calls[0].receiptKeyFP, instanceCommitment)
	}
	if calls[0].nonce != nil || calls[0].channelBinding != nil {
		t.Fatalf("initial receipt-key mint passed unexpected nonce=%x channelBinding=%x", calls[0].nonce, calls[0].channelBinding)
	}
	// No TLS server in this test, so the boot mint has no leaf to pass.
	wantLeafAndDevice(t, "initial receipt-key mint", calls[0], nil)

	launchConfigNonce := sha256.Sum256([]byte(`{"version":1,"keys":[]}`))
	if err := remintReceiptAttestationBound([]byte("leaf-of-the-bound-mint"), deviceBlob, instanceCommitment[:], launchConfigNonce[:]); err != nil {
		t.Fatalf("remintReceiptAttestationBound: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("bound receipt-key mint calls = %d, want 2", len(calls))
	}
	if !bytes.Equal(calls[1].receiptKeyFP, instanceCommitment[:]) {
		t.Fatalf("bound receipt-key mint receiptKeyFP = %x, want %x", calls[1].receiptKeyFP, instanceCommitment)
	}
	if !bytes.Equal(calls[1].nonce, launchConfigNonce[:]) || calls[1].channelBinding != nil {
		t.Fatalf("bound receipt-key mint nonce=%x channelBinding=%x", calls[1].nonce, calls[1].channelBinding)
	}
	wantLeafAndDevice(t, "bound receipt-key mint", calls[1], []byte("leaf-of-the-bound-mint"))

	attackerSigner, err := receipt.NewSigner()
	if err != nil {
		t.Fatalf("attacker NewSigner: %v", err)
	}
	attackerCommitment := attackerSigner.KeyCommitment()
	exporter := bytes.Repeat([]byte{0x42}, enclavetls.ExporterLength)

	for _, tc := range []struct {
		name       string
		commitment [32]byte
	}{
		{name: "attacker key commitment as caller nonce", commitment: attackerCommitment},
		{name: "instance key commitment as caller nonce", commitment: instanceCommitment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(calls)
			nonceHex := hex.EncodeToString(tc.commitment[:])
			if len(nonceHex) != 64 {
				t.Fatalf("nonceHex length = %d, want 64", len(nonceHex))
			}
			conn := &attestationExporterConn{
				scriptedConn: newScriptedConn("GET /attestation?nonce="+nonceHex+" HTTP/1.1\r\nHost: test\r\n\r\n", []byte("leaf")),
				exporter:     exporter,
			}
			serveOne(context.Background(), conn, nil, nil, nil, deviceBlob, nil, nil)
			resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
			if resp.StatusCode != http.StatusOK || string(body) != "stub-attestation-doc" {
				t.Fatalf("live /attestation status=%d body=%s", resp.StatusCode, body)
			}
			if len(calls) != before+1 {
				t.Fatalf("getAttestation calls = %d, want %d", len(calls), before+1)
			}
			got := calls[len(calls)-1]
			wantLeafAndDevice(t, "live GET /attestation", got, []byte("leaf"))
			if got.receiptKeyFP != nil {
				t.Fatalf("live GET /attestation passed receiptKeyFP = %x, want nil", got.receiptKeyFP)
			}
			if !bytes.Equal(got.nonce, tc.commitment[:]) {
				t.Fatalf("live GET /attestation nonce = %x, want %x", got.nonce, tc.commitment)
			}
			if !bytes.Equal(got.channelBinding, exporter) {
				t.Fatalf("live GET /attestation channelBinding = %x, want %x", got.channelBinding, exporter)
			}
		})
	}

	// A request with no caller nonce is the other live shape. It must not fall
	// back to the receipt-key commitment just because a signer exists.
	t.Run("request without a caller nonce", func(t *testing.T) {
		before := len(calls)
		conn := &attestationExporterConn{
			scriptedConn: newScriptedConn("GET /attestation HTTP/1.1\r\nHost: test\r\n\r\n", []byte("leaf")),
			exporter:     exporter,
		}
		serveOne(context.Background(), conn, nil, nil, nil, deviceBlob, nil, nil)
		resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
		if resp.StatusCode != http.StatusOK || string(body) != "stub-attestation-doc" {
			t.Fatalf("live /attestation status=%d body=%s", resp.StatusCode, body)
		}
		if len(calls) != before+1 {
			t.Fatalf("getAttestation calls = %d, want %d", len(calls), before+1)
		}
		got := calls[len(calls)-1]
		wantLeafAndDevice(t, "live GET /attestation", got, []byte("leaf"))
		if got.receiptKeyFP != nil {
			t.Fatalf("live GET /attestation without a nonce passed receiptKeyFP = %x, want nil", got.receiptKeyFP)
		}
		if got.nonce != nil {
			t.Fatalf("live GET /attestation without a nonce passed nonce = %x, want nil", got.nonce)
		}
		if !bytes.Equal(got.channelBinding, exporter) {
			t.Fatalf("live GET /attestation channelBinding = %x, want %x", got.channelBinding, exporter)
		}
	})

	// A caller's nonce is at most 37 bytes: 74 hex characters, the longest
	// entry Confidential Space takes. Every length up to that reaches the
	// mint whole, with no receipt-key fingerprint beside it. One byte more is
	// a 400, and no token is asked for.
	callerNonce := func(size int) []byte {
		nonce := make([]byte, size)
		for i := range nonce {
			nonce[i] = byte(0xa1 + i)
		}
		return nonce
	}
	for _, size := range []int{1, 31, 32, 33, 36, 37} {
		t.Run(fmt.Sprintf("caller nonce of %d bytes reaches the mint whole", size), func(t *testing.T) {
			before := len(calls)
			nonce := callerNonce(size)
			nonceHex := hex.EncodeToString(nonce)
			if len(nonceHex) != 2*size {
				t.Fatalf("nonceHex length = %d, want %d", len(nonceHex), 2*size)
			}
			conn := &attestationExporterConn{
				scriptedConn: newScriptedConn("GET /attestation?nonce="+nonceHex+" HTTP/1.1\r\nHost: test\r\n\r\n", []byte("leaf")),
				exporter:     exporter,
			}
			serveOne(context.Background(), conn, nil, nil, nil, deviceBlob, nil, nil)
			resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
			if resp.StatusCode != http.StatusOK || string(body) != "stub-attestation-doc" {
				t.Fatalf("live /attestation status=%d body=%s", resp.StatusCode, body)
			}
			if len(calls) != before+1 {
				t.Fatalf("getAttestation calls = %d, want %d", len(calls), before+1)
			}
			got := calls[len(calls)-1]
			wantLeafAndDevice(t, "live GET /attestation", got, []byte("leaf"))
			if got.receiptKeyFP != nil {
				t.Fatalf("live GET /attestation passed receiptKeyFP = %x, want nil", got.receiptKeyFP)
			}
			if !bytes.Equal(got.nonce, nonce) {
				t.Fatalf("live GET /attestation nonce = %x, want all %d bytes %x", got.nonce, size, nonce)
			}
			if !bytes.Equal(got.channelBinding, exporter) {
				t.Fatalf("live GET /attestation channelBinding = %x, want %x", got.channelBinding, exporter)
			}
		})
	}
	for _, size := range []int{38, 39, 64} {
		t.Run(fmt.Sprintf("caller nonce of %d bytes is refused before the mint", size), func(t *testing.T) {
			before := len(calls)
			conn := &attestationExporterConn{
				scriptedConn: newScriptedConn("GET /attestation?nonce="+hex.EncodeToString(callerNonce(size))+" HTTP/1.1\r\nHost: test\r\n\r\n", []byte("leaf")),
				exporter:     exporter,
			}
			serveOne(context.Background(), conn, nil, nil, nil, deviceBlob, nil, nil)
			resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s, want 400", resp.StatusCode, body)
			}
			if !bytes.Contains(body, []byte("attestation nonce too large")) {
				t.Fatalf("body = %s, want the too-large refusal", body)
			}
			if len(calls) != before {
				t.Fatalf("getAttestation was called %d time(s) for a caller nonce of %d bytes", len(calls)-before, size)
			}
		})
	}

	// A caller's nonce is hex or it is refused before any token is asked for.
	// The receipt-key label is not hex, so no spelling of it reaches the mint.
	for _, tc := range []struct {
		name  string
		nonce string
	}{
		{name: "the instance's own labelled entry", nonce: "rkv1" + hex.EncodeToString(instanceCommitment[:])},
		{name: "the label before another key's commitment", nonce: "rkv1" + hex.EncodeToString(attackerCommitment[:])},
		{name: "the label alone", nonce: "rkv1"},
		{name: "the label percent-encoded", nonce: "%72%6b%76%31" + hex.EncodeToString(attackerCommitment[:])},
		{name: "the label in capitals", nonce: "RKV1" + hex.EncodeToString(attackerCommitment[:])},
	} {
		t.Run("caller nonce that is not hex: "+tc.name, func(t *testing.T) {
			before := len(calls)
			conn := &attestationExporterConn{
				scriptedConn: newScriptedConn("GET /attestation?nonce="+tc.nonce+" HTTP/1.1\r\nHost: test\r\n\r\n", []byte("leaf")),
				exporter:     exporter,
			}
			serveOne(context.Background(), conn, nil, nil, nil, deviceBlob, nil, nil)
			resp, body := readRawHTTPResponse(t, conn.writes.Bytes())
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s, want 400", resp.StatusCode, body)
			}
			if len(calls) != before {
				t.Fatalf("getAttestation was called %d time(s) for a caller nonce that is not hex", len(calls)-before)
			}
		})
	}

	beforeRemint := len(calls)
	if err := remintReceiptAttestation([]byte("leaf-of-the-remint"), deviceBlob, instanceCommitment[:]); err != nil {
		t.Fatalf("remintReceiptAttestation: %v", err)
	}
	if len(calls) != beforeRemint+1 {
		t.Fatalf("remint calls = %d, want %d", len(calls), beforeRemint+1)
	}
	remintCall := calls[len(calls)-1]
	if !bytes.Equal(remintCall.receiptKeyFP, instanceCommitment[:]) {
		t.Fatalf("remint receiptKeyFP = %x, want %x", remintCall.receiptKeyFP, instanceCommitment)
	}
	if remintCall.nonce != nil || remintCall.channelBinding != nil {
		t.Fatalf("remint leaked caller nonce=%x or channelBinding=%x", remintCall.nonce, remintCall.channelBinding)
	}
	wantLeafAndDevice(t, "remint", remintCall, []byte("leaf-of-the-remint"))
}

func TestSpendLeaseIssuerConfigIsBoundIntoBootReceiptAttestation(t *testing.T) {
	resetReceiptTestState(t)
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()
	config := json.RawMessage(`{"version":1,"keys":[]}`)
	boot := &qtypes.BootstrapData{SpendLeaseShadow: true, SpendLeaseIssuerConfig: config}
	nonce := spendLeaseIssuerConfigNonce(boot)
	want := spendlease.IssuerConfigCommitment(config)
	if !bytes.Equal(nonce, want[:]) {
		t.Fatalf("config nonce = %x, want %x", nonce, want)
	}
	getAttestation = func(_ context.Context, _, _, gotNonce, channelBinding, receiptKeyFP []byte) ([]byte, error) {
		if !bytes.Equal(gotNonce, want[:]) {
			t.Fatalf("attestation nonce = %x, want issuer config commitment %x", gotNonce, want)
		}
		if channelBinding != nil || len(receiptKeyFP) != sha256.Size {
			t.Fatalf("channel binding=%x receipt key fp len=%d", channelBinding, len(receiptKeyFP))
		}
		return []byte("bound-attestation"), nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := initializeReceiptSignerWithSpendLease(ctx, nil, []byte("devices"), true, nonce, "api.example"); err != nil {
		t.Fatal(err)
	}
	if cached := receiptAttestationCache.Load(); cached == nil || string(cached.document) != "bound-attestation" {
		t.Fatalf("cached attestation = %#v", cached)
	}
}

func TestConfiguredReceiptIssuerUsesExplicitCanonicalOrigin(t *testing.T) {
	resetReceiptTestState(t)
	t.Setenv("QUILL_RECEIPT_ISS", "https://api-aws.trustedrouter.com/")
	issuer, err := configuredReceiptIssuer([]string{"api.quillrouter.com,api.trustedrouter.com"})
	if err != nil || issuer != "https://api-aws.trustedrouter.com" {
		t.Fatalf("issuer=%q err=%v", issuer, err)
	}
	t.Setenv("QUILL_RECEIPT_ISS", "https://api.trustedrouter.com/path")
	if _, err := configuredReceiptIssuer(nil); err == nil {
		t.Fatal("issuer with a path was accepted")
	}
}

func resetReceiptTestState(t *testing.T) {
	t.Helper()
	oldSigner := receiptSigner
	oldCached := receiptAttestationCache.Load()
	oldIssuer := receiptIssuer
	oldPublicEnabled := receiptPublicEnabled
	receiptSigner = nil
	receiptAttestationCache.Store(nil)
	receiptIssuer = "https://api.trustedrouter.com"
	receiptPublicEnabled = true
	t.Cleanup(func() {
		receiptSigner = oldSigner
		receiptAttestationCache.Store(oldCached)
		receiptIssuer = oldIssuer
		receiptPublicEnabled = oldPublicEnabled
	})
}

func readRawHTTPResponse(t *testing.T, raw []byte) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v; raw=%s", err, raw)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return resp, body
}
