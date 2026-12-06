//go:build cloud_gcp

package attestation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDefaultQueueServesAdmittedHealthyBurst(t *testing.T) {
	q := newTokenQueue(cap(launcherTokens.admitted)-1, launcherTokens.waitTimeout, launcherTokens.mintTimeout)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	start := make(chan struct{})
	old := requestToken
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		requestToken = old
	}()
	requestToken = func(ctx context.Context, body []byte) ([]byte, error) {
		select {
		case <-start:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		// Production issuer calls take about 700ms. Four healthy waiters
		// therefore need about 2.8s even though each mint is fast.
		timer := time.NewTimer(700 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			return bytes.Clone(body), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	results := make(chan error, 5)
	for i := range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := []byte{byte(i)}
			token, err := q.mint(ctx, body)
			if err == nil && !bytes.Equal(token, body) {
				t.Error("nonce-bound response was shared with another caller")
			}
			results <- err
		}()
	}
	for len(q.admitted) != 5 {
		select {
		case <-ctx.Done():
			t.Fatal("burst was not admitted")
		case <-time.After(time.Millisecond):
		}
	}
	close(start)
	for range 5 {
		if err := <-results; err != nil {
			t.Errorf("healthy admitted caller rejected: %v", err)
		}
	}
}

func TestCanceledWorkloadIdentityWaiterDoesNotMint(t *testing.T) {
	old := requestToken
	defer func() { requestToken = old }()
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	requestToken = func(_ context.Context, _ []byte) ([]byte, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return []byte("jwt"), nil
	}
	first := make(chan error, 1)
	go func() { _, err := Get(nil, nil, []byte("first"), nil, nil); first <- err }()
	<-started
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	second := make(chan error, 1)
	go func() { _, err := MintOIDCToken(ctx, "https://sts.googleapis.com"); second <- err }()
	<-ctx.Done()
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled queued caller minted: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("issuer calls = %d, want 1", got)
	}
}

func TestGetIncludesChannelBindingNonce(t *testing.T) {
	leafDER := []byte("leaf")
	deviceBlob := []byte("devices")
	callerNonce := []byte("caller")
	channelBinding := []byte("tls-exporter")
	token := getWithCapturedNonces(t, leafDER, deviceBlob, callerNonce, channelBinding, nil)
	nonces := fakeJWTNonces(t, token)

	leafFP := sha256.Sum256(leafDER)
	deviceHash := sha256.Sum256(deviceBlob)
	wantNonces := []string{
		hex.EncodeToString(leafFP[:]),
		hex.EncodeToString(deviceHash[:]),
		hex.EncodeToString(channelBinding),
		hex.EncodeToString(callerNonce),
	}
	if !slices.Equal(nonces, wantNonces) {
		t.Fatalf("nonces = %v, want exact legacy ordering %v", nonces, wantNonces)
	}
}

func TestGetNilChannelBindingPreservesLegacyNonceShape(t *testing.T) {
	leafDER := []byte("leaf")
	deviceBlob := []byte("devices")
	token := getWithCapturedNonces(t, leafDER, deviceBlob, nil, nil, nil)
	nonces := fakeJWTNonces(t, token)

	leafFP := sha256.Sum256(leafDER)
	deviceHash := sha256.Sum256(deviceBlob)
	wantNonces := []string{
		hex.EncodeToString(leafFP[:]),
		hex.EncodeToString(deviceHash[:]),
	}
	if !slices.Equal(nonces, wantNonces) {
		t.Fatalf("nonces = %v, want legacy %v", nonces, wantNonces)
	}
	wantToken := fakeJWT(t, wantNonces)
	if string(token) != string(wantToken) {
		t.Fatalf("token = %q, want legacy token %q", token, wantToken)
	}
}

func TestGetKeepsCallerNonceDistinctFromExporter(t *testing.T) {
	attackerNonce := []byte("attacker-controlled")
	serverExporter := []byte("server-derived-exporter")
	token := getWithCapturedNonces(t, []byte("leaf"), []byte("devices"), attackerNonce, serverExporter, nil)
	nonces := fakeJWTNonces(t, token)

	exporterHex := hex.EncodeToString(serverExporter)
	attackerHex := hex.EncodeToString(attackerNonce)
	if !slices.Contains(nonces, exporterHex) {
		t.Fatalf("server exporter nonce %s absent from %v", exporterHex, nonces)
	}
	if !slices.Contains(nonces, attackerHex) {
		t.Fatalf("caller nonce %s absent from %v", attackerHex, nonces)
	}
	if slices.Index(nonces, exporterHex) >= slices.Index(nonces, attackerHex) {
		t.Fatalf("exporter nonce must be committed before caller nonce: %v", nonces)
	}
}

func TestReceiptKeyFingerprintFollowsServerBindingsAndPrecedesCallerNonce(t *testing.T) {
	leafDER := []byte("leaf")
	deviceBlob := []byte("devices")
	exporter := []byte("server-exporter")
	receiptFP := bytes.Repeat([]byte{0x7c}, sha256.Size)
	callerNonce := []byte("caller-nonce")

	tests := []struct {
		name     string
		exporter []byte
		caller   []byte
	}{
		{name: "all slots", exporter: exporter, caller: callerNonce},
		{name: "no exporter", caller: callerNonce},
		{name: "no caller nonce", exporter: exporter},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			token := getWithCapturedNonces(t, leafDER, deviceBlob, test.caller, test.exporter, receiptFP)
			nonces := fakeJWTNonces(t, token)
			leafFP := sha256.Sum256(leafDER)
			deviceHash := sha256.Sum256(deviceBlob)
			want := []string{hex.EncodeToString(leafFP[:]), hex.EncodeToString(deviceHash[:])}
			if test.exporter != nil {
				want = append(want, hex.EncodeToString(test.exporter))
			}
			want = append(want, hex.EncodeToString(receiptFP))
			if test.caller != nil {
				want = append(want, hex.EncodeToString(test.caller))
			}
			want = append(want, receiptKeyNoncePrefix+hex.EncodeToString(receiptFP))
			if !slices.Equal(nonces, want) {
				t.Fatalf("nonces = %v, want ordered %v", nonces, want)
			}
		})
	}
}

func TestReceiptKeyRequestAppendsLabelledEntryLast(t *testing.T) {
	leafDER := []byte("leaf")
	deviceBlob := []byte("devices")
	pubKey := bytes.Repeat([]byte{0x3d}, 32)
	commitment := sha256.Sum256(append([]byte("inference-receipt-key-v1\x00"), pubKey...))
	commitmentHex := hex.EncodeToString(commitment[:])
	wantLabelled := "rkv1" + commitmentHex
	launchConfigNonce := sha256.Sum256([]byte(`{"version":1,"keys":[]}`))
	leafFP := sha256.Sum256(leafDER)
	deviceHash := sha256.Sum256(deviceBlob)

	tests := []struct {
		name              string
		launchConfigNonce []byte
		wantLen           int
	}{
		{name: "without launch-config nonce", wantLen: 4},
		{name: "with launch-config nonce", launchConfigNonce: launchConfigNonce[:], wantLen: 5},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			token := getWithCapturedNonces(t, leafDER, deviceBlob, tc.launchConfigNonce, nil, commitment[:])
			nonces := fakeJWTNonces(t, token)

			if len(nonces) != tc.wantLen {
				t.Fatalf("len(nonces) = %d, want %d: %v", len(nonces), tc.wantLen, nonces)
			}
			if len(nonces) > 6 {
				t.Fatalf("len(nonces) = %d exceeds Confidential Space max 6", len(nonces))
			}
			for i, entry := range nonces {
				if len(entry) < 10 || len(entry) > 74 {
					t.Fatalf("nonces[%d] length = %d, want within [10, 74]: %q", i, len(entry), entry)
				}
			}
			if nonces[0] != hex.EncodeToString(leafFP[:]) {
				t.Fatalf("nonces[0] = %q, want leaf fp %q", nonces[0], hex.EncodeToString(leafFP[:]))
			}
			if nonces[1] != hex.EncodeToString(deviceHash[:]) {
				t.Fatalf("nonces[1] = %q, want device hash %q", nonces[1], hex.EncodeToString(deviceHash[:]))
			}
			if nonces[2] != commitmentHex {
				t.Fatalf("nonces[2] = %q, want plain hex(C) %q", nonces[2], commitmentHex)
			}
			if tc.launchConfigNonce != nil && nonces[3] != hex.EncodeToString(tc.launchConfigNonce) {
				t.Fatalf("nonces[3] = %q, want launch-config nonce %q", nonces[3], hex.EncodeToString(tc.launchConfigNonce))
			}
			if nonces[len(nonces)-1] != wantLabelled {
				t.Fatalf("last nonce = %q, want labelled entry %q (all: %v)", nonces[len(nonces)-1], wantLabelled, nonces)
			}
			labelledMatches := 0
			prefixMatches := 0
			for _, entry := range nonces {
				if entry == wantLabelled {
					labelledMatches++
				}
				if strings.HasPrefix(entry, "rkv1") {
					prefixMatches++
				}
			}
			if labelledMatches != 1 || prefixMatches != 1 {
				t.Fatalf("labelledMatches=%d prefixMatches=%d, want 1 each: %v", labelledMatches, prefixMatches, nonces)
			}
		})
	}
}

func TestReceiptKeyRequestKeepsTheAudienceAndTokenType(t *testing.T) {
	// Verifiers pin the audience. The receipt-key request and the live request
	// ask for the same one, which is why the labelled entry has to exist.
	commitment := sha256.Sum256([]byte("receipt-key"))
	launchConfigNonce := sha256.Sum256([]byte("launch-config"))
	for _, nonce := range [][]byte{nil, launchConfigNonce[:]} {
		req, err := buildTokenRequest([]byte("leaf"), []byte("devices"), nonce, nil, commitment[:])
		if err != nil {
			t.Fatalf("buildTokenRequest: %v", err)
		}
		if req.Audience != "quill-cloud" || req.TokenType != "OIDC" {
			t.Fatalf("audience=%q token type=%q, want quill-cloud / OIDC", req.Audience, req.TokenType)
		}
		leafFP := sha256.Sum256([]byte("leaf"))
		deviceHash := sha256.Sum256([]byte("devices"))
		want := []string{
			hex.EncodeToString(leafFP[:]),
			hex.EncodeToString(deviceHash[:]),
			hex.EncodeToString(commitment[:]),
		}
		if nonce != nil {
			want = append(want, hex.EncodeToString(nonce))
		}
		want = append(want, receiptKeyNoncePrefix+hex.EncodeToString(commitment[:]))
		if !slices.Equal(req.Nonces, want) {
			t.Fatalf("Nonces = %v, want exactly %v", req.Nonces, want)
		}
	}
}

func TestReceiptKeyRequestAddsNoEntryForEmptyNonceOrChannelBinding(t *testing.T) {
	leafDER := []byte("leaf")
	deviceBlob := []byte("devices")
	leafFP := sha256.Sum256(leafDER)
	deviceHash := sha256.Sum256(deviceBlob)
	commitment := sha256.Sum256(append([]byte("inference-receipt-key-v1\x00"), bytes.Repeat([]byte{0xab}, 32)...))
	commitmentHex := hex.EncodeToString(commitment[:])
	want := []string{
		hex.EncodeToString(leafFP[:]),
		hex.EncodeToString(deviceHash[:]),
		commitmentHex,
		"rkv1" + commitmentHex,
	}
	for _, nonce := range [][]byte{nil, {}} {
		for _, channelBinding := range [][]byte{nil, {}} {
			req, err := buildTokenRequest(leafDER, deviceBlob, nonce, channelBinding, commitment[:])
			if err != nil {
				t.Fatalf("buildTokenRequest(nonce nil=%v, channel binding nil=%v): %v", nonce == nil, channelBinding == nil, err)
			}
			if !slices.Equal(req.Nonces, want) {
				t.Fatalf("nonce nil=%v, channel binding nil=%v: Nonces = %q, want exactly %q", nonce == nil, channelBinding == nil, req.Nonces, want)
			}
		}
	}
}

func TestRequestKeepsAOneByteNonceOrChannelBinding(t *testing.T) {
	// The builder leaves out only EMPTY inputs. One byte is not empty: its
	// hex entry is sent, in its usual place. (Confidential Space, not this
	// code, refuses an entry that short.)
	leafDER := []byte("leaf")
	deviceBlob := []byte("devices")
	leafFP := sha256.Sum256(leafDER)
	deviceHash := sha256.Sum256(deviceBlob)
	leafHex := hex.EncodeToString(leafFP[:])
	deviceHex := hex.EncodeToString(deviceHash[:])
	commitment := sha256.Sum256(append([]byte("inference-receipt-key-v1\x00"), bytes.Repeat([]byte{0xab}, 32)...))
	commitmentHex := hex.EncodeToString(commitment[:])
	for _, tc := range []struct {
		name           string
		nonce          []byte
		channelBinding []byte
		receiptKeyFP   []byte
		want           []string
	}{
		{name: "one-byte channel binding", channelBinding: []byte{0x0a}, want: []string{leafHex, deviceHex, "0a"}},
		{name: "one-byte nonce", nonce: []byte{0x0b}, want: []string{leafHex, deviceHex, "0b"}},
		{name: "both", nonce: []byte{0x0b}, channelBinding: []byte{0x0a}, want: []string{leafHex, deviceHex, "0a", "0b"}},
		{
			name:           "both, with a receipt key",
			nonce:          []byte{0x0b},
			channelBinding: []byte{0x0a},
			receiptKeyFP:   commitment[:],
			want:           []string{leafHex, deviceHex, "0a", commitmentHex, "0b", "rkv1" + commitmentHex},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := buildTokenRequest(leafDER, deviceBlob, tc.nonce, tc.channelBinding, tc.receiptKeyFP)
			if err != nil {
				t.Fatalf("buildTokenRequest: %v", err)
			}
			if !slices.Equal(req.Nonces, tc.want) {
				t.Fatalf("Nonces = %q, want exactly %q", req.Nonces, tc.want)
			}
		})
	}
}

func TestRequestHashesNilAndEmptyLeafAndDeviceInputs(t *testing.T) {
	// The first two entries are SHA-256 of the leaf certificate and of the
	// device-key list, whatever those inputs are. A nil or empty input hashes
	// to SHA-256 of nothing, which is written out here.
	const sha256OfNothing = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	leafFP := sha256.Sum256([]byte("leaf"))
	deviceHash := sha256.Sum256([]byte("devices"))
	leafHex := hex.EncodeToString(leafFP[:])
	deviceHex := hex.EncodeToString(deviceHash[:])
	commitment := sha256.Sum256(append([]byte("inference-receipt-key-v1\x00"), bytes.Repeat([]byte{0xab}, 32)...))
	commitmentHex := hex.EncodeToString(commitment[:])
	for _, tc := range []struct {
		name       string
		leafDER    []byte
		deviceBlob []byte
		wantLeaf   string
		wantDevice string
	}{
		{name: "nil leaf and nil device list", wantLeaf: sha256OfNothing, wantDevice: sha256OfNothing},
		{name: "empty leaf and empty device list", leafDER: []byte{}, deviceBlob: []byte{}, wantLeaf: sha256OfNothing, wantDevice: sha256OfNothing},
		{name: "nil leaf", deviceBlob: []byte("devices"), wantLeaf: sha256OfNothing, wantDevice: deviceHex},
		{name: "empty leaf", leafDER: []byte{}, deviceBlob: []byte("devices"), wantLeaf: sha256OfNothing, wantDevice: deviceHex},
		{name: "nil device list", leafDER: []byte("leaf"), wantLeaf: leafHex, wantDevice: sha256OfNothing},
		{name: "empty device list", leafDER: []byte("leaf"), deviceBlob: []byte{}, wantLeaf: leafHex, wantDevice: sha256OfNothing},
		{name: "neither nil nor empty", leafDER: []byte("leaf"), deviceBlob: []byte("devices"), wantLeaf: leafHex, wantDevice: deviceHex},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live, err := buildTokenRequest(tc.leafDER, tc.deviceBlob, nil, nil, nil)
			if err != nil {
				t.Fatalf("buildTokenRequest without a receipt key: %v", err)
			}
			if want := []string{tc.wantLeaf, tc.wantDevice}; !slices.Equal(live.Nonces, want) {
				t.Fatalf("without a receipt key: Nonces = %q, want exactly %q", live.Nonces, want)
			}
			receipt, err := buildTokenRequest(tc.leafDER, tc.deviceBlob, nil, nil, commitment[:])
			if err != nil {
				t.Fatalf("buildTokenRequest with a receipt key: %v", err)
			}
			if want := []string{tc.wantLeaf, tc.wantDevice, commitmentHex, "rkv1" + commitmentHex}; !slices.Equal(receipt.Nonces, want) {
				t.Fatalf("with a receipt key: Nonces = %q, want exactly %q", receipt.Nonces, want)
			}
		})
	}
}

func TestReceiptKeyFingerprintRequires32Bytes(t *testing.T) {
	oldRequestToken := requestToken
	defer func() { requestToken = oldRequestToken }()
	requestToken = func(_ context.Context, _ []byte) ([]byte, error) {
		t.Fatal("requestToken must not be called for invalid receiptKeyFP length")
		return nil, nil
	}

	for _, tc := range []struct {
		name string
		fp   []byte
	}{
		{name: "empty non-nil", fp: []byte{}},
		{name: "1 byte", fp: []byte{0x01}},
		{name: "31 bytes", fp: bytes.Repeat([]byte{0x02}, sha256.Size-1)},
		{name: "33 bytes", fp: bytes.Repeat([]byte{0x03}, sha256.Size+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := buildTokenRequest([]byte("leaf"), []byte("devices"), nil, nil, tc.fp)
			if err == nil {
				t.Fatalf("buildTokenRequest accepted %d-byte receiptKeyFP", len(tc.fp))
			}
			if !strings.Contains(err.Error(), "must be 32 bytes") {
				t.Fatalf("error %q does not name the required length", err)
			}
			// Get and GetContext hand the refusal on as it is. It is not
			// reported as an issuer that could not be reached, which callers
			// answer with a 503 worth retrying.
			refusedAsItIs := func(what string, document []byte, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s accepted %d-byte receiptKeyFP", what, len(tc.fp))
				}
				if document != nil {
					t.Fatalf("%s returned a document beside its error: %q", what, document)
				}
				if err.Error() != "attestation/gcp: receipt key fingerprint must be 32 bytes" {
					t.Fatalf("%s error = %q, want the length refusal itself", what, err)
				}
				if errors.Is(err, ErrIssuerUnavailable) {
					t.Fatalf("%s reported the length refusal as an unavailable issuer: %v", what, err)
				}
			}
			document, err := Get([]byte("leaf"), []byte("devices"), nil, nil, tc.fp)
			refusedAsItIs("Get", document, err)
			document, err = GetContext(t.Context(), []byte("leaf"), []byte("devices"), nil, nil, tc.fp)
			refusedAsItIs("GetContext", document, err)
			// The length rule does not depend on what else is in the request.
			launchConfig := bytes.Repeat([]byte{0x07}, sha256.Size)
			exporter := bytes.Repeat([]byte{0x42}, sha256.Size)
			for _, other := range []struct {
				name           string
				nonce          []byte
				channelBinding []byte
			}{
				{name: "with a nonce", nonce: launchConfig},
				{name: "with a channel binding", channelBinding: exporter},
				{name: "with both", nonce: launchConfig, channelBinding: exporter},
			} {
				if _, err := buildTokenRequest([]byte("leaf"), []byte("devices"), other.nonce, other.channelBinding, tc.fp); err == nil {
					t.Fatalf("buildTokenRequest %s accepted %d-byte receiptKeyFP", other.name, len(tc.fp))
				}
				document, err := Get([]byte("leaf"), []byte("devices"), other.nonce, other.channelBinding, tc.fp)
				refusedAsItIs("Get "+other.name, document, err)
				document, err = GetContext(t.Context(), []byte("leaf"), []byte("devices"), other.nonce, other.channelBinding, tc.fp)
				refusedAsItIs("GetContext "+other.name, document, err)
			}
		})
	}
}

func TestLiveRequestNoncesAreAlwaysLowercaseHexAndNeverLabelled(t *testing.T) {
	leafDER := []byte("leaf")
	deviceBlob := []byte("devices")
	exporter := bytes.Repeat([]byte{0x42}, sha256.Size)
	leafFP := sha256.Sum256(leafDER)
	deviceHash := sha256.Sum256(deviceBlob)
	hexOnly := regexp.MustCompile(`^[0-9a-f]+$`)

	pubKey := bytes.Repeat([]byte{0xab}, 32)
	realCommitment := sha256.Sum256(append([]byte("inference-receipt-key-v1\x00"), pubKey...))
	labelledText := "rkv1" + hex.EncodeToString(realCommitment[:])
	labelledFirst37 := []byte(labelledText[:37])

	edgeCases := [][]byte{
		nil,
		{}, // empty but not nil: adds no entry, like nil
		{0x00},
		{0xff},
		[]byte("rkv1"),
		labelledFirst37,
		realCommitment[:],
		bytes.Repeat([]byte{0x00}, 37),
		bytes.Repeat([]byte{0xff}, 37),
		[]byte("rkv1" + "0123456789abcdef0123456789abcdef0"),
	}

	rng := rand.New(rand.NewPCG(0x524b5631, 0x20261205)) // #nosec G404 -- fixed test inputs, not a secret.
	const randomCount = 3000
	callerNonces := make([][]byte, 0, len(edgeCases)+randomCount)
	callerNonces = append(callerNonces, edgeCases...)
	for range randomCount {
		n := 1 + rng.IntN(37)
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = byte(rng.Uint32())
		}
		callerNonces = append(callerNonces, buf)
	}

	for _, channelBinding := range [][]byte{nil, {}, exporter} {
		for caseIdx, callerNonce := range callerNonces {
			req, err := buildTokenRequest(leafDER, deviceBlob, callerNonce, channelBinding, nil)
			if err != nil {
				t.Fatalf("case %d (cb=%v, len=%d): buildTokenRequest: %v", caseIdx, channelBinding != nil, len(callerNonce), err)
			}
			if len(req.Nonces) > 6 {
				t.Fatalf("case %d: len(Nonces) = %d exceeds 6", caseIdx, len(req.Nonces))
			}
			// The whole request, not only the alphabet of what survived: a
			// builder that silently dropped the caller's nonce, or asked for
			// another audience, would still produce nothing but hex.
			want := []string{hex.EncodeToString(leafFP[:]), hex.EncodeToString(deviceHash[:])}
			if len(channelBinding) > 0 {
				want = append(want, hex.EncodeToString(channelBinding))
			}
			if len(callerNonce) > 0 {
				want = append(want, hex.EncodeToString(callerNonce))
			}
			if !slices.Equal(req.Nonces, want) {
				t.Fatalf("case %d (cb=%v, nonce=%x): Nonces = %v, want exactly %v", caseIdx, channelBinding != nil, callerNonce, req.Nonces, want)
			}
			if req.Audience != "quill-cloud" || req.TokenType != "OIDC" {
				t.Fatalf("case %d: audience=%q token type=%q, want quill-cloud / OIDC", caseIdx, req.Audience, req.TokenType)
			}
			for slot, entry := range req.Nonces {
				if !hexOnly.MatchString(entry) {
					t.Fatalf("case %d (cb=%v, nonce=%x) slot %d = %q is not lowercase hex", caseIdx, channelBinding != nil, callerNonce, slot, entry)
				}
				if strings.HasPrefix(entry, receiptKeyNoncePrefix) || strings.HasPrefix(entry, "rkv1") {
					t.Fatalf("case %d (cb=%v, nonce=%x) slot %d = %q starts with receipt-key label", caseIdx, channelBinding != nil, callerNonce, slot, entry)
				}
			}
		}
	}
}

func TestGetSerializesLauncherTokenRequests(t *testing.T) {
	oldRequestToken := requestToken
	defer func() { requestToken = oldRequestToken }()

	var active atomic.Int32
	var calls atomic.Int32
	started := make(chan struct{}, 2)
	release := make(chan struct{}, 2)
	requestToken = func(_ context.Context, _ []byte) ([]byte, error) {
		if got := active.Add(1); got != 1 {
			t.Errorf("concurrent launcher token requests = %d, want 1", got)
		}
		defer active.Add(-1)
		calls.Add(1)
		started <- struct{}{}
		<-release
		return []byte("token"), nil
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	callGet := func(nonce string) {
		defer wg.Done()
		_, err := Get([]byte("leaf"), []byte("devices"), []byte(nonce), []byte("exporter"), nil)
		errs <- err
	}

	wg.Add(1)
	go callGet("first")
	<-started
	wg.Add(1)
	go callGet("second")

	select {
	case <-started:
		t.Fatal("second token request entered launcher before first completed")
	case <-time.After(100 * time.Millisecond):
	}
	release <- struct{}{}
	<-started
	release <- struct{}{}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("launcher calls = %d, want 2 distinct nonce-bound tokens", got)
	}
}

func TestMintOIDCTokenUsesSTSAudienceWithoutCallerContent(t *testing.T) {
	oldRequestToken := requestToken
	defer func() { requestToken = oldRequestToken }()

	requestToken = func(_ context.Context, body []byte) ([]byte, error) {
		var request tokenRequest
		if err := json.Unmarshal(body, &request); err != nil {
			t.Fatalf("unmarshal request: %v", err)
		}
		if request.Audience != "https://sts.googleapis.com" || request.TokenType != "OIDC" || len(request.Nonces) != 0 {
			t.Fatalf("request = %#v", request)
		}
		return []byte("attestation-jwt"), nil
	}
	token, err := MintOIDCToken(t.Context(), "https://sts.googleapis.com")
	if err != nil {
		t.Fatalf("MintOIDCToken: %v", err)
	}
	if string(token) != "attestation-jwt" {
		t.Fatalf("token = %q", token)
	}
}

func TestTokenRequestsUseTheLauncherFieldNamesOnTheWire(t *testing.T) {
	// The launcher reads "audience", "token_type" and "nonces". Decode the
	// bytes actually sent into a plain map, never into the production struct:
	// a renamed JSON tag is followed by a decoder built from the same struct,
	// so the other tests in this file cannot see it.
	oldRequestToken := requestToken
	defer func() { requestToken = oldRequestToken }()

	var sent []byte
	requestToken = func(_ context.Context, body []byte) ([]byte, error) {
		sent = append([]byte(nil), body...)
		return []byte("attestation-jwt"), nil
	}

	leafDER := []byte("leaf")
	deviceBlob := []byte("devices")
	leafFP := sha256.Sum256(leafDER)
	deviceHash := sha256.Sum256(deviceBlob)
	commitment := sha256.Sum256([]byte("receipt-key"))
	commitmentHex := hex.EncodeToString(commitment[:])
	exporter := bytes.Repeat([]byte{0x5a}, 32)
	callerNonce := bytes.Repeat([]byte{0xc3}, 32)

	check := func(t *testing.T, wantAudience string, wantNonces []string) {
		t.Helper()
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(sent, &fields); err != nil {
			t.Fatalf("sent body %q is not a JSON object: %v", sent, err)
		}
		wantKeys := []string{"audience", "token_type"}
		if wantNonces != nil {
			wantKeys = append(wantKeys, "nonces")
		}
		gotKeys := make([]string, 0, len(fields))
		for key := range fields {
			gotKeys = append(gotKeys, key)
		}
		slices.Sort(gotKeys)
		slices.Sort(wantKeys)
		if !slices.Equal(gotKeys, wantKeys) {
			t.Fatalf("sent fields = %v, want exactly %v; body %s", gotKeys, wantKeys, sent)
		}
		var audience, tokenType string
		if err := json.Unmarshal(fields["audience"], &audience); err != nil || audience != wantAudience {
			t.Fatalf("audience = %s (err %v), want %q; body %s", fields["audience"], err, wantAudience, sent)
		}
		if err := json.Unmarshal(fields["token_type"], &tokenType); err != nil || tokenType != "OIDC" {
			t.Fatalf("token_type = %s (err %v), want \"OIDC\"; body %s", fields["token_type"], err, sent)
		}
		if wantNonces == nil {
			return
		}
		var nonces []string
		if err := json.Unmarshal(fields["nonces"], &nonces); err != nil {
			t.Fatalf("nonces = %s is not a list of strings: %v", fields["nonces"], err)
		}
		if !slices.Equal(nonces, wantNonces) {
			t.Fatalf("nonces = %q, want exactly %q", nonces, wantNonces)
		}
	}

	t.Run("receipt-key request", func(t *testing.T) {
		sent = nil
		if _, err := Get(leafDER, deviceBlob, nil, nil, commitment[:]); err != nil {
			t.Fatalf("Get: %v", err)
		}
		check(t, "quill-cloud", []string{
			hex.EncodeToString(leafFP[:]),
			hex.EncodeToString(deviceHash[:]),
			commitmentHex,
			"rkv1" + commitmentHex,
		})
	})
	t.Run("live request", func(t *testing.T) {
		sent = nil
		if _, err := Get(leafDER, deviceBlob, callerNonce, exporter, nil); err != nil {
			t.Fatalf("Get: %v", err)
		}
		check(t, "quill-cloud", []string{
			hex.EncodeToString(leafFP[:]),
			hex.EncodeToString(deviceHash[:]),
			hex.EncodeToString(exporter),
			hex.EncodeToString(callerNonce),
		})
	})
	t.Run("workload-identity request", func(t *testing.T) {
		sent = nil
		if _, err := MintOIDCToken(t.Context(), "https://sts.googleapis.com"); err != nil {
			t.Fatalf("MintOIDCToken: %v", err)
		}
		check(t, "https://sts.googleapis.com", nil)
	})
}

func getWithCapturedNonces(t *testing.T, leafDER, deviceBlob, nonce, channelBinding, receiptKeyFP []byte) []byte {
	t.Helper()
	oldRequestToken := requestToken
	defer func() { requestToken = oldRequestToken }()

	requestToken = func(_ context.Context, body []byte) ([]byte, error) {
		var req tokenRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("unmarshal token request: %v", err)
		}
		return fakeJWT(t, req.Nonces), nil
	}

	token, err := Get(leafDER, deviceBlob, nonce, channelBinding, receiptKeyFP)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	return token
}

func fakeJWT(t *testing.T, nonces []string) []byte {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "none"})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payload, err := json.Marshal(map[string][]string{"eat_nonce": nonces})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return []byte(base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload) + ".sig")
}

func fakeJWTNonces(t *testing.T, token []byte) []string {
	t.Helper()
	parts := strings.Split(string(token), ".")
	if len(parts) != 3 {
		t.Fatalf("fake JWT has %d parts: %q", len(parts), token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var decoded struct {
		Nonces []string `json:"eat_nonce"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return decoded.Nonces
}
