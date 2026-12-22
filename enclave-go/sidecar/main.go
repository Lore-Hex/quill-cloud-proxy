// attest-sidecar: V3-verified TLS public-key fingerprint provider.
//
// Why this binary exists at all
// =============================
//
// Tinfoil's full attestation chain is verified by importing
// github.com/tinfoilsh/tinfoil-go/verify (V3 offline verifier). The vendored
// github.com/tinfoilsh/tinfoil-go/verifier v0.12.0 is retained only for
// custody list verification, Privatemode release verification, and historical
// verification of legacy v2 receipt staples (which may still fetch Sigstore
// trust material and AMD VCEK certificates).
// Their transitive deps (sigstore-go, go-tuf/v2, certificate-transparency-go,
// transparency-dev/merkle, otel, grpc, protobuf, sigstore/rekor, ...) are
// large enough that linking them into the MAIN enclave-go binary corrupted its
// vsock+TLS request loop — every request started returning HTTP 400 "could not
// read request" within minutes of rollout (deploy 25592563258), tripping the
// canary at 2-min consecutive-down. We rolled that revision back.
//
// This sidecar isolates that heavy verification chain into its own Go 1.27.5
// module with its own go.mod, so none of those packages get linked into the
// main enclave's symbol table and the main enclave keeps its Go 1.26.12
// toolchain. If the verifier is unavailable, only Tinfoil routes fail; the
// main enclave remains available for other providers and never sends Tinfoil
// request bytes under a single-source downgrade.
//
// What this binary does
// =====================
//
//  1. On startup and every reverifyInterval (10m by default), runs V3
//     verification:
//     * Generates a fresh 32-byte challenge nonce and fetches
//     https://<enclaveHost>/.well-known/tinfoil-attestation?nonce=<hex>
//     through the platform transport (allowlisted parent-vsock pipe on AWS
//     Nitro, direct TLS on GCP/Azure).
//     * Runs tinfoil-go's offline verify.Verifier.VerifyV3At against embedded
//     AMD/Intel/Sigstore/Tinfoil trust roots, pinned to
//     tinfoilsh/confidential-model-router, verifying the nonce/hash/quote
//     bindings, code/config provenance, hardware endorsement chain, and
//     freshness witnesses.
//     * Extracts the endorsed "tls" SPKI SHA-256 fingerprint, optional "hpke"
//     public key, verified code digest, and bounds ExpiresAt by
//     min(now+reverifyInterval+gracePeriod, FreshnessExpiresAt).
//     * Rejects any non-V3 response or V3 verification failure (fail closed;
//     no v2 fallback).
//
//  2. Caches the verified fingerprint, policy, and bounded staple evidence and
//     serves them over a Unix socket (default @tinfoil-attest).
//
//  3. Exponential-backoff retry on Verify failures. A failed latest Verify
//     attempt immediately makes the endpoint unavailable, even when an older
//     proof has not reached ExpiresAt. Old values are also never served past
//     ExpiresAt.
//
// How the main enclave uses it
// ============================
//
// internal/llm/tinfoil_attest.go (in the main enclave) does TWO
// independent nonced fetches of the attestation document:
//
//   - rawFP      — its own stdlib-only strict parse of /.well-known/...?nonce=...
//   - verifiedFP — this sidecar's full-chain-verified value
//
// and refuses any tinfoil request where rawFP != verifiedFP or their verified
// policies disagree. The cross-check defends against an attacker who owns one
// network leg (one fetch sees a forged report) but not both, and against a
// compromised sidecar that lies about its verification result.
//
// Trust properties summary
// ========================
//
//   - MITM on either path alone → caught (the other path disagrees).
//   - Compromised sidecar that returns wrong FP → caught (rawFP from
//     in-process disagrees).
//   - Compromised sidecar that fails-open by returning the rawFP →
//     this binary doesn't see rawFP, so it can't pretend to have
//     verified what it didn't. A missing sidecar result makes the main
//     enclave refuse the Tinfoil route.
//   - Compromised process running this sidecar's code in-place →
//     same threat model as the main enclave being compromised; the
//     cross-check doesn't help, but Confidential Space's hardware
//     attestation does (a different layer).
//
// What this design assumes does NOT happen
// ========================================
//
// The cross-check is single-leg defense-in-depth. It does NOT defend
// against an attacker who simultaneously breaches MULTIPLE independent
// organizations' infrastructure on a coordinated timeline:
//
//	(a) ships a malicious version of THIS binary in our published
//	    enclave image (= compromise our build pipeline / Artifact
//	    Registry), AND
//	(b) modifies the data GitHub serves for tinfoilsh/confidential-
//	    model-router release Sigstore bundles, so a Verify chain run
//	    against the forged data still produces a valid signature, AND
//	(c) makes either inference.tinfoil.sh's .well-known endpoint or
//	    our network leg to it serve a matching forged SEV-SNP report
//
// That requires coordinated breaches of us, GitHub, and tinfoil/AMD
// at once — out of scope for this design. AMD's signing key is the
// hard floor: forging a SEV-SNP report requires it, and CPU-resident
// keys are not extractable.
//
// Note that the "malicious sidecar binary" leg above is specifically
// a SUPPLY-CHAIN attack on our build, not a runtime disk-write. The
// running /attest-sidecar binary is part of our Confidential Space
// container image, so its bytes are sealed into the same SEV-SNP
// measurement that anyone calling our enclave's /attestation
// endpoint already verifies. A runtime swap inside the enclave VM
// is blocked by the TEE; a supply-chain swap shows up as a measured-
// boot mismatch that downstream attestation verifiers (including
// tinfoil's own clients of US, if they do dual-source on us) catch.
// See enclave-go/internal/llm/tinfoil_attest.go for the full
// threat-model write-up on the consumer side.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	tinfoilverify "github.com/tinfoilsh/tinfoil-go/verify"
	tinfoildoc "github.com/tinfoilsh/tinfoil-go/verify/document"
	tinfoilmeas "github.com/tinfoilsh/tinfoil-go/verify/measurement"
)

const (
	defaultEnclaveHost = "inference.tinfoil.sh"
	defaultCodeRepo    = "tinfoilsh/confidential-model-router"

	tinfoilV3VerificationPolicy = "tinfoil-v3-dual-source-v1"

	tinfoilAttestPath          = "/.well-known/tinfoil-attestation"
	tinfoilMaxAttestationBytes = 4 << 20
	tinfoilFetchTimeout        = 30 * time.Second

	sevSnpReportSize = 1184

	// Default Unix-socket path. Override via -socket. Use "@<name>" for
	// a Linux abstract socket (no filesystem entry — useful when the
	// runtime image is FROM scratch and /run isn't writable).
	defaultSocketPath = "@tinfoil-attest"

	// How often to re-run the full verification chain. Tinfoil's
	// release cadence is on the order of days; 10 min picks up cert
	// rotation + new binary releases within bounded time without
	// burning Sigstore/GitHub roundtrips.
	defaultReverifyInterval = 10 * time.Minute

	// On verify failure, retry with exponential backoff. Bounded so
	// we don't drift into hour-long gaps while the network is sad.
	initialBackoff = 2 * time.Second
	maxBackoff     = 1 * time.Minute

	// Scheduling buffer beyond reverifyInterval. An explicit failed reverify
	// still invalidates the proof immediately; this buffer only prevents timer
	// and request scheduling jitter from expiring a healthy proof mid-refresh.
	gracePeriod = 5 * time.Minute
)

type verifiedPayload struct {
	Policy          string          `json:"policy,omitempty"`
	Evidence        json.RawMessage `json:"evidence,omitempty"`
	FP              string          `json:"fp"`          // hex sha256 of TLS pubkey DER
	HPKEPubkey      string          `json:"hpke_pubkey"` // hex, HPKE public key if present
	CodeDigest      string          `json:"code_digest"` // verified code/runtime digest
	CodeFingerprint string          `json:"code_fp"`     // measurement fingerprint
	EnclaveFP       string          `json:"enclave_fp"`  // enclave measurement fingerprint
	VerifiedAt      time.Time       `json:"verified_at"`
	ExpiresAt       time.Time       `json:"expires_at"`
}

type tinfoilV3Evidence struct {
	Format     string    `json:"format"`
	Document   string    `json:"document"`
	Nonce      string    `json:"nonce"`
	Digest     string    `json:"digest"`
	TLSKey     string    `json:"tls_spki_sha256"`
	VerifiedAt time.Time `json:"verified_at"`
}

type state struct {
	mu      sync.RWMutex
	current *verifiedPayload
	lastErr error
}

func (s *state) set(v *verifiedPayload, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v != nil {
		s.current = v
	}
	s.lastErr = err
}

// snapshot returns the current verified value only when the latest Verify
// attempt succeeded and the proof remains strictly before its expiration.
func (s *state) snapshot() (*verifiedPayload, error) {
	return s.snapshotAt(time.Now())
}

func (s *state) snapshotAt(now time.Time) (*verifiedPayload, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.lastErr != nil {
		return nil, fmt.Errorf("latest attestation verification failed: %w", s.lastErr)
	}
	if s.current == nil {
		return nil, errors.New("no successful verification yet")
	}
	if !now.Before(s.current.ExpiresAt) {
		return nil, fmt.Errorf("attestation expired at %s (last err: %v)", s.current.ExpiresAt.Format(time.RFC3339), s.lastErr)
	}
	out := *s.current
	return &out, nil
}

var (
	tinfoilV3VerifierOnce sync.Once
	tinfoilV3VerifierInst *tinfoilverify.Verifier
	tinfoilV3VerifierErr  error
)

func defaultTinfoilV3Verifier() (*tinfoilverify.Verifier, error) {
	tinfoilV3VerifierOnce.Do(func() {
		// Default ConfigTrust (nil) selects Tinfoil's public registry and
		// embedded AMD/Intel/Sigstore trust roots; zero Policy keeps the
		// default 7-day freshness bound and public artifact signing keys.
		tinfoilV3VerifierInst, tinfoilV3VerifierErr = tinfoilverify.NewVerifier(nil, tinfoilverify.Policy{})
	})
	return tinfoilV3VerifierInst, tinfoilV3VerifierErr
}

// tinfoilV3Pin matches upstream tinfoil-go/internal/router/router.go: Tinfoil
// owns the router name in both the GitHub repo (v2 collateral) and public
// config registry (v3 collateral) namespaces.
func tinfoilV3Pin(codeRepo string) tinfoilverify.Pin {
	return tinfoilverify.Pin{Repo: codeRepo, Project: codeRepo}
}

func fetchTinfoilAttestation(ctx context.Context, enclaveHost string, nonce []byte) ([]byte, error) {
	if strings.TrimSpace(enclaveHost) == "" {
		return nil, errors.New("tinfoil enclave host is empty")
	}
	if len(nonce) != tinfoildoc.NonceSize {
		return nil, fmt.Errorf("tinfoil nonce must be %d bytes, got %d", tinfoildoc.NonceSize, len(nonce))
	}
	fetchCtx, cancel := context.WithTimeout(ctx, tinfoilFetchTimeout)
	defer cancel()
	target := (&url.URL{
		Scheme:   "https",
		Host:     enclaveHost,
		Path:     tinfoilAttestPath,
		RawQuery: "nonce=" + hex.EncodeToString(nonce),
	}).String()
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("tinfoil attestation request: %w", err)
	}
	transport := http.DefaultTransport
	if tr, ok := transport.(*http.Transport); ok && tr != nil {
		cloned := tr.Clone()
		defer cloned.CloseIdleConnections()
		transport = cloned
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   tinfoilFetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("tinfoil attestation fetch: redirects are not allowed")
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("tinfoil attestation fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tinfoil attestation fetch: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, tinfoilMaxAttestationBytes+1))
	if err != nil {
		return nil, fmt.Errorf("tinfoil attestation read: %w", err)
	}
	if len(body) > tinfoilMaxAttestationBytes {
		return nil, fmt.Errorf("tinfoil attestation response exceeds %d bytes", tinfoilMaxAttestationBytes)
	}
	return body, nil
}

// peekAttestationFormat extracts the top-level "format" string from a JSON
// object while rejecting duplicate top-level keys.
func peekAttestationFormat(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("decode attestation json: %w", err)
	}
	if tok != json.Delim('{') {
		return "", errors.New("attestation document is not a JSON object")
	}
	seen := make(map[string]struct{})
	var format string
	var hasFormat bool
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return "", fmt.Errorf("decode attestation json key: %w", err)
		}
		key, ok := ktok.(string)
		if !ok {
			return "", errors.New("attestation json key is not a string")
		}
		if _, dup := seen[key]; dup {
			return "", fmt.Errorf("attestation json has duplicate key %q", key)
		}
		seen[key] = struct{}{}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return "", fmt.Errorf("decode attestation json field %q: %w", key, err)
		}
		if key == "format" {
			if err := json.Unmarshal(val, &format); err != nil {
				return "", fmt.Errorf("decode attestation format: %w", err)
			}
			hasFormat = true
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return "", errors.New("attestation json object truncated")
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", errors.New("trailing data after attestation json")
	}
	if !hasFormat || format == "" {
		return "", errors.New("attestation document missing format")
	}
	return format, nil
}

type tinfoilV3VerifiedResult struct {
	FP                 string
	HPKEPubkey         string
	CodeDigest         string
	CodeFingerprint    string
	EnclaveFP          string
	FreshnessExpiresAt time.Time
}

func verifyTinfoilV3Doc(docBytes, nonce []byte, codeRepo string, now time.Time) (*tinfoilV3VerifiedResult, error) {
	v, err := defaultTinfoilV3Verifier()
	if err != nil {
		return nil, fmt.Errorf("initialize tinfoil v3 verifier: %w", err)
	}
	report, err := v.VerifyV3At(docBytes, nonce, tinfoilV3Pin(codeRepo), now)
	if err != nil {
		return nil, err
	}
	if report == nil || report.VerifiedFacts == nil {
		return nil, errors.New("verify returned no verified facts")
	}
	facts := report.VerifiedFacts
	fp, ok := facts.TLSPublicKeyFP()
	if !ok || fp == "" {
		return nil, errors.New("verified document endorses no tls spki-fp-sha256/v1 key")
	}
	hpke, _ := facts.HPKEPublicKey()
	codeDigest := strings.TrimSpace(facts.CodeDigest())
	if codeDigest == "" {
		return nil, errors.New("verified document returned empty code digest")
	}
	return &tinfoilV3VerifiedResult{
		FP:                 fp,
		HPKEPubkey:         hpke,
		CodeDigest:         codeDigest,
		CodeFingerprint:    expectedMeasurementFingerprint(facts.CodeMeasurement()),
		EnclaveFP:          measurementFingerprint(facts.EnclaveMeasurement()),
		FreshnessExpiresAt: facts.FreshnessExpiresAt(),
	}, nil
}

func measurementFingerprint(m tinfoilmeas.Measurement) string {
	switch v := m.(type) {
	case tinfoilmeas.SEVSNP:
		sum := sha256.Sum256([]byte(v.Launch.String()))
		return hex.EncodeToString(sum[:])
	case tinfoilmeas.TDX:
		all := strings.Join([]string{
			v.MRTD.String(), v.RTMR0.String(), v.RTMR1.String(), v.RTMR2.String(), v.RTMR3.String(),
		}, "|")
		sum := sha256.Sum256([]byte(all))
		return hex.EncodeToString(sum[:])
	default:
		return ""
	}
}

func expectedMeasurementFingerprint(m tinfoilmeas.Expected) string {
	switch v := m.(type) {
	case tinfoilmeas.ExpectedSEVSNP:
		if v.Launch == nil {
			return ""
		}
		sum := sha256.Sum256([]byte(v.Launch.String()))
		return hex.EncodeToString(sum[:])
	case tinfoilmeas.ExpectedTDX:
		var parts []string
		for _, r := range []*tinfoilmeas.Register{v.MRTD, v.RTMR0, v.RTMR1, v.RTMR2, v.RTMR3} {
			if r != nil {
				parts = append(parts, r.String())
			}
		}
		if len(parts) == 0 {
			return ""
		}
		sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
		return hex.EncodeToString(sum[:])
	default:
		return ""
	}
}

// runVerify runs Tinfoil's V3 offline verification over a fresh nonced fetch.
// Any non-V3 response or verification failure fails closed.
func runVerify(enclaveHost, codeRepo string, reverifyInterval time.Duration) (*verifiedPayload, error) {
	return runVerifyWith(
		context.Background(),
		enclaveHost,
		codeRepo,
		reverifyInterval,
		tinfoildoc.RandomNonce,
		fetchTinfoilAttestation,
		verifyTinfoilV3Doc,
		time.Now,
	)
}

func runVerifyWith(
	ctx context.Context,
	enclaveHost string,
	codeRepo string,
	reverifyInterval time.Duration,
	genNonce func() ([]byte, error),
	fetchDoc func(ctx context.Context, host string, nonce []byte) ([]byte, error),
	verifyV3 func(docBytes, nonce []byte, codeRepo string, now time.Time) (*tinfoilV3VerifiedResult, error),
	nowFn func() time.Time,
) (*verifiedPayload, error) {
	nonce, err := genNonce()
	if err != nil {
		return nil, fmt.Errorf("tinfoil nonce: %w", err)
	}
	if len(nonce) != tinfoildoc.NonceSize {
		return nil, fmt.Errorf("tinfoil nonce must be %d bytes, got %d", tinfoildoc.NonceSize, len(nonce))
	}
	docBytes, err := fetchDoc(ctx, enclaveHost, nonce)
	if err != nil {
		return nil, err
	}
	format, err := peekAttestationFormat(docBytes)
	if err != nil {
		return nil, fmt.Errorf("tinfoil attestation format: %w", err)
	}
	if format != tinfoildoc.AttestationV3Format {
		return nil, fmt.Errorf("tinfoil verify: unsupported attestation format %q", format)
	}
	now := nowFn().UTC()
	res, err := verifyV3(docBytes, nonce, codeRepo, now)
	if err != nil {
		return nil, fmt.Errorf("tinfoil v3 verify: %w", err)
	}
	if res == nil || res.FP == "" {
		return nil, errors.New("tinfoil v3 verify returned no TLS fingerprint")
	}
	if strings.TrimSpace(res.CodeDigest) == "" {
		return nil, errors.New("tinfoil v3 verify returned empty code digest")
	}
	expiresAt := now.Add(reverifyInterval + gracePeriod)
	if !res.FreshnessExpiresAt.IsZero() && res.FreshnessExpiresAt.Before(expiresAt) {
		expiresAt = res.FreshnessExpiresAt
	}
	if !now.Before(expiresAt) {
		return nil, fmt.Errorf("tinfoil v3 verification already expired at %s", expiresAt.Format(time.RFC3339))
	}
	var evidence json.RawMessage
	if base64.StdEncoding.EncodedLen(len(docBytes)) < 1<<20 {
		evidence, err = json.Marshal(tinfoilV3Evidence{
			Format:     tinfoildoc.AttestationV3Format,
			Document:   base64.StdEncoding.EncodeToString(docBytes),
			Nonce:      hex.EncodeToString(nonce),
			Digest:     res.CodeDigest,
			TLSKey:     res.FP,
			VerifiedAt: now,
		})
		if err != nil {
			return nil, fmt.Errorf("marshal verified Tinfoil V3 evidence: %w", err)
		}
		if len(evidence) > 1<<20 {
			evidence = nil
		}
	}
	return &verifiedPayload{
		Policy:          tinfoilV3VerificationPolicy,
		Evidence:        evidence,
		FP:              res.FP,
		HPKEPubkey:      res.HPKEPubkey,
		CodeDigest:      res.CodeDigest,
		CodeFingerprint: res.CodeFingerprint,
		EnclaveFP:       res.EnclaveFP,
		VerifiedAt:      now,
		ExpiresAt:       expiresAt,
	}, nil
}

// nextReverifyDelay schedules the next verification at min(reverifyInterval,
// expiresAt - now - margin), where margin is min(gracePeriod, remaining/2),
// floored so a nearly-expired proof cannot cause a tight retry spin.
func nextReverifyDelay(now, expiresAt time.Time, reverifyInterval time.Duration) time.Duration {
	delay := reverifyInterval
	if !expiresAt.IsZero() {
		remaining := expiresAt.Sub(now)
		margin := gracePeriod
		if half := remaining / 2; half < margin {
			margin = half
		}
		beforeExpiry := remaining - margin
		if beforeExpiry < delay {
			delay = beforeExpiry
		}
	}
	minDelay := initialBackoff
	if reverifyInterval > 0 && reverifyInterval < minDelay {
		minDelay = reverifyInterval
	}
	if delay < minDelay {
		delay = minDelay
	}
	return delay
}

// reverifyLoop runs verify on a timer with exponential backoff on failure.
func reverifyLoop(ctx context.Context, s *state, enclaveHost, codeRepo string, reverifyInterval time.Duration) {
	backoff := initialBackoff
	for {
		v, err := runVerify(enclaveHost, codeRepo, reverifyInterval)
		s.set(v, err)
		if err != nil {
			log.Printf("verify failed: %v (next attempt in %s)", err, backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}
		backoff = initialBackoff
		wait := nextReverifyDelay(time.Now(), v.ExpiresAt, reverifyInterval)
		log.Printf("verify ok: policy=%s tls_fp=%s… code_digest=%s… expires=%s next_reverify=%s",
			v.Policy, truncate(v.FP, 16), truncate(v.CodeDigest, 12),
			v.ExpiresAt.Format(time.RFC3339), wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func main() {
	// Standalone verification never starts the enclave socket service.
	if len(os.Args) > 1 && os.Args[1] == "verify-staple" {
		if len(os.Args) != 4 {
			log.Fatal("usage: verify-staple SIGNED_POLICY SIGNED_EVIDENCE_SHA256 < encoded-staple")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if err := verifyStaple(ctx, os.Args[2], os.Args[3], os.Stdin); err != nil {
			log.Fatal(err)
		}
		fmt.Println("Provider evidence and receipt digest match. Receipt signature must be verified separately.")
		return
	}
	var (
		flagEnclaveHost   = flag.String("host", defaultEnclaveHost, "tinfoil enclave hostname")
		flagCodeRepo      = flag.String("repo", defaultCodeRepo, "tinfoil GitHub code repo")
		flagSocketPath    = flag.String("socket", defaultSocketPath, "Unix socket path; @-prefix means abstract socket")
		flagReverifyEvery = flag.Duration("reverify", defaultReverifyInterval, "how often to re-run full verify")
	)
	flag.Parse()

	log.SetPrefix("attest-sidecar: ")
	log.SetFlags(log.LstdFlags | log.LUTC | log.Lshortfile)
	log.Printf("starting; enclave=%s repo=%s socket=%s reverify=%s",
		*flagEnclaveHost, *flagCodeRepo, *flagSocketPath, *flagReverifyEvery)

	// AWS Nitro has no network interface and uses a parent-vsock byte pipe.
	// GCP Confidential Space has direct egress and must not attempt that AWS
	// path. Build tags select the transport without a runtime fallback.
	transportMode := installPlatformTransport()
	log.Printf("outbound verification transport=%s", transportMode)
	chutesAttestor, err := newChutesVerifier()
	if err != nil {
		log.Fatalf("initialize Chutes verifier: %v", err)
	}
	chutesVerifySlots := make(chan struct{}, 4)
	nearAIAttestor, err := newNearAIVerifier()
	if err != nil {
		log.Fatalf("initialize NEAR AI verifier: %v", err)
	}
	nearAIVerifySlots := make(chan struct{}, 4)
	custodyListAttestor := newCustodyListVerifier()
	privatemodeRelease := newPrivatemodeReleaseWatcher()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	s := &state{}
	go reverifyLoop(ctx, s, *flagEnclaveHost, *flagCodeRepo, *flagReverifyEvery)
	go custodyListAttestor.refreshLoop(ctx)
	startPrivatemodeRelease(ctx, privatemodeRelease, privatemodeAutoReleaseEnabled())

	// If using a path-based socket, remove any stale entry from a
	// crashed previous run. Abstract sockets (@-prefix) don't need
	// this — they go away with the process automatically.
	socket := *flagSocketPath
	if !strings.HasPrefix(socket, "@") {
		_ = os.Remove(socket)
	}
	rawListener, err := net.Listen("unix", socket)
	if err != nil {
		log.Fatalf("listen unix %s: %v", socket, err)
	}
	defer rawListener.Close()
	if !strings.HasPrefix(socket, "@") {
		// 0600: only the same UID (the main enclave runs as the same
		// uid as this sidecar in the Confidential Space VM) can read.
		if err := os.Chmod(socket, 0o600); err != nil {
			log.Printf("warn: chmod %s: %v", socket, err)
		}
	}
	// Wrap with a SO_PEERCRED-checking accept loop. Any peer whose UID
	// doesn't match our own gets dropped before http.Server even sees
	// the connection. With path-based sockets this is belt-and-
	// suspenders (the 0600 already enforces UID); with abstract
	// sockets (the default) it's the only filesystem-independent UID
	// enforcement we get, since abstract sockets bypass the
	// permission-bit check.
	listener := &uidEnforcingListener{
		Listener: rawListener,
		expected: os.Getuid(),
	}
	log.Printf("serving on unix:%s (uid_check=%d)", socket, listener.expected)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/verified-fp", func(w http.ResponseWriter, r *http.Request) {
		v, err := s.snapshot()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if r.URL.Query().Get("evidence") != "1" {
			v.Evidence = nil
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	})
	mux.HandleFunc("/verify-chutes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		select {
		case chutesVerifySlots <- struct{}{}:
			defer func() { <-chutesVerifySlots }()
		case <-r.Context().Done():
			http.Error(w, "verification canceled", http.StatusRequestTimeout)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, chutesMaxEvidenceBytes)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var request chutesVerificationRequest
		if err := decoder.Decode(&request); err != nil {
			http.Error(w, "invalid Chutes evidence request", http.StatusBadRequest)
			return
		}
		verified, err := chutesAttestor.verify(r.Context(), &request)
		if err != nil {
			log.Printf("chutes verification refused instance=%s reason=%v", truncate(request.Instance, 12), err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(verified)
	})
	mux.HandleFunc("/verify-near-ai", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		select {
		case nearAIVerifySlots <- struct{}{}:
			defer func() { <-nearAIVerifySlots }()
		case <-r.Context().Done():
			http.Error(w, "verification canceled", http.StatusRequestTimeout)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, nearAIMaxEvidenceBytes)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var request nearAIVerificationRequest
		if err := decoder.Decode(&request); err != nil {
			http.Error(w, "invalid NEAR AI evidence request", http.StatusBadRequest)
			return
		}
		verified, err := nearAIAttestor.verify(r.Context(), &request)
		if err != nil {
			log.Printf("near-ai verification refused model=%s domain=%s reason=%v", truncate(request.Model, 48), truncate(request.Domain, 64), err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(verified)
	})
	mux.HandleFunc("/verify-custody-list", custodyListAttestor.handle)
	mux.HandleFunc("/privatemode-release", privatemodeRelease.handle)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		log.Println("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
	log.Println("exited")
}

// uidEnforcingListener wraps a Unix socket listener and rejects any
// accepted connection whose peer process UID (read via SO_PEERCRED)
// doesn't match `expected`. Connections that fail the check are
// closed immediately, before any HTTP byte is read.
//
// Why: the abstract-socket bind path (`@tinfoil-attest`) doesn't have
// filesystem permission bits, so anyone in the same network namespace
// could connect. Inside Confidential Space the trust boundary is the
// whole VM and this is paranoia. Outside Confidential Space (e.g.
// shared-host development scenarios) it cuts off a real attack
// surface for free.
//
// On non-Linux builds (peerUID always errors), accepted connections
// are passed through unchanged — see peercred_other.go.
type uidEnforcingListener struct {
	net.Listener
	expected int
}

func (l *uidEnforcingListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := peerUID(c)
		if err != nil {
			// On non-Linux dev hosts we let everything through.
			// On Linux a real getsockopt error is exotic enough that
			// erring loudly + dropping the conn is the safer move.
			if isUnsupportedPeercred(err) {
				return c, nil
			}
			log.Printf("rejected connection: peercred lookup failed: %v", err)
			_ = c.Close()
			continue
		}
		if uid != l.expected {
			log.Printf("rejected connection: peer uid=%d expected=%d", uid, l.expected)
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

func isUnsupportedPeercred(err error) bool {
	return err != nil && strings.Contains(err.Error(), "only supported on Linux")
}

// privatemodeAutoReleaseEnabled reports whether automatic Privatemode release
// polling and GitHub trust-root refreshes are enabled. The measured
// QUILL_PRIVATEMODE_AUTO_RELEASE variable can only disable them ("off").
func privatemodeAutoReleaseEnabled() bool {
	return os.Getenv("QUILL_PRIVATEMODE_AUTO_RELEASE") != "off"
}

func startPrivatemodeRelease(ctx context.Context, watcher *privatemodeReleaseWatcher, enabled bool) {
	if !enabled {
		watcher.markDisabled()
		log.Printf("privatemode release: disabled by QUILL_PRIVATEMODE_AUTO_RELEASE=off")
		return
	}
	go watcher.root.refreshLoop(ctx)
	go watcher.pollLoop(ctx)
}
