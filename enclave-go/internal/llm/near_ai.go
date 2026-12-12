package llm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	nearAIAttestationMaxBytes = 8 << 20
	// nearAIAttestationTimeout is one budget shared by every attempt below and
	// the waits between them, and it is further capped by the request context.
	// More attempts never extend the time spent before inference.
	nearAIAttestationTimeout = 3 * time.Minute
	// nearAIAttestationAttempts bounds failed attempts other than routing
	// misses: transport errors, and refusals of an instance whose workload is
	// pinned. They are retried at once, each on a new connection.
	nearAIAttestationAttempts = 6
	// A pinned NEAR domain can route a connection to an instance outside the
	// pinned policy (a routing miss). Such a connection is discarded before any
	// prompt is sent, and the next attempt opens a new connection with a fresh
	// nonce and full verification.
	//
	// NEAR's front end does not choose an instance per connection. For
	// stretches of seconds to minutes it sends every new connection, on every
	// advertised address, to the same instance, so attempts made back to back
	// share one outcome. After the first miss the next attempt still goes out
	// at once, on the other address. Later misses wait first (see
	// nearAIMissDelay), so the attempts keep sampling the front end until the
	// pinned instance answers or the attestation deadline passes.
	// nearAIRoutingMissLimit only backstops that deadline.
	nearAIRoutingMissLimit = 48
	nearAIMaxMissDelay     = 5 * time.Second
)

var nearAIDirectDomains = map[string]string{
	"deepseek-ai/DeepSeek-V4-Flash":  "dsv4-flash.completions.near.ai",
	"google/gemma-4-31B-it":          "gemma-4-31b.completions.near.ai",
	"zai-org/GLM-5.1-FP8":            "glm-5-1.completions.near.ai",
	"z-ai/glm-5.2":                   "glm-5-2.completions.near.ai",
	"z-ai/glm-5.3-flash":             "glm-5-3-flash.completions.near.ai",
	"openai/gpt-oss-120b":            "gpt-oss-120b.completions.near.ai",
	"Qwen/Qwen3.6-27B-FP8":           "qwen3-6-27b.completions.near.ai",
	"Qwen/Qwen3.6-35B-A3B-FP8":       "qwen3-6-35b.completions.near.ai",
	"Qwen/Qwen3.8-27B":               "qwen3-8-27b.completions.near.ai",
	"Qwen/Qwen3-VL-30B-A3B-Instruct": "qwen3-vl-30b.completions.near.ai",
	"Qwen/Qwen3.5-122B-A10B":         "qwen35-122b.completions.near.ai",
}

var nearAIModelMap = map[string]string{
	"deepseek/deepseek-v4-flash":     "deepseek-ai/DeepSeek-V4-Flash",
	"google/gemma-4-31b-it":          "google/gemma-4-31B-it",
	"z-ai/glm-5.1":                   "zai-org/GLM-5.1-FP8",
	"z-ai/glm-5.2":                   "z-ai/glm-5.2",
	"z-ai/glm-5.3-flash":             "z-ai/glm-5.3-flash",
	"openai/gpt-oss-120b":            "openai/gpt-oss-120b",
	"qwen/qwen3.6-27b":               "Qwen/Qwen3.6-27B-FP8",
	"qwen/qwen3.6-35b-a3b":           "Qwen/Qwen3.6-35B-A3B-FP8",
	"qwen/qwen3.8-27b":               "Qwen/Qwen3.8-27B",
	"qwen/qwen3-vl-30b-a3b-instruct": "Qwen/Qwen3-VL-30B-A3B-Instruct",
	"qwen/qwen3.5-122b-a10b":         "Qwen/Qwen3.5-122B-A10B",
}

type nearAIClient struct {
	apiKey         string
	verifyEvidence func(context.Context, *nearAIEvidenceEnvelope) (*nearAIVerificationResult, error)
	openConnection func(string, int) (nearAIConnection, *http.Client, error)
	newNonce       func() (string, error)
	sleep          func(context.Context, time.Duration) error
	logf           func(string, ...any)
}

type nearAIConnection interface {
	Fingerprint() (string, error)
	Dials() int32
	CloseIdleConnections()
}

func newNearAI(apiKey string) *nearAIClient {
	return &nearAIClient{
		apiKey:         strings.TrimSpace(apiKey),
		verifyEvidence: verifyNearAIEvidenceWithSidecar,
		openConnection: func(domain string, attempt int) (nearAIConnection, *http.Client, error) {
			connection, client, err := newNearAISingleConnection(domain)
			if err == nil {
				connection.attempt = attempt
			}
			return connection, client, err
		},
		newNonce: nearAINonce,
		sleep:    sleepNearAIRetry,
		logf:     log.Printf,
	}
}

func (c *nearAIClient) InvokeStreaming(
	ctx context.Context,
	req *qtypes.OpenAIChatRequest,
	body *qtypes.AnthropicMessagesRequest,
	out io.Writer,
	options ...InvokeOptions,
) error {
	if strings.TrimSpace(c.apiKey) == "" {
		return errors.New("llm/near-ai: missing api key")
	}
	if req == nil {
		return errors.New("llm/near-ai: missing request")
	}
	option := firstOptions(options)
	upstreamModel := directModelID("near-ai", req.Model, option.UpstreamModel)
	domain := nearAIDirectDomains[upstreamModel]
	if domain == "" {
		return errors.New("llm/near-ai: authorized model has no pinned direct attested endpoint")
	}

	transport, httpc, err := c.openVerifiedConnection(ctx, upstreamModel, domain)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	// Once inference starts, never retry: the upstream may have consumed the
	// prompt or emitted output even if its response subsequently fails.
	return invokeOpenAICompatibleStreamingWithClient(
		ctx,
		httpc,
		"near-ai",
		"https://"+domain+"/v1",
		c.apiKey,
		req,
		body,
		out,
		upstreamModel,
		option.ProviderCacheScope,
	)
}

func (c *nearAIClient) openVerifiedConnection(ctx context.Context, upstreamModel, domain string) (nearAIConnection, *http.Client, error) {
	// Every attempt, including its dial, attestation fetch and sidecar
	// verification, runs under this one context. The loop therefore stops at
	// the earlier of the request's own cancellation (for example the caller's
	// first-byte budget) and nearAIAttestationTimeout, whatever the count.
	attestCtx, cancel := context.WithTimeout(ctx, nearAIAttestationTimeout)
	defer cancel()
	var lastErr error
	failures, misses, lastWasMiss := 0, 0, false
	for attempt := 0; ; attempt++ {
		if failures >= nearAIAttestationAttempts || misses >= nearAIRoutingMissLimit {
			return nil, nil, fmt.Errorf("llm/near-ai: no verified connection after %d attempts: %w", attempt, lastErr)
		}
		// No connection is open during the wait: the refused one was closed,
		// and the next is dialed only after the wait.
		if delay := nearAIMissDelay(misses); lastWasMiss && delay > 0 {
			if err := c.sleep(attestCtx, delay); err != nil {
				return nil, nil, nearAIRetriesStopped(err, attempt, lastErr)
			}
		}
		if err := attestCtx.Err(); err != nil {
			return nil, nil, nearAIRetriesStopped(err, attempt, lastErr)
		}
		nonce, err := c.newNonce()
		if err != nil {
			return nil, nil, err
		}
		transport, httpc, err := c.openConnection(domain, attempt)
		if err != nil {
			return nil, nil, err
		}
		evidence, err := fetchNearAIAttestation(attestCtx, httpc, c.apiKey, domain, nonce)
		if err != nil {
			transport.CloseIdleConnections()
			var transportError net.Error
			if errors.As(err, &transportError) && attestCtx.Err() == nil {
				c.logAttemptFailure(domain, attempt, "fetch", err)
				lastErr, lastWasMiss = err, false
				failures++
				continue
			}
			return nil, nil, err
		}
		fingerprint, err := transport.Fingerprint()
		if err != nil {
			transport.CloseIdleConnections()
			return nil, nil, err
		}
		if _, err := c.verifyEvidence(attestCtx, &nearAIEvidenceEnvelope{
			Model: upstreamModel, Domain: domain, Nonce: nonce,
			TLSFingerprint: fingerprint, Evidence: evidence,
		}); err != nil {
			// Mixed deployment pools can contain an unreviewed member.
			// Discard its connection; the next one needs a fresh nonce and
			// complete verification before it can receive any prompt. The
			// kind of refusal only sets when the next attempt starts.
			transport.CloseIdleConnections()
			c.logAttemptFailure(domain, attempt, "verify", err)
			lastErr, lastWasMiss = err, nearAIRoutingMiss(err)
			if lastWasMiss {
				misses++
			} else {
				failures++
			}
			continue
		}
		if transport.Dials() != 1 {
			transport.CloseIdleConnections()
			return nil, nil, errors.New("llm/near-ai: attested TLS connection changed before inference")
		}
		if err := attestCtx.Err(); err != nil {
			transport.CloseIdleConnections()
			return nil, nil, err
		}
		return transport, httpc, nil
	}
}

// nearAIMissDelay is the wait before the attempt that follows the given
// number of routing misses: none after the first (the next attempt uses the
// other address), then 1s, 2s and 4s, then nearAIMaxMissDelay.
func nearAIMissDelay(misses int) time.Duration {
	step := misses - 2
	if step < 0 {
		return 0
	}
	if step < 3 {
		return min(time.Second<<step, nearAIMaxMissDelay)
	}
	return nearAIMaxMissDelay
}

func sleepNearAIRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// nearAIRetriesStopped keeps the cancellation as the only wrapped cause and,
// when an attempt was already refused, adds that refusal's text for the log.
func nearAIRetriesStopped(err error, attempts int, lastErr error) error {
	if lastErr == nil {
		return err
	}
	return fmt.Errorf("llm/near-ai: no verified connection after %d attempts: %w (last refusal: %v)", attempts, err, lastErr)
}

// logAttemptFailure records which attempt failed. The sidecar still logs the
// refusal reason itself; this line adds the attempt number on the enclave side.
func (c *nearAIClient) logAttemptFailure(domain string, attempt int, stage string, err error) {
	if c.logf == nil {
		return
	}
	c.logf("near-ai.attest.attempt_failed domain=%q attempt=%d stage=%s routing_miss=%t err=%q",
		domain, attempt+1, stage, nearAIRoutingMiss(err), err.Error())
}

func nearAINonce() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("llm/near-ai: generate attestation nonce: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

func fetchNearAIAttestation(
	ctx context.Context,
	httpc *http.Client,
	apiKey, domain, nonce string,
) (json.RawMessage, error) {
	query := url.Values{
		"include_tls_fingerprint": []string{"true"},
		"nonce":                   []string{nonce},
		"signing_algo":            []string{"ed25519"},
	}
	endpoint := "https://" + domain + "/v1/attestation/report?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "TrustedRouter-Attestation/1.0")
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("llm/near-ai: fetch direct attestation: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("llm/near-ai: direct attestation returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, nearAIAttestationMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("llm/near-ai: read direct attestation: %w", err)
	}
	if len(raw) > nearAIAttestationMaxBytes {
		return nil, errors.New("llm/near-ai: direct attestation exceeded size limit")
	}
	if !json.Valid(raw) {
		return nil, errors.New("llm/near-ai: direct attestation was not JSON")
	}
	return raw, nil
}

// attestedSingleConnection carries one TLS connection to a provider whose
// attestation binds that connection's TLS key. It captures the key on the
// first dial and refuses a second dial, so every byte sent through its client
// goes over the connection that was verified.
type attestedSingleConnection struct {
	label       string
	checked     *sendcheck.Transport
	transport   *http.Transport
	expected    string
	attempt     int
	dials       atomic.Int32
	fingerprint chan string
	once        sync.Once
}

type nearAISingleConnection = attestedSingleConnection

func newNearAISingleConnection(domain string) (*nearAISingleConnection, *http.Client, error) {
	approved := false
	for _, known := range nearAIDirectDomains {
		approved = approved || domain == known
	}
	if !approved {
		return nil, nil, errors.New("llm/near-ai: invalid pinned direct endpoint")
	}
	return newAttestedSingleConnection("near-ai", domain)
}

// newAttestedSingleConnection builds the connection for an already approved,
// pinned domain. label names the provider in errors.
func newAttestedSingleConnection(label, domain string) (*attestedSingleConnection, *http.Client, error) {
	connection := &attestedSingleConnection{
		label:       label,
		expected:    net.JoinHostPort(domain, "443"),
		fingerprint: make(chan string, 1),
	}
	connection.transport = &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     false,
		MaxConnsPerHost:       1,
		MaxIdleConns:          1,
		MaxIdleConnsPerHost:   1,
		IdleConnTimeout:       3 * time.Minute,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 3 * time.Minute,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	connection.transport.DialTLSContext = connection.dialTLS
	connection.checked = sendcheck.NewTransport(connection.transport)
	httpc := &http.Client{
		Transport: &pinnedProviderEgressTransport{base: connection.checked, host: domain},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return fmt.Errorf("llm/%s: redirects are forbidden on attested direct endpoints", label)
		},
	}
	return connection, httpc, nil
}

func (c *attestedSingleConnection) dialTLS(ctx context.Context, network, address string) (net.Conn, error) {
	if address != c.expected {
		return nil, fmt.Errorf("llm/%s: refused unexpected TLS endpoint %q", c.label, address)
	}
	if c.dials.Add(1) != 1 {
		return nil, fmt.Errorf("llm/%s: attested connection closed; refusing unverified redial", c.label)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	addresses, err := net.DefaultResolver.LookupHost(lookupCtx, host)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("llm/%s: resolve direct endpoint: %w", c.label, err)
	}
	for _, address := range addresses {
		ip, parseErr := netip.ParseAddr(address)
		if parseErr != nil || !allowedPublicIP(ip.Unmap()) {
			return nil, errProviderEgress
		}
	}
	selected, err := nearAIAddressForAttempt(addresses, c.attempt)
	if err != nil {
		return nil, err
	}
	// Rotate only DNS-advertised IPs. TLS still authenticates the pinned
	// domain, and every new connection requires its own bound attestation.
	raw, err := dialer.DialContext(ctx, network, net.JoinHostPort(selected, port))
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: strings.TrimSuffix(c.expected, ":443"),
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("llm/%s: direct endpoint returned no TLS certificate", c.label)
	}
	digest := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
	c.once.Do(func() { c.fingerprint <- hex.EncodeToString(digest[:]) })
	return tlsConn, nil
}

func nearAIAddressForAttempt(addresses []string, attempt int) (string, error) {
	unique := make(map[string]struct{}, len(addresses))
	for _, address := range addresses {
		if ip := net.ParseIP(address); ip != nil {
			unique[ip.String()] = struct{}{}
		}
	}
	ordered := make([]string, 0, len(unique))
	for address := range unique {
		ordered = append(ordered, address)
	}
	sort.Strings(ordered)
	if len(ordered) == 0 || attempt < 0 {
		return "", errors.New("llm/near-ai: no valid direct endpoint address")
	}
	return ordered[attempt%len(ordered)], nil
}

func (c *attestedSingleConnection) Fingerprint() (string, error) {
	select {
	case fingerprint := <-c.fingerprint:
		c.fingerprint <- fingerprint
		return fingerprint, nil
	default:
		return "", fmt.Errorf("llm/%s: TLS certificate was not captured", c.label)
	}
}

func (c *attestedSingleConnection) Dials() int32 {
	return c.dials.Load()
}

func (c *attestedSingleConnection) CloseIdleConnections() {
	if c.checked != nil {
		c.checked.CloseIdleConnections()
	}
	c.transport.CloseIdleConnections()
}
