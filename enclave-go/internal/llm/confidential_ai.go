package llm

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamcert"
	"golang.org/x/sync/singleflight"
)

const (
	confAIHost        = "api.confidential.ai"
	confAIBase        = "https://" + confAIHost + "/v1"
	confAIModel       = "deepseek/deepseek-v4.1-flash-1017"
	confAINative      = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
	confAIModel1214   = "deepseek/deepseek-v4.1-flash-1214"
	confAINative1214  = "deepseek-ai/DeepSeek-V4.1-Flash-1214"
	confAIPolicy      = "8f76959869bf341ff1f127f462149d4af0cc649263ddcd8b249d3f02bd432ec0"
	confAIMinRevision = 1798016380
	confAIHead        = "a4b0810725c8404ecd256b656996f8e673caa8ef541323ac5bdb4800d9bd781f"
)

var errConfAI = errors.New("confidential-ai: attested session unavailable")

func confAIText(content any) bool {
	content, empty := withoutProviderHistory(content)
	if empty {
		return true
	}
	switch parts := content.(type) {
	case string:
		return true
	case []qtypes.ChatContentPart:
		for _, part := range parts {
			if part.Type != "text" && part.Type != "input_text" {
				return false
			}
		}
		return true
	}
	blocks, ok := anthropicContentBlocks(content)
	if !ok {
		return false
	}
	for _, block := range blocks {
		switch block["type"] {
		case "text", "input_text", "tool_use":
		case "tool_result":
			if !confAIText(block["content"]) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func confAIModelFor(native string) string {
	switch native {
	case confAINative:
		return confAIModel
	case confAINative1214:
		return confAIModel1214
	}
	return ""
}

func confAIRoute(o InvokeOptions, body *qtypes.AnthropicMessagesRequest) bool {
	if o.Provider != "confidential-ai" || o.Model == "" || o.Model != confAIModelFor(o.UpstreamModel) ||
		o.ProviderAPIKey != "" || o.UsageType != "Credits" || o.EndpointID != o.Model+"@confidential-ai/prepaid" ||
		body == nil || len(body.Messages) == 0 {
		return false
	}
	for _, m := range body.Messages {
		if !confAIText(m.Content) {
			return false
		}
	}
	return true
}

// The helper emits only public binding data. A verdict never authorizes an
// unpinned connection, even if another goroutine refreshes the cache.
type confAIProof struct {
	Leaf, Route, Policy string
	Head, Previous      string
	Revision            uint64
	Expires             time.Time
	generation          uint64
}

func confAIDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && s == strings.ToLower(s) && s != strings.Repeat("0", 64)
}

type confAICache struct {
	verify     func(context.Context, string) ([]byte, error)
	flight     singleflight.Group
	mu         sync.Mutex
	last       confAIProof
	generation atomic.Uint64
	backoff    time.Time
}

func (c *confAICache) get(ctx context.Context) (confAIProof, error) {
	result := c.flight.DoChan(confAIHost, func() (proof any, failure error) {
		defer panicguard.Catch("attestation", "", func(error) { proof, failure = nil, errConfAI })
		c.mu.Lock()
		start := time.Now()
		last, blocked := c.last, start.Before(c.backoff)
		c.mu.Unlock()
		if blocked {
			return nil, errConfAI
		}
		if start.Before(last.Expires) {
			return last, nil
		}

		// No request-scoped values or credentials are passed to the verifier.
		deadline, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		// Pass only the last public chain checkpoint. The isolated verifier
		// must prove ancestry even across expiry or a rejected request.
		raw, err := c.verify(deadline, last.Head)
		var p confAIProof
		c.mu.Lock()
		defer c.mu.Unlock()
		if err != nil || len(raw) > 1024 || json.Unmarshal(raw, &p) != nil ||
			!confAIDigest(p.Leaf) || !confAIDigest(p.Route) || !confAIDigest(p.Policy) ||
			!confAIDigest(p.Head) || p.Previous != last.Head ||
			(p.Head == confAIHead && (p.Policy != confAIPolicy || p.Revision != confAIMinRevision)) ||
			(p.Head == last.Head && (p.Policy != last.Policy || p.Revision != last.Revision)) ||
			p.Revision < confAIMinRevision || p.Revision < last.Revision ||
			(p.Revision == last.Revision && p.Route != last.Route) ||
			!time.Now().Before(p.Expires) || deadline.Err() != nil {
			c.backoff = time.Now().Add(5 * time.Second)
			return nil, errConfAI
		}
		if limit := start.Add(time.Minute); p.Expires.After(limit) {
			p.Expires = limit
		}
		return c.replaceLocked(p), nil
	})
	select {
	case <-ctx.Done():
		return confAIProof{}, ctx.Err()
	case r := <-result:
		if r.Err != nil {
			return confAIProof{}, r.Err
		}
		return r.Val.(confAIProof), nil
	}
}

func (c *confAICache) valid(p confAIProof) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last == p && time.Now().Before(p.Expires)
}

// Publish the change before replacing the proof, even for a refresh
// with the same public fields. A send may be waiting for permission.
func (c *confAICache) replaceLocked(p confAIProof) confAIProof {
	p.generation = c.generation.Add(1)
	c.last = p
	return p
}

func (c *confAICache) invalidate(p confAIProof) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last == p {
		// Preserve the route revision floor even after a rejection.
		p.Expires = time.Time{}
		c.replaceLocked(p)
	}
}

// Wait for the cache before the worker check, then judge expiry and any
// change during that check without waiting again. A concurrent 503 can
// invalidate the proof even after the TLS handshake.
func (c *confAICache) checkSend(ctx context.Context, p confAIProof) error {
	valid := c.valid(p)
	if err := sendcheck.Check(ctx); err != nil {
		return err
	}
	if !valid || !time.Now().Before(p.Expires) || c.generation.Load() != p.generation {
		return errConfAI
	}
	return nil
}

type confAITransport struct {
	cache *confAICache
	dial  func(context.Context, string, string) (net.Conn, error)
	roots *tls.Config
}

func (t *confAITransport) RoundTrip(req *http.Request) (*http.Response, error) {
	reject := func(err error) (*http.Response, error) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if req.Method != http.MethodPost || req.Response != nil || req.URL == nil || req.URL.Scheme != "https" ||
		req.URL.Host != confAIHost || req.URL.User != nil || req.URL.RawPath != "" ||
		req.URL.String() != confAIBase+"/chat/completions" || req.URL.Opaque != "" ||
		(req.Host != "" && req.Host != confAIHost) || len(req.Trailer) != 0 {
		return reject(errProviderEgress)
	}
	p, err := t.cache.get(req.Context())
	if err != nil {
		return reject(err)
	}
	ctx, sends := sendcheck.WithWatch(req.Context())
	out := req.Clone(sendcheck.With(ctx, func() error {
		return t.cache.checkSend(ctx, p)
	}))
	out.GetBody = nil
	for k := range out.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-c8s-") {
			delete(out.Header, k)
		}
	}
	out.Header.Set("X-C8s-Expect-Allowlist", p.Policy)
	out.Header.Set("X-C8s-Expect-Route", p.Route)

	// The registry may repeat setup before handing over a connection.
	// Never replay a request, follow a redirect or share a TLS session.
	cfg := t.roots.Clone()
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 || !t.cache.valid(p) {
			return errConfAI
		}
		sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
		if hex.EncodeToString(sum[:]) != p.Leaf {
			// The proof is about another certificate, so it ends. That is decided
			// here, since this request may have been canceled when the send is over.
			t.cache.invalidate(p)
			return errConfAI
		}
		return nil
	}
	registry := new(upstreamcert.Registry)
	tr := upstreamcert.Transport{Registry: registry, Base: &http.Transport{
		DialTLSContext:    registry.DialTLSContext(t.dial, cfg, 10*time.Second),
		DisableKeepAlives: true, TLSClientConfig: cfg,
	}}
	resp, err := tr.RoundTrip(out)
	if err != nil {
		// Other requests are sent under the same proof. That the check on this
		// one's context refused it, or that its own time was over, says nothing
		// about the provider. Another certificate does (VerifyConnection above).
		if !sends.Refused() && ctx.Err() == nil {
			t.cache.invalidate(p)
		}
		return nil, err
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		t.cache.invalidate(p)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, errConfAI
	}
	return resp, nil
}

var confAISessions = confAICache{verify: runConfAIVerifier}

func newConfAIClient() *http.Client {
	return &http.Client{
		Timeout:       defaultStreamingHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &confAITransport{cache: &confAISessions, dial: providerTLSDial,
			roots: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: confAIHost, NextProtos: []string{"http/1.1"}}},
	}
}
