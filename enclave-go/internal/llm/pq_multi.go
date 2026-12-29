//go:build llm_multi

package llm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamcert"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

func newPQHTTPClient(host string, roots *x509.CertPool, dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	cfg := pqtransport.Restrict(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, NextProtos: []string{"h2", "http/1.1"}})
	client := providerClientWithTLS(defaultStreamingHTTPTimeout, cfg, dial)
	client.Transport = &pinnedProviderEgressTransport{base: client.Transport, host: host}
	return client
}

var pqPools sync.Map // approved compiled hostname -> *http.Client

func strictPool(endpoint string) *http.Client {
	u, err := url.Parse(endpoint)
	if err != nil || !approvedProviderURL(u) {
		return nil
	}
	host := u.Hostname()
	if c, ok := pqPools.Load(host); ok {
		return c.(*http.Client)
	}
	c, _ := pqPools.LoadOrStore(host, newPQHTTPClient(host, nil, providerTLSDial))
	return c.(*http.Client)
}

// Bind an ordinary adapter to a separate pool; never mutate a shared client
// or allow a retry to re-enter the multi-provider or BYOK dispatcher.
func (m *multiClient) StrictPQClient(path, provider string) Client {
	switch path {
	case "/v1/chat/completions", "/v1/messages", "/v1/responses", "/v1/embeddings", "/v1/rerank":
	default:
		return nil
	}
	selectAdapter := func(p string) Client { return m.strictPQAdapter(path, p) }
	if provider != "" {
		c := selectAdapter(provider)
		if c == nil {
			return nil
		}
		selectAdapter = func(string) Client { return c }
	}
	return pqClient{provider, selectAdapter}
}

func (m *multiClient) strictPQAdapter(path, provider string) Client {
	chat := path == "/v1/chat/completions" || path == "/v1/messages" || path == "/v1/responses"
	embedding, rerank := path == "/v1/embeddings", path == "/v1/rerank"
	if !chat && !embedding && !rerank {
		return nil
	}
	if provider == "anthropic" && chat && m.anthropic != nil && m.anthropic.url == anthropicURL {
		c := *m.anthropic
		c.httpc = strictPool(anthropicURL)
		if c.httpc == nil {
			return nil
		}
		return &c
	}
	if provider == "cohere" && (embedding || rerank) && m.cohere != nil && m.cohere.baseURL == cohereBaseURL {
		c := *m.cohere
		c.httpc = strictPool(cohereBaseURL)
		if c.httpc == nil {
			return nil
		}
		return &c
	}
	var src *openAICompatibleClient
	if provider == "tinfoil" && (embedding || chat) && m.tinfoil != nil {
		c := *m.tinfoil
		c.httpc = nil
		c.httpcGetter = func() (*http.Client, error) { return strictTinfoil.get(defaultStreamingHTTPTimeout) }
		return &c
	}
	if chat {
		src = m.standardChatAdapter(provider)
	}
	if provider == "confidential-ai" {
		// Restrict the actual attested handshake, not the ordinary PQ pool.
		src := m.direct[provider]
		if !chat || src == nil || src.httpc == nil || src.httpcGetter != nil ||
			src.provider != provider || src.baseURL != confAIBase {
			return nil
		}
		tr, ok := src.httpc.Transport.(*confAITransport)
		if !ok {
			return nil
		}
		c, client, pinned := *src, *src.httpc, *tr
		pinned.roots = pqtransport.Restrict(tr.roots)
		client.Transport = &pinned
		c.httpc = &client
		return &c
	}
	if embedding {
		switch provider {
		case "openai", "together", "deepinfra", "google-ai-studio":
			src = m.standardChatAdapter(provider)
		}
	}
	if (embedding || rerank) && provider == "voyage" {
		src = m.voyage
	}
	// Some bootstrap registry entries are actually delegating, encrypted,
	// or cloud SDK adapters. Do not automatically enroll new entries.
	if src == nil && !rerank {
		switch provider {
		case "meta", "system1models", "system1models-eu", "nextbit", "nextbit-eu", "aion-labs",
			"sambanova", "inception", "akashml", "arcee", "upstage", "reka", "sail-research",
			"mancer", "abliterate", "io-net", "scaleway", "featherless", "jina", "sakana",
			"nvidia-nim", "wandb", "nscale", "regolo", "lyceum", "greenference", "negbeta",
			"lyber", "abliteration", "coralbricks", "fortanix", "boundless", "zro",
			"confidential-ai", "perplexity", "byteplus", "tencent", "vultr", "typesafe":
			src = m.direct[provider]
		}
	}
	if src == nil || src.provider != provider || src.httpcGetter != nil || src.baseURL != directBaseURL(provider) {
		return nil
	}
	// Never replace an attested, pinned, or otherwise specialized transport.
	if src.httpc == nil {
		return nil
	}
	if _, ok := src.httpc.Transport.(*providerEgressTransport); !ok {
		return nil
	}
	c := *src
	c.httpc = strictPool(c.baseURL)
	if c.httpc == nil {
		return nil
	}
	return &c
}

type pqClient struct {
	provider string
	adapter  func(provider string) Client
}

func (c pqClient) resolve(ctx context.Context, options []InvokeOptions) (Client, error) {
	o := firstOptions(options)
	if len(options) != 1 || o.Provider == "" || (c.provider != "" && o.Provider != c.provider) || o.ProviderAPIKey != "" ||
		(!strings.EqualFold(o.UsageType, "credits") && !strings.EqualFold(o.UsageType, "prepaid")) ||
		!trustedrouter.PrivateDispatchAllowed(ctx, o.Provider, o.Model, o.UpstreamModel, o.UsageType, false) {
		return nil, errors.New("strict PQ transport: direct managed route required")
	}
	client := c.adapter(o.Provider)
	if client == nil {
		return nil, &upstreamerror.Local{Err: &upstreamHTTPError{status: http.StatusUnprocessableEntity, body: "no strict transport for authorized provider"}}
	}
	return client, nil
}

func pqSetupError(err error) error {
	var setup *upstreamcert.SetupError
	if errors.As(err, &setup) && setup.Phase == "tls" {
		// Failing a strict handshake does not make the ordinary route unhealthy.
		return &upstreamerror.Local{Err: &upstreamHTTPError{status: http.StatusUnprocessableEntity, body: "could not establish strict provider TLS"}}
	}
	return err
}

func (c pqClient) InvokeStreaming(ctx context.Context, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, out io.Writer, options ...InvokeOptions) error {
	client, err := c.resolve(ctx, options)
	if err != nil {
		return err
	}
	req, body = forRoute(req, body, firstOptions(options))
	return pqSetupError(client.InvokeStreaming(ctx, req, body, out, options...))
}

func (c pqClient) InvokeEmbedding(ctx context.Context, req *qtypes.EmbeddingRequest, options ...InvokeOptions) (*qtypes.EmbeddingResponse, error) {
	base, err := c.resolve(ctx, options)
	if err != nil {
		return nil, err
	}
	client, ok := base.(EmbeddingClient)
	if !ok {
		return nil, errors.New("strict PQ embedding adapter unavailable")
	}
	r, err := client.InvokeEmbedding(ctx, req, options...)
	return r, pqSetupError(err)
}

func (c pqClient) InvokeRerank(ctx context.Context, req *qtypes.RerankRequest, options ...InvokeOptions) (*qtypes.RerankResponse, error) {
	base, err := c.resolve(ctx, options)
	if err != nil {
		return nil, err
	}
	client, ok := base.(RerankClient)
	if !ok {
		return nil, ErrRerankUnsupported
	}
	r, err := client.InvokeRerank(ctx, req, options...)
	return r, pqSetupError(err)
}
