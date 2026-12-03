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

var pqOpenAI = sync.OnceValue(func() *http.Client { return newPQHTTPClient("api.openai.com", nil, pqProviderDial) })
var pqAnthropic = sync.OnceValue(func() *http.Client { return newPQHTTPClient("api.anthropic.com", nil, pqProviderDial) })

// Bind an ordinary adapter to a separate pool; never mutate a shared client
// or allow a retry to re-enter the multi-provider or BYOK dispatcher.
func (m *multiClient) StrictPQClient(provider string) Client {
	switch provider {
	case "openai":
		c := *m.openai
		c.httpc, c.httpcGetter = pqOpenAI(), nil
		return pqClient{provider, &c}
	case "anthropic":
		c := *m.anthropic
		c.httpc = pqAnthropic()
		return pqClient{provider, &c}
	default:
		return nil
	}
}

type pqClient struct {
	provider string
	base     Client
}

func (c pqClient) InvokeStreaming(ctx context.Context, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, out io.Writer, options ...InvokeOptions) error {
	o := firstOptions(options)
	if len(options) != 1 || o.Provider != c.provider || o.ProviderAPIKey != "" ||
		(!strings.EqualFold(o.UsageType, "credits") && !strings.EqualFold(o.UsageType, "prepaid")) ||
		!trustedrouter.PrivateDispatchAllowed(ctx, o.Provider, o.Model, o.UpstreamModel, o.UsageType, false) {
		return errors.New("strict PQ transport: direct managed route required")
	}
	err := c.base.InvokeStreaming(ctx, req, body, out, options...)
	var setup *upstreamcert.SetupError
	if errors.As(err, &setup) && setup.Phase == "tls" {
		// Failing a strict handshake does not make the ordinary route unhealthy.
		return &upstreamerror.Local{Err: &upstreamHTTPError{status: http.StatusUnprocessableEntity, body: "could not establish strict provider TLS"}}
	}
	return err
}
