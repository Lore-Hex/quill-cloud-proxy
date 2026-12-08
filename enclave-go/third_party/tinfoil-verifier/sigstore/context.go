package sigstore

import (
	"context"
	"fmt"
	"net/http"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/util"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
)

// NewClientWithContext is NewClient with a bound on the TUF fetch. Every HTTP
// request of the fetch is sent with ctx. Once ctx has ended, the request in
// progress fails, the TUF client sends no further one, and an error comes
// back. NewClient itself puts no time limit on the fetch.
func NewClientWithContext(ctx context.Context) (*Client, error) {
	trustRootJSON, err := fetchTrustRootWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetching trust root: %w", err)
	}

	trustRoot, err := root.NewTrustedRootFromJSON(trustRootJSON)
	if err != nil {
		return nil, fmt.Errorf("parsing trust root: %w", err)
	}

	return &Client{
		trustRoot: trustRoot,
	}, nil
}

// fetchTrustRootWithContext is FetchTrustRoot with the same TUF options, the
// same single attempt per file and the same process-wide HTTP client, so that
// a transport an embedder installed still applies. The one difference is that
// each request carries ctx.
func fetchTrustRootWithContext(ctx context.Context) ([]byte, error) {
	tufFetcher := fetcher.NewDefaultFetcher()
	tufFetcher.SetHTTPUserAgent(util.ConstructUserAgent())
	tufFetcher.SetHTTPClient(contextHTTPClient{ctx: ctx, client: http.DefaultClient})

	tufOpts := tuf.
		DefaultOptions().
		WithDisableLocalCache().
		WithFetcher(tufFetcher)
	client, err := tuf.New(tufOpts)
	if err != nil {
		return nil, err
	}

	return client.GetTarget("trusted_root.json")
}

// contextHTTPClient sends every request with one fixed context.
type contextHTTPClient struct {
	ctx    context.Context
	client *http.Client
}

func (c contextHTTPClient) Do(req *http.Request) (*http.Response, error) {
	return c.client.Do(req.WithContext(c.ctx))
}
