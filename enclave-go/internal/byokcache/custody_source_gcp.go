//go:build cloud_gcp

package byokcache

import (
	"context"
	"net/http"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/attestation"
)

// CustodyTokenSource keeps drop credentials in the custody launcher lane.
// Failure back-off lives here, covering both mint and exchange failures, with
// the manager's mint back-off values: 5 seconds, doubling to one minute. A
// fetch that ended because its caller's own context ended is no failure of
// the launcher or the exchange and arms no back-off: the next caller tries
// at once. The ordinary batch token source retains its existing behavior.
type CustodyTokenSource struct {
	source  *ConfidentialSpaceTokenSource
	gate    chan struct{}
	failure error
	retryAt time.Time
	backoff time.Duration
}

func NewCustodyTokenSource(providerAudience string, httpc *http.Client) (*CustodyTokenSource, error) {
	source, err := NewConfidentialSpaceTokenSource(providerAudience, httpc)
	if err != nil {
		return nil, err
	}
	source.MintToken = attestation.MintCustodyOIDCToken
	return &CustodyTokenSource{source: source, gate: make(chan struct{}, 1)}, nil
}

func (s *CustodyTokenSource) Token(ctx context.Context) (string, error) {
	select {
	case s.gate <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	defer func() { <-s.gate }()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s.failure != nil && s.source.Now().Before(s.retryAt) {
		return "", s.failure
	}
	token, err := s.source.Token(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.backoff = min(time.Minute, max(5*time.Second, 2*s.backoff))
			s.retryAt = s.source.Now().Add(s.backoff)
			s.failure = err
		}
		return "", err
	}
	s.failure, s.retryAt, s.backoff = nil, time.Time{}, 0
	return token, nil
}
