//go:build cloud_gcp

package byokcache

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/attestation"
)

const (
	confidentialSpaceSTSAudience = "https://sts.googleapis.com"
	defaultSTSEndpoint           = "https://sts.googleapis.com/v1/token"
	cloudPlatformScope           = "https://www.googleapis.com/auth/cloud-platform"

	// tokenMargin is how long before its end a token is no longer used.
	tokenMargin = 30 * time.Second
	// Keep fetches the next token refreshBefore the end of the one it has, or
	// halfway for one that does not last twice that, and tries again
	// refreshRetry after a failure.
	refreshBefore = 10 * time.Minute
	refreshRetry  = 30 * time.Second
)

// ConfidentialSpaceTokenSource exchanges a launcher-minted attestation JWT
// for a federated Google access token. The workload identity provider can then
// gate GCS/KMS access on production Confidential Space and the exact container
// image digest instead of trusting the VM's ordinary service account.
type ConfidentialSpaceTokenSource struct {
	ProviderAudience string
	HTTPClient       *http.Client
	STSEndpoint      string
	Now              func() time.Time
	MintToken        func(context.Context, string) ([]byte, error)

	// fetching has the callers of Token fetch one token between them.
	fetching sync.Mutex

	mu        sync.Mutex // guards the rest, and is never held while fetching
	token     string
	expiresAt time.Time
	arrived   chan struct{} // closed when a token is stored; nil with no one waiting
	kept      chan struct{} // closed when Keep's latest fetch has ended; nil before its first
}

func NewConfidentialSpaceTokenSource(providerAudience string, httpc *http.Client) (*ConfidentialSpaceTokenSource, error) {
	providerAudience = strings.TrimSpace(providerAudience)
	if !strings.HasPrefix(providerAudience, "//iam.googleapis.com/projects/") || !strings.Contains(providerAudience, "/workloadIdentityPools/") || !strings.Contains(providerAudience, "/providers/") {
		return nil, fmt.Errorf("confidential identity: invalid workload identity provider audience")
	}
	if httpc == nil {
		httpc = &http.Client{Timeout: 15 * time.Second}
	}
	return &ConfidentialSpaceTokenSource{
		ProviderAudience: providerAudience,
		HTTPClient:       httpc,
		STSEndpoint:      defaultSTSEndpoint,
		Now:              time.Now,
		MintToken:        attestation.MintOIDCToken,
	}, nil
}

// Token returns the token at hand. With none, it fetches one, and returns the
// first that comes: its own, or one that Keep or another caller was fetching.
// Its own can fail while Keep's is still to come, since the launcher refuses a
// call when too many wait. Token then waits for the end of Keep's fetch.
func (s *ConfidentialSpaceTokenSource) Token(ctx context.Context) (string, error) {
	if s == nil {
		return "", fmt.Errorf("confidential identity: nil token source")
	}
	token, arrived := s.atHand()
	if token != "" {
		return token, nil
	}
	ctx, cancel := context.WithCancel(ctx) // ends a fetch that is no longer needed
	defer cancel()
	type result struct {
		token string
		err   error
	}
	own := make(chan result, 1)
	go func() {
		s.fetching.Lock()
		defer s.fetching.Unlock()
		token, _ := s.atHand()
		var err error
		if token == "" {
			token, err = s.fetch(ctx)
		}
		own <- result{token, err}
	}()
	var got result
	for {
		select {
		case <-arrived:
			if token, arrived = s.atHand(); token != "" {
				return token, nil
			}
			continue
		case got = <-own:
		}
		break
	}
	s.mu.Lock()
	kept := s.kept
	s.mu.Unlock()
	if got.err == nil || kept == nil {
		return got.token, got.err
	}
	select {
	case <-kept:
		if token, _ := s.atHand(); token != "" {
			return token, nil
		}
	case <-ctx.Done():
	}
	return "", got.err
}

// atHand returns the token there is, or "" and a channel that closes when the
// next one is stored.
func (s *ConfidentialSpaceTokenSource) atHand() (string, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token != "" && s.Now().Before(s.expiresAt.Add(-tokenMargin)) {
		return s.token, nil
	}
	if s.arrived == nil {
		s.arrived = make(chan struct{})
	}
	return "", s.arrived
}

// Keep keeps a token at hand until ctx ends: it fetches one now, and each next
// one long before the last one ends. Token then has one to return at once, and
// fetches its own only while Keep has none yet. A fetch under way when ctx ends
// goes on. failed is told why a token could not be fetched.
func (s *ConfidentialSpaceTokenSource) Keep(ctx context.Context, failed func(error)) {
	for ctx.Err() == nil {
		wait, ended := refreshRetry, make(chan struct{})
		s.mu.Lock()
		s.kept = ended
		s.mu.Unlock()
		_, err := s.fetch(context.WithoutCancel(ctx))
		close(ended)
		if err == nil {
			s.mu.Lock()
			lasts := s.expiresAt.Sub(s.Now())
			s.mu.Unlock()
			wait = max(wait, lasts/2, lasts-refreshBefore)
		} else {
			failed(err)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

// KeptToken is the token that Keep, or a caller of Token, has fetched.
type KeptToken struct{ source *ConfidentialSpaceTokenSource }

// Kept returns a source of the same token that never fetches one.
func (s *ConfidentialSpaceTokenSource) Kept() KeptToken { return KeptToken{s} }

// Token waits, as long as ctx allows, until there is a token.
func (k KeptToken) Token(ctx context.Context) (string, error) {
	for {
		token, arrived := k.source.atHand()
		if token != "" {
			return token, nil
		}
		select {
		case <-arrived:
		case <-ctx.Done():
			return "", fmt.Errorf("confidential identity: no token at hand: %w", ctx.Err())
		}
	}
}

// fetch exchanges a new attestation for a token, and stores it.
func (s *ConfidentialSpaceTokenSource) fetch(ctx context.Context) (string, error) {
	now := s.Now()
	attestationToken, err := s.MintToken(ctx, confidentialSpaceSTSAudience)
	if err != nil {
		return "", fmt.Errorf("confidential identity: mint attestation token: %w", err)
	}
	values := url.Values{
		"audience":             {s.ProviderAudience},
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"scope":                {cloudPlatformScope},
		"subject_token":        {string(attestationToken)},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:jwt"},
	}
	endpoint := strings.TrimSpace(s.STSEndpoint)
	if endpoint == "" {
		endpoint = defaultSTSEndpoint
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := httpClient(s.HTTPClient).Do(request)
	if err != nil {
		return "", fmt.Errorf("confidential identity: STS exchange: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return "", fmt.Errorf("confidential identity: STS http %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	var decoded struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if err := json.NewDecoder(response.Body).Decode(&decoded); err != nil {
		return "", fmt.Errorf("confidential identity: decode STS response: %w", err)
	}
	if decoded.AccessToken == "" || (decoded.TokenType != "" && !strings.EqualFold(decoded.TokenType, "Bearer")) {
		return "", fmt.Errorf("confidential identity: invalid STS response")
	}
	if decoded.ExpiresIn <= 0 {
		decoded.ExpiresIn = 60
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if expiresAt := now.Add(time.Duration(decoded.ExpiresIn) * time.Second); expiresAt.After(s.expiresAt) {
		s.token, s.expiresAt = decoded.AccessToken, expiresAt
	}
	if s.arrived != nil {
		close(s.arrived)
		s.arrived = nil
	}
	return decoded.AccessToken, nil
}
