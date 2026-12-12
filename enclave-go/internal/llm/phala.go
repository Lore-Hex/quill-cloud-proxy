package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// Phala direct models run on Phala's own GPU machines behind its attested
// gateway. Like the NEAR AI route, every request opens one connection, has the
// sidecar verify the gateway on it (sidecar/phala_verify.go), and sends the
// prompt over it pinned to the admitted sessions of Phala's machines. The
// gateway refuses before forwarding if none of them can serve.
const phalaGatewayDomain = "api.redpill.ai"

type phalaEvidenceEnvelope struct {
	Domain         string          `json:"domain"`
	Model          string          `json:"model"`
	Nonce          string          `json:"nonce"`
	TLSFingerprint string          `json:"tls_fingerprint"`
	Attestation    json.RawMessage `json:"attestation"`
	Sessions       json.RawMessage `json:"sessions"`
}

type phalaVerificationResult struct {
	ExpiresAt  time.Time `json:"expires_at"`
	Policy     string    `json:"policy"`
	SessionIDs []string  `json:"session_ids"`
}

type phalaClient struct {
	apiKey         string
	verifyEvidence func(context.Context, *phalaEvidenceEnvelope) (*phalaVerificationResult, error)
	openConnection func() (nearAIConnection, *http.Client, error)
	newNonce       func() (string, error)
}

func newPhala(apiKey string) *phalaClient {
	return &phalaClient{
		apiKey:         strings.TrimSpace(apiKey),
		verifyEvidence: verifyPhalaEvidenceWithSidecar,
		openConnection: func() (nearAIConnection, *http.Client, error) {
			return newAttestedSingleConnection("phala", phalaGatewayDomain)
		},
		newNonce: nearAINonce,
	}
}

func (c *phalaClient) InvokeStreaming(
	ctx context.Context,
	req *qtypes.OpenAIChatRequest,
	body *qtypes.AnthropicMessagesRequest,
	out io.Writer,
	options ...InvokeOptions,
) error {
	option := firstOptions(options)
	if c.apiKey == "" || req == nil {
		return errors.New("llm/phala: missing api key or request")
	}
	upstreamModel := directModelID("phala", req.Model, option.UpstreamModel)
	if !phalaDirectModels[upstreamModel] {
		return errors.New("llm/phala: authorized model is not a Phala direct route")
	}
	attestCtx, cancel := context.WithTimeout(ctx, nearAIAttestationTimeout)
	defer cancel()
	connection, httpc, err := c.openConnection()
	if err != nil {
		return err
	}
	defer connection.CloseIdleConnections()
	nonce, err := c.newNonce()
	if err != nil {
		return err
	}
	attestation, err := phalaGet(attestCtx, httpc, "/v1/aci/attestation?nonce="+nonce)
	if err != nil {
		return err
	}
	sessions, err := phalaGet(attestCtx, httpc, "/v1/aci/sessions?model="+url.QueryEscape(upstreamModel))
	if err != nil {
		return err
	}
	fingerprint, err := connection.Fingerprint()
	if err != nil {
		return err
	}
	result, err := c.verifyEvidence(attestCtx, &phalaEvidenceEnvelope{
		Domain: phalaGatewayDomain, Model: upstreamModel, Nonce: nonce,
		TLSFingerprint: fingerprint, Attestation: attestation, Sessions: sessions,
	})
	if err != nil {
		return err
	}
	if connection.Dials() != 1 {
		return errors.New("llm/phala: attested TLS connection changed before inference")
	}
	return invokeOpenAICompatibleStreamingWithClientOptions(
		ctx, httpc, "phala", "https://"+phalaGatewayDomain+"/v1", c.apiKey, req, body, out, upstreamModel,
		openAICompatibleInvocationOptions{providerCacheScope: option.ProviderCacheScope, phalaSessionIDs: result.SessionIDs},
	)
}

// phalaGet reads one public attestation document over the verified
// connection. It never carries the API key.
func phalaGet(ctx context.Context, httpc *http.Client, path string) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+phalaGatewayDomain+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("llm/phala: fetch %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, nearAIAttestationMaxBytes))
	if err != nil || resp.StatusCode != http.StatusOK || !json.Valid(raw) {
		return nil, fmt.Errorf("llm/phala: fetch %s: HTTP %d", path, resp.StatusCode)
	}
	return raw, nil
}

func verifyPhalaEvidenceWithSidecar(ctx context.Context, envelope *phalaEvidenceEnvelope) (*phalaVerificationResult, error) {
	body, err := json.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://attest-sidecar/verify-phala", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := sendcheck.Do(chutesSidecarHTTPClient(), req)
	if err != nil {
		return nil, fmt.Errorf("phala: attestation sidecar unavailable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("phala: attestation refused (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(detail)))
	}
	var result phalaVerificationResult
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&result); err != nil {
		return nil, fmt.Errorf("phala: decode attestation result: %w", err)
	}
	if result.Policy != "phala-gateway-tdx-direct-sessions-v1" || !result.ExpiresAt.After(time.Now()) || len(result.SessionIDs) == 0 {
		return nil, errors.New("phala: sidecar returned an invalid verification")
	}
	return &result, nil
}
