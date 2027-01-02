//go:build llm_multi && cloud_gcp && !cloud_aws && !cloud_azure

package llm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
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

const phalaBase = "https://" + phalaACIHost + "/v1"

type phalaBinding struct {
	phalaProof
	expires    time.Time
	clock      *phalaClock
	generation uint64
}
type phalaCache struct {
	call       func(ctx context.Context, path, key string, body []byte, limit int64) ([]byte, string, error)
	verify     func(context.Context, []byte) ([]byte, error)
	mu         sync.Mutex
	current    phalaBinding
	generation atomic.Uint64
	retryAfter time.Time
	flight     singleflight.Group
}

var phalaSessions = phalaCache{call: phalaCall, verify: runPhalaVerifier}

func (c *phalaCache) valid(p phalaBinding) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return p == c.current && p.live(time.Now())
}

// Advance the generation before changing the binding so a send can
// detect any change without taking the cache lock again.
func (c *phalaCache) replaceLocked(p phalaBinding) phalaBinding {
	p.generation = c.generation.Add(1)
	c.current = p
	return p
}

func (c *phalaCache) invalidate(p phalaBinding) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p == c.current {
		c.replaceLocked(phalaBinding{})
	}
}

func (c *phalaCache) checkSend(ctx context.Context, p phalaBinding) error {
	valid := c.valid(p)
	if err := sendcheck.Check(ctx); err != nil {
		return err
	}
	// Calibration can shorten the binding's life during the worker check.
	if !valid || !p.live(time.Now()) || c.generation.Load() != p.generation {
		return errPhalaACI
	}
	return nil
}

// No pools, redirects, environment proxies, caller-chosen authorities or request replays.
// The TLS pin is independently published and must also bind to the fresh ACI quote.
func phalaCall(ctx context.Context, path, key string, body []byte, limit int64) ([]byte, string, error) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, phalaBase+path, bytes.NewReader(body))
	if err != nil || req.URL.Host != phalaACIHost {
		return nil, "", errPhalaACI
	}
	req.GetBody = nil
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: phalaACIHost, NextProtos: []string{"http/1.1"},
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 {
				return errPhalaACI
			}
			pin := sha256.Sum256(s.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if hex.EncodeToString(pin[:]) != phalaFrontSPKISHA256 {
				return errPhalaACI
			}
			return nil
		}}
	reg := new(upstreamcert.Registry)
	tr := upstreamcert.Transport{Registry: reg, Base: &http.Transport{
		DialTLSContext:  reg.DialTLSContext(providerTLSDial, cfg, 10*time.Second),
		TLSClientConfig: cfg, DisableKeepAlives: true, DisableCompression: true}}
	// Receipt lookups must not replace the inference certificate attribution.
	var res *http.Response
	if method == http.MethodGet {
		res, err = (sendcheck.Transport{Base: tr.Base}).RoundTrip(req)
	} else {
		res, err = tr.RoundTrip(req)
	}
	if err != nil {
		return nil, "", phalaTransport
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, "", phalaStatus
	}
	if res.ContentLength > limit {
		return nil, "", phalaEnvelope
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) > int(limit) || !json.Valid(raw) {
		return nil, "", phalaEnvelope
	}
	return raw, res.Header.Get("X-Receipt-Id"), nil
}

func (c *phalaCache) refresh(ctx context.Context, start time.Time) (phalaBinding, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return phalaBinding{}, errPhalaACI
	}
	challenge := hex.EncodeToString(nonce[:])
	report, _, err := c.call(ctx, "/aci/attestation?nonce="+challenge, "", nil, 2<<20)
	if err != nil {
		return phalaBinding{}, phalaReport
	}
	list, _, err := c.call(ctx, "/aci/sessions?model=qwen%2Fqwen3-embedding-8b", "", nil, 256<<10)
	var catalog struct {
		Sessions []struct {
			ID string `json:"session_id"`
		} `json:"sessions"`
	}
	if err != nil || json.Unmarshal(list, &catalog) != nil || len(catalog.Sessions) != 1 {
		return phalaBinding{}, phalaInventory
	}
	sid := catalog.Sessions[0].ID
	if !confAIDigest(sid) {
		return phalaBinding{}, phalaInventory
	}
	session, _, err := c.call(ctx, "/aci/sessions/"+sid, "", nil, 4<<20)
	if err != nil {
		return phalaBinding{}, phalaSession
	}
	evidence, err := json.Marshal(map[string]any{"nonce": challenge, "report": json.RawMessage(report), "session_id": sid, "session": json.RawMessage(session)})
	if err != nil {
		return phalaBinding{}, errPhalaACI
	}
	raw, err := c.verify(ctx, evidence)
	if err == phalaLaunch {
		return phalaBinding{}, phalaLaunch
	}
	if err != nil {
		return phalaBinding{}, phalaAttestation
	}
	var proof phalaProof
	if json.Unmarshal(raw, &proof) != nil || proof.SPKI != phalaFrontSPKISHA256 || proof.Session != sid || proof.KeyID == "" ||
		!confAIDigest(proof.PublicKey) || !strings.HasPrefix(proof.Digest, "sha256:") || !confAIDigest(proof.Digest[7:]) {
		return phalaBinding{}, phalaBindingInvalid
	}
	end := time.Unix(proof.NotAfter, 0)
	if limit := start.Add(time.Minute); end.After(limit) {
		end = limit
	}
	if !time.Now().Before(end) || ctx.Err() != nil {
		return phalaBinding{}, phalaExpired
	}
	return phalaBinding{phalaProof: proof, expires: end, clock: newPhalaClock()}, nil
}

func (c *phalaCache) get(ctx context.Context) (phalaBinding, error) {
	flight := c.flight.DoChan(phalaEmbeddingModel, func() (binding any, failure error) {
		defer panicguard.Catch("attestation", "", func(err error) { binding, failure = nil, err })
		c.mu.Lock()
		start := time.Now()
		old, blocked := c.current, start.Before(c.retryAfter)
		c.mu.Unlock()
		if blocked {
			return nil, phalaBackoff
		}
		if c.valid(old) {
			return old, nil
		}
		deadline, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		p, err := c.refresh(deadline, start)
		c.mu.Lock()
		defer c.mu.Unlock()
		if err != nil {
			c.retryAfter = time.Now().Add(5 * time.Second)
			return nil, err
		}
		return c.replaceLocked(p), nil
	})
	select {
	case <-ctx.Done():
		return phalaBinding{}, ctx.Err()
	case r := <-flight:
		if r.Err != nil {
			return phalaBinding{}, r.Err
		}
		return r.Val.(phalaBinding), nil
	}
}

func (m *multiClient) invokePhalaEmbedding(ctx context.Context, req *qtypes.EmbeddingRequest, o InvokeOptions) (*qtypes.EmbeddingResponse, error) {
	if m.phala == nil || m.phala.provider != "phala" || m.phala.apiKey == "" || req == nil || req.Model != phalaEmbeddingID ||
		o.Provider != "phala" || o.Model != req.Model || o.UpstreamModel != phalaEmbeddingModel || o.EndpointID != phalaEmbeddingID+"@phala/prepaid" ||
		o.UsageType != "Credits" || o.ProviderAPIKey != "" || req.Dimensions != nil || req.InputType != "" ||
		(req.EncodingFormat != "" && req.EncodingFormat != "float") {
		return nil, phalaDispatch
	}
	inputs := req.Inputs()
	if len(inputs) == 0 || len(inputs) > 256 {
		return nil, errPhalaACI
	}
	switch val := req.Input.(type) {
	case []any:
		if len(val) != len(inputs) {
			return nil, errPhalaACI
		}
	case []string:
		if len(val) != len(inputs) {
			return nil, errPhalaACI
		}
	}
	p, err := phalaSessions.get(ctx)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(map[string]any{"model": phalaEmbeddingModel, "input": inputs,
		"provider": map[string]any{"aci_verified": true, "aci_session_ids": []string{p.Session}}})
	if err != nil {
		return nil, errPhalaACI
	}
	start := time.Now()
	ctx, sends := sendcheck.WithWatch(ctx)
	deadline, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	guard := sendcheck.With(deadline, func() error {
		return phalaSessions.checkSend(ctx, p)
	})
	exchange := func() ([]byte, error) {
		res, rid, err := phalaCall(guard, "/embeddings", m.phala.apiKey, data, 32<<20)
		if err != nil {
			return nil, err
		}
		if !phalaReceiptID.MatchString(rid) {
			return nil, phalaMissingReceipt
		}
		receipt, _, err := phalaCall(guard, "/aci/receipts/"+rid, m.phala.apiKey, nil, 64<<10)
		if err != nil {
			return nil, phalaReceiptLookup
		}
		return res, p.verifyExchange(guard, receipt, rid, data, res, start, time.Now())
	}
	res, err := exchange()
	if err != nil {
		// Other requests are sent under the same binding. That the check on this
		// one's context refused a send, or that its own time was over, says
		// nothing about the provider.
		if !sends.Refused() && ctx.Err() == nil {
			phalaSessions.invalidate(p)
		}
		return nil, err
	}
	result, err := decodePhalaVectors(res, len(inputs))
	if err != nil {
		return nil, phalaVector
	}
	if guard.Err() != nil || !phalaSessions.valid(p) {
		return nil, phalaExpired
	}
	result.UsageVerified = true
	return result, nil
}

func decodePhalaVectors(raw []byte, n int) (*qtypes.EmbeddingResponse, error) {
	var v struct {
		Model string `json:"model"`
		Data  []struct {
			Index     *int            `json:"index"`
			Embedding json.RawMessage `json:"embedding"`
		} `json:"data"`
		Usage struct {
			qtypes.EmbeddingUsage
			Output *int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(raw, &v) != nil || v.Model != phalaEmbeddingModel || len(v.Data) != n || v.Usage.PromptTokens <= 0 ||
		v.Usage.TotalTokens != v.Usage.PromptTokens || v.Usage.Output == nil || *v.Usage.Output != 0 {
		return nil, errPhalaACI
	}
	out := &qtypes.EmbeddingResponse{Model: phalaEmbeddingID, Object: "list", Usage: v.Usage.EmbeddingUsage}
	for i, d := range v.Data {
		var numbers []float64
		if d.Index == nil || *d.Index != i || bytes.Contains(d.Embedding, []byte("null")) ||
			json.Unmarshal(d.Embedding, &numbers) != nil || len(numbers) != 4096 {
			return nil, errPhalaACI
		}
		out.Data = append(out.Data, qtypes.EmbeddingData{Object: "embedding", Embedding: d.Embedding, Index: i})
	}
	return out, nil
}
