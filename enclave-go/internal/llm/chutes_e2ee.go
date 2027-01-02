package llm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
	"golang.org/x/sync/singleflight"
)

const (
	defaultChutesAPIBase    = "https://api.chutes.ai"
	defaultChutesModelsBase = "https://llm.chutes.ai"
	chutesModelMapTTL       = 5 * time.Minute
	chutesDiscoveryMaxBytes = 4 << 20
	chutesMaxInstanceTries  = 5
	// chutesNonceMemory is how long a nonce is remembered that was handed out.
	// A list of nonces that was asked for before that is over sooner
	// (refreshNoncePool), however long it was under way.
	chutesNonceMemory = 2 * time.Minute
)

var chutesUUIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

type chutesInstance struct {
	InstanceID string   `json:"instance_id"`
	ConfigID   string   `json:"config_id"`
	Version    string   `json:"version"`
	E2EPubkey  string   `json:"e2e_pubkey"`
	Nonces     []string `json:"nonces"`
}

type chutesDiscoveryResponse struct {
	Instances      []chutesInstance `json:"instances"`
	NonceExpiresIn int64            `json:"nonce_expires_in"`
}

type chutesNoncePool struct {
	instances []chutesInstance
	expiresAt time.Time
}

type chutesInvocation struct {
	instanceID string
	configID   string
	version    string
	e2ePubkey  string
	nonce      string
}

type chutesModelEntry struct {
	ID                  string `json:"id"`
	ChuteID             string `json:"chute_id"`
	ConfidentialCompute bool   `json:"confidential_compute"`
}

type chutesModelList struct {
	Data []chutesModelEntry `json:"data"`
}

type chutesE2EEClient struct {
	apiKey     string
	apiBase    string
	modelsBase string
	httpc      *http.Client
	now        func() time.Time

	modelMu      sync.RWMutex
	modelMap     map[string]string
	modelExpires time.Time
	modelGroup   singleflight.Group

	nonceMu    sync.Mutex
	noncePools map[string]*chutesNoncePool
	// takenNonces has the instance and the nonce of each invocation, and until
	// when to remember them. A nonce is good for one invocation, and two lists
	// that were asked for at the same time may both have it.
	takenNonces map[[2]string]time.Time
	nonceGroup  singleflight.Group

	proofMu    sync.RWMutex
	proofCache map[string]chutesVerificationResult
	proofGroup singleflight.Group

	verifyEvidence func(context.Context, *chutesEvidenceEnvelope) (*chutesVerificationResult, error)
}

func newChutesE2EE(apiKey string) *chutesE2EEClient {
	return &chutesE2EEClient{
		apiKey:         strings.TrimSpace(apiKey),
		apiBase:        defaultChutesAPIBase,
		modelsBase:     defaultChutesModelsBase,
		httpc:          defaultHTTPClient(),
		now:            time.Now,
		modelMap:       make(map[string]string),
		noncePools:     make(map[string]*chutesNoncePool),
		takenNonces:    make(map[[2]string]time.Time),
		proofCache:     make(map[string]chutesVerificationResult),
		verifyEvidence: verifyChutesEvidenceWithSidecar,
	}
}

func (c *chutesE2EEClient) InvokeStreaming(
	ctx context.Context,
	req *qtypes.OpenAIChatRequest,
	body *qtypes.AnthropicMessagesRequest,
	out io.Writer,
	options ...InvokeOptions,
) error {
	option := firstOptions(options)
	apiKey := strings.TrimSpace(option.ProviderAPIKey)
	if apiKey == "" {
		apiKey = c.apiKey
	}
	if apiKey == "" {
		return errors.New("llm/chutes: missing api key")
	}
	if req == nil {
		return errors.New("llm/chutes: missing request")
	}

	upstreamID := directModelID("chutes", req.Model, option.UpstreamModel)
	var messages []chatMessage
	if err := fetchedLast(ctx, body, upstreamID, func(ctx context.Context) (err error) {
		messages, err = openAICompatibleMessagesWithFetchedImages(ctx, body)
		return err
	}); err != nil {
		return err
	}
	if strings.TrimSpace(upstreamID) == "" {
		return errors.New("llm/chutes: missing upstream model")
	}
	requestBody := buildOpenAICompatibleRequest("chutes", upstreamID, req, body, messages)
	requestBody.Stream = true
	// From here on the invocation works from what the provider published:
	// its model map, its instances and nonces, and their attestation, read
	// from a cache or from a fetch another invocation started and this one
	// waited for. Neither asks for a connection on ctx, so the invocation is
	// marked as having reached the provider: a failure from here on is the
	// provider's, as it is when this invocation does the fetch itself.
	upstreamtrace.MarkAsked(ctx)
	ctx, sends := sendcheck.WithWatch(ctx)
	// over reports that the invocation has nothing more to do: the check on its
	// context refused a send, or the context ended. That says nothing about the
	// pool or about another instance.
	over := func() bool { return sends.Refused() || ctx.Err() != nil }
	chuteID, err := c.resolveChuteID(ctx, apiKey, upstreamID)
	if err != nil {
		return err
	}

	poolKey := chutesPoolKey(apiKey, chuteID)
	excluded := make(map[string]struct{})
	var failures []string
	var lastErr error
	var lastInvokeErr error
	var lastVerificationErr error
	// Whether these two are how something ended that was sent, not a refusal.
	var invokeSent, verificationSent bool
	refreshed := false
	for len(excluded) < chutesMaxInstanceTries {
		invocation, takeErr := c.takeInvocation(ctx, apiKey, chuteID, poolKey, excluded, refreshed)
		if takeErr != nil {
			lastErr = takeErr
			if !refreshed && !over() {
				c.dropNoncePool(poolKey)
				refreshed = true
				continue
			}
			failures = append(failures, "discovery")
			break
		}
		excluded[invocation.instanceID] = struct{}{}

		verification, err := c.verifyInvocation(ctx, apiKey, chuteID, invocation)
		if err != nil {
			lastErr = err
			lastVerificationErr, verificationSent = err, !sends.HeldBack()
			failures = append(failures, "attestation")
			if over() {
				break
			}
			continue
		}
		RecordProviderProof(ctx, verification.Policy, verification.VerifiedAt, verification.ExpiresAt, verification.evidence)
		counted := &byteCountingWriter{writer: out}
		err = c.invokeEncryptedStream(ctx, apiKey, chuteID, invocation, requestBody, counted)
		if err == nil {
			return nil
		}
		if counted.opened || counted.bytes > 0 || !chutesRetryableError(err) {
			return err
		}
		lastErr = err
		lastInvokeErr, invokeSent = err, !sends.HeldBack()
		failures = append(failures, "invoke")
		if over() {
			break
		}
	}
	if len(failures) == 0 {
		failures = append(failures, "no_instances")
	}
	terminalErr, sent := lastInvokeErr, invokeSent
	if terminalErr == nil {
		// Exhausting an excluded pool is a consequence, not the reason its
		// instances failed. Preserve the attestation error for diagnostics.
		terminalErr, sent = lastVerificationErr, verificationSent
	}
	if terminalErr == nil {
		terminalErr = lastErr
	}
	if sent {
		// An instance failed, whatever the check on the invocation's context said
		// to the requests after that.
		sendcheck.NoteOutcome(ctx)
	}
	if terminalErr != nil {
		return fmt.Errorf(
			"llm/chutes: no attested E2E instance succeeded (%s): %w",
			strings.Join(failures, ","),
			terminalErr,
		)
	}
	return fmt.Errorf("llm/chutes: no attested E2E instance succeeded (%s)", strings.Join(failures, ","))
}

type byteCountingWriter struct {
	opened bool
	writer io.Writer
	bytes  int64
}

func (w *byteCountingWriter) UpstreamOpened() bool {
	w.opened = upstreamerror.Open(w.writer)
	return w.opened
}

func (w *byteCountingWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	w.bytes += int64(n)
	return n, err
}

func chutesPoolKey(apiKey, chuteID string) string {
	digest := sha256.Sum256([]byte(apiKey))
	return chuteID + ":" + hex.EncodeToString(digest[:8])
}

func chutesProofKey(chuteID string, invocation *chutesInvocation) string {
	// The one-use invocation nonce changes on every request. All the
	// discovery inputs to workload verification must stay the same.
	identity, _ := json.Marshal([5]string{chuteID, invocation.instanceID, invocation.configID, invocation.version, invocation.e2ePubkey})
	digest := sha256.Sum256(identity)
	return hex.EncodeToString(digest[:])
}

func (c *chutesE2EEClient) resolveChuteID(ctx context.Context, apiKey, model string) (string, error) {
	if chutesUUIDPattern.MatchString(model) {
		return model, nil
	}
	lookup := func() string {
		c.modelMu.RLock()
		defer c.modelMu.RUnlock()
		if c.now().After(c.modelExpires) {
			return ""
		}
		if chuteID := c.modelMap[model]; chuteID != "" {
			return chuteID
		}
		return c.modelMap[strings.ToLower(model)]
	}
	if chuteID := lookup(); chuteID != "" {
		return chuteID, nil
	}
	if err := c.refreshModelMap(ctx, apiKey); err != nil {
		return "", err
	}
	if chuteID := lookup(); chuteID != "" {
		return chuteID, nil
	}
	// A cache can still be fresh while a newly published model is absent.
	c.modelMu.Lock()
	c.modelExpires = time.Time{}
	c.modelMu.Unlock()
	if err := c.refreshModelMap(ctx, apiKey); err != nil {
		return "", err
	}
	if chuteID := lookup(); chuteID != "" {
		return chuteID, nil
	}
	return "", fmt.Errorf("llm/chutes: model %q is not an active confidential chute", model)
}

// endedFetch is the error of a shared fetch that ended with the invocation that
// began it: the check on that one's context refused a send, or the context was
// over.
type endedFetch struct{ error }

// fetchOnce makes one fetch for all invocations that want key at the same time,
// on the context of the one that came first. The fetch runs beside them, and
// each waits for it until its own context is over; for the others it goes on.
//
// The fetch can end with the first one alone: that one was canceled or its time
// was over, or the check on its context (internal/sendcheck) refused the send,
// as for an item of a sealed batch that its worker may not go on with. That is
// no failure of the provider, so each of the others then fetches for itself.
// They do not share again: one of them could spend all its time on fetches that
// end with somebody else.
func fetchOnce(ctx context.Context, group *singleflight.Group, key string, fetch func(context.Context) (any, error)) (any, error) {
	own := false
	fetched := group.DoChan(key, func() (value any, err error) {
		defer panicguard.Catch("chutes_fetch", "", func(failure error) { value, err = nil, failure })
		own = true
		watched, sends := sendcheck.WithWatch(ctx)
		defer func() {
			if recover() != nil {
				log.Printf("chutes.shared_fetch outcome=panic")
				err = errors.New("llm/chutes: a shared fetch panicked")
			}
			if err != nil && (sends.Refused() || ctx.Err() != nil) {
				err = endedFetch{err}
			}
		}()
		return fetch(watched)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-fetched:
		ended, ok := result.Err.(endedFetch)
		switch {
		case !ok:
			return result.Val, result.Err
		case own:
			return nil, ended.error
		case ctx.Err() != nil:
			return nil, ctx.Err()
		}
		return fetch(ctx)
	}
}

func (c *chutesE2EEClient) refreshModelMap(ctx context.Context, apiKey string) error {
	_, err := fetchOnce(ctx, &c.modelGroup, "models", func(ctx context.Context) (any, error) {
		c.modelMu.RLock()
		fresh := c.now().Before(c.modelExpires)
		c.modelMu.RUnlock()
		if fresh {
			return nil, nil
		}
		var listing chutesModelList
		if err := c.getJSON(ctx, c.modelsBase+"/v1/models", apiKey, &listing); err != nil {
			return nil, fmt.Errorf("llm/chutes: refresh model map: %w", err)
		}
		mapped := make(map[string]string, len(listing.Data)*2)
		for _, entry := range listing.Data {
			if !entry.ConfidentialCompute || strings.TrimSpace(entry.ID) == "" ||
				!chutesUUIDPattern.MatchString(strings.TrimSpace(entry.ChuteID)) {
				continue
			}
			mapped[entry.ID] = entry.ChuteID
			mapped[strings.ToLower(entry.ID)] = entry.ChuteID
		}
		if len(mapped) == 0 {
			return nil, errors.New("llm/chutes: confidential model map is empty")
		}
		c.modelMu.Lock()
		c.modelMap = mapped
		c.modelExpires = c.now().Add(chutesModelMapTTL)
		c.modelMu.Unlock()
		return nil, nil
	})
	return err
}

func (c *chutesE2EEClient) takeInvocation(
	ctx context.Context,
	apiKey, chuteID, poolKey string,
	excluded map[string]struct{},
	forceRefresh bool,
) (*chutesInvocation, error) {
	if !forceRefresh {
		if invocation := c.takeCachedInvocation(poolKey, excluded); invocation != nil {
			return invocation, nil
		}
	}
	if err := c.refreshNoncePool(ctx, apiKey, chuteID, poolKey); err != nil {
		return nil, err
	}
	if invocation := c.takeCachedInvocation(poolKey, excluded); invocation != nil {
		return invocation, nil
	}
	return nil, errors.New("llm/chutes: no unused E2E invocation nonce")
}

func (c *chutesE2EEClient) takeCachedInvocation(poolKey string, excluded map[string]struct{}) *chutesInvocation {
	c.nonceMu.Lock()
	defer c.nonceMu.Unlock()
	pool := c.noncePools[poolKey]
	if pool == nil || !c.now().Before(pool.expiresAt) {
		delete(c.noncePools, poolKey)
		return nil
	}
	for index := range pool.instances {
		instance := &pool.instances[index]
		if _, skip := excluded[instance.InstanceID]; skip {
			continue
		}
		for len(instance.Nonces) > 0 {
			nonce := instance.Nonces[0]
			instance.Nonces = instance.Nonces[1:]
			if _, taken := c.takenNonces[[2]string{instance.InstanceID, nonce}]; taken {
				continue
			}
			c.takenNonces[[2]string{instance.InstanceID, nonce}] = c.now().Add(chutesNonceMemory)
			return &chutesInvocation{
				instanceID: instance.InstanceID,
				configID:   instance.ConfigID,
				version:    instance.Version,
				e2ePubkey:  instance.E2EPubkey,
				nonce:      nonce,
			}
		}
	}
	return nil
}

func (c *chutesE2EEClient) refreshNoncePool(ctx context.Context, apiKey, chuteID, poolKey string) error {
	_, err := fetchOnce(ctx, &c.nonceGroup, poolKey, func(ctx context.Context) (any, error) {
		var discovered chutesDiscoveryResponse
		asked := c.now()
		endpoint := c.apiBase + "/e2e/instances/" + url.PathEscape(chuteID)
		if err := c.getJSON(ctx, endpoint, apiKey, &discovered); err != nil {
			return nil, fmt.Errorf("llm/chutes: discover E2E instances: %w", err)
		}
		if len(discovered.Instances) == 0 {
			return nil, errors.New("llm/chutes: no E2E-capable instances")
		}
		valid := make([]chutesInstance, 0, len(discovered.Instances))
		for _, instance := range discovered.Instances {
			pubkey, decodeErr := base64.StdEncoding.DecodeString(instance.E2EPubkey)
			if strings.TrimSpace(instance.InstanceID) == "" || decodeErr != nil || len(pubkey) != 1184 || len(instance.Nonces) == 0 {
				continue
			}
			validNonces := instance.Nonces[:0]
			for _, nonce := range instance.Nonces {
				if strings.TrimSpace(nonce) != "" {
					validNonces = append(validNonces, nonce)
				}
			}
			instance.Nonces = validNonces
			if len(instance.Nonces) > 0 {
				valid = append(valid, instance)
			}
		}
		if len(valid) == 0 {
			return nil, errors.New("llm/chutes: discovery returned no valid E2E instances")
		}
		ttl := time.Duration(discovered.NonceExpiresIn) * time.Second
		if ttl <= 0 || ttl > 60*time.Second {
			ttl = 55 * time.Second
		}
		// Leave time for attestation and invocation; never hand out a nonce at
		// the provider's exact expiry boundary.
		ttl -= 5 * time.Second
		if ttl <= 0 {
			return nil, errors.New("llm/chutes: discovery nonce lifetime is too short")
		}
		// The provider may have made the list as soon as it was asked, so the
		// nonces' time runs from there and not from when the list came.
		c.nonceMu.Lock()
		defer c.nonceMu.Unlock()
		now, expiresAt := c.now(), asked.Add(ttl)
		if !now.Before(expiresAt) {
			return nil, errors.New("llm/chutes: the nonces had expired when their list came")
		}
		c.noncePools[poolKey] = &chutesNoncePool{instances: valid, expiresAt: expiresAt}
		maps.DeleteFunc(c.takenNonces, func(_ [2]string, until time.Time) bool { return !now.Before(until) })
		return nil, nil
	})
	return err
}

func (c *chutesE2EEClient) dropNoncePool(poolKey string) {
	c.nonceMu.Lock()
	delete(c.noncePools, poolKey)
	c.nonceMu.Unlock()
}

func (c *chutesE2EEClient) verifyInvocation(
	ctx context.Context,
	apiKey, chuteID string,
	invocation *chutesInvocation,
) (*chutesVerificationResult, error) {
	// Don't put large evidence in the shared proof cache, or attach a new
	// report to an old verification. The opt-in path verifies its own bundle.
	if stapleRequested(ctx) {
		return c.verifyFreshInvocation(ctx, apiKey, chuteID, invocation, true)
	}
	proofKey := chutesProofKey(chuteID, invocation)
	c.proofMu.RLock()
	cached := c.proofCache[proofKey]
	c.proofMu.RUnlock()
	if c.now().Before(cached.ExpiresAt) {
		return &cached, nil
	}
	verified, err := fetchOnce(ctx, &c.proofGroup, proofKey, func(ctx context.Context) (any, error) {
		c.proofMu.RLock()
		cachedResult := c.proofCache[proofKey]
		c.proofMu.RUnlock()
		if c.now().Before(cachedResult.ExpiresAt) {
			return &cachedResult, nil
		}
		result, err := c.verifyFreshInvocation(ctx, apiKey, chuteID, invocation, false)
		if err != nil {
			return nil, err
		}
		c.proofMu.Lock()
		c.proofCache[proofKey] = *result
		c.proofMu.Unlock()
		return result, nil
	})
	if err != nil {
		return nil, err
	}
	result, ok := verified.(*chutesVerificationResult)
	if !ok || result == nil {
		return nil, errors.New("llm/chutes: attestation verification returned no result")
	}
	return result, nil
}

func (c *chutesE2EEClient) verifyFreshInvocation(ctx context.Context, apiKey, chuteID string, invocation *chutesInvocation, staple bool) (*chutesVerificationResult, error) {
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, fmt.Errorf("llm/chutes: generate attestation nonce: %w", err)
	}
	attestationNonce := hex.EncodeToString(nonceBytes)
	endpoint := c.apiBase + "/instances/" + url.PathEscape(invocation.instanceID) +
		"/evidence?nonce=" + url.QueryEscape(attestationNonce)
	evidence, err := c.getRawJSON(ctx, endpoint, apiKey, chutesEvidenceMaxBytes)
	if err != nil {
		return nil, fmt.Errorf("llm/chutes: fetch instance evidence: %w", err)
	}
	envelope := &chutesEvidenceEnvelope{
		ChuteID:   chuteID,
		Instance:  invocation.instanceID,
		Nonce:     attestationNonce,
		E2EPubkey: invocation.e2ePubkey,
		Evidence:  evidence,
	}
	// This hint only triggers a lookup. The sidecar requires the result
	// based on the pinned VM measurements, not on this unsigned field.
	var hint struct {
		Workload *struct{} `json:"workload"`
	}
	if err := json.Unmarshal(evidence, &hint); err != nil {
		return nil, errors.New("llm/chutes: malformed evidence wrapper")
	}
	if hint.Workload != nil {
		envelope.ConfigID, envelope.Version = invocation.configID, invocation.version
		if err := c.lookupChutesWorkload(ctx, envelope); err != nil {
			return nil, err
		}
	}
	result, err := c.verifyEvidence(ctx, envelope)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, errors.New("llm/chutes: attestation verification returned no result")
	}
	if staple {
		result.evidence = chutesStaple(*envelope)
	}
	return result, nil
}

// Look up the allocation and published image independently of the quote.
// A rolling chute may serve several versions: never substitute the latest
// digest for the one belonging to this specific instance.
func (c *chutesE2EEClient) lookupChutesWorkload(ctx context.Context, envelope *chutesEvidenceEnvelope) error {
	if !chutesUUIDPattern.MatchString(envelope.ChuteID) || strings.TrimSpace(envelope.ConfigID) == "" || strings.TrimSpace(envelope.Version) == "" {
		return errors.New("llm/chutes: incomplete instance workload discovery")
	}
	var chute struct {
		ID           string `json:"chute_id"`
		NodeSelector struct {
			GPUCount int `json:"gpu_count"`
		} `json:"node_selector"`
	}
	if err := c.getJSON(ctx, c.apiBase+"/chutes/"+envelope.ChuteID, "", &chute); err != nil {
		return fmt.Errorf("llm/chutes: lookup GPU allocation: %w", err)
	}
	if chute.ID != envelope.ChuteID || chute.NodeSelector.GPUCount < 1 || chute.NodeSelector.GPUCount > 8 {
		return errors.New("llm/chutes: invalid chute GPU allocation")
	}
	envelope.GPUCount = chute.NodeSelector.GPUCount
	for page := 0; page < 16; page++ {
		var listing struct {
			Page  int `json:"page"`
			Limit int `json:"limit"`
			Total int `json:"total"`
			Items []struct {
				ChuteID  string `json:"chute_id"`
				Versions []struct {
					Version string `json:"version"`
					Digest  string `json:"image_digest"`
				} `json:"versions"`
			} `json:"items"`
		}
		if err := c.getJSON(ctx, fmt.Sprintf("%s/chutes/image_digests?page=%d", c.apiBase, page), "", &listing); err != nil {
			return fmt.Errorf("llm/chutes: lookup published digests: %w", err)
		}
		if listing.Page != page || listing.Limit < 1 || listing.Total < 1 || len(listing.Items) > listing.Limit {
			return errors.New("llm/chutes: malformed image digest listing")
		}
		for _, item := range listing.Items {
			if item.ChuteID != envelope.ChuteID {
				continue
			}
			for _, v := range item.Versions {
				if v.Version == envelope.Version {
					if envelope.ImageDigest != "" || v.Digest == "" {
						return errors.New("llm/chutes: ambiguous published image digest")
					}
					envelope.ImageDigest = v.Digest
				}
			}
		}
		if envelope.ImageDigest != "" {
			return nil
		}
		if (page+1)*listing.Limit >= listing.Total {
			break
		}
	}
	return errors.New("llm/chutes: no published image digest for this chute version")
}

func chutesStaple(envelope chutesEvidenceEnvelope) string {
	// Only export verifier inputs. For 1.6 the receipt covers the expected
	// workload from discovery, plus the fields matched to the signed body.
	// Never relay arbitrary wrapper fields, headers or invocation nonces.
	var proof struct {
		Certificate  string `json:"certificate"`
		Signature    string `json:"signature"`
		AttestedBody string `json:"attested_body"`
		Workload     *struct {
			ChuteID     string `json:"chute_id"`
			ConfigID    string `json:"config_id"`
			ImageDigest string `json:"image_digest"`
		} `json:"workload,omitempty"`
		GPURaw    string `json:"gpu_evidence_raw,omitempty"`
		SwitchRaw string `json:"nvswitch_evidence_raw,omitempty"`
	}
	if len(envelope.Evidence) > chutesEvidenceMaxBytes || json.Unmarshal(envelope.Evidence, &proof) != nil ||
		proof.Certificate == "" || proof.Signature == "" || proof.AttestedBody == "" {
		return ""
	}
	if proof.Workload == nil {
		envelope.ChuteID = ""
		proof.GPURaw, proof.SwitchRaw = "", ""
	}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > maxStapleBytes {
		return ""
	}
	envelope.Evidence = raw
	b, err := json.Marshal(envelope)
	if err != nil || len(b) > maxStapleBytes {
		return ""
	}
	return string(b)
}

func (c *chutesE2EEClient) invokeEncryptedStream(
	ctx context.Context,
	apiKey, chuteID string,
	invocation *chutesInvocation,
	payload openAICompatibleRequest,
	out io.Writer,
) error {
	encrypted, err := buildChutesEncryptedRequest(invocation.e2ePubkey, payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.apiBase+"/e2e/invoke",
		bytes.NewReader(encrypted.blob),
	)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("User-Agent", "TrustedRouter/1.0")
	req.Header.Set("X-Chute-Id", chuteID)
	req.Header.Set("X-Instance-Id", invocation.instanceID)
	req.Header.Set("X-E2E-Nonce", invocation.nonce)
	req.Header.Set("X-E2E-Stream", "true")
	req.Header.Set("X-E2E-Path", "/v1/chat/completions")
	req.Header.Set("X-E2EE-Usage-Passthrough", "true")
	resp, err := streamhttp.Do(c.httpc, req)
	if err != nil {
		return fmt.Errorf("llm/chutes: encrypted invoke: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return &upstreamHTTPError{status: resp.StatusCode, body: "chutes encrypted invoke failed"}
	}
	upstreamerror.Open(out)
	return translateChutesEncryptedStream(resp.Body, out, encrypted.responseSK)
}

func chutesRetryableError(err error) bool {
	status, ok := HTTPStatusFromError(err)
	if !ok {
		return true
	}
	return status == http.StatusForbidden || status == http.StatusNotFound || status == http.StatusGone ||
		status == http.StatusUpgradeRequired || status == http.StatusTooManyRequests || status >= 500
}

func (c *chutesE2EEClient) getJSON(ctx context.Context, endpoint, apiKey string, target any) error {
	body, err := c.getRawJSON(ctx, endpoint, apiKey, chutesDiscoveryMaxBytes)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, target); err != nil {
		return fmt.Errorf("decode JSON: %w", err)
	}
	return nil
}

func (c *chutesE2EEClient) getRawJSON(
	ctx context.Context,
	endpoint, apiKey string,
	maxBytes int64,
) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "TrustedRouter/1.0")
	resp, err := c.httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, &upstreamHTTPError{status: resp.StatusCode, body: "chutes metadata request failed"}
	}
	limited := io.LimitReader(resp.Body, maxBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", maxBytes)
	}
	if !json.Valid(body) {
		return nil, errors.New("response is not valid JSON")
	}
	return json.RawMessage(body), nil
}
