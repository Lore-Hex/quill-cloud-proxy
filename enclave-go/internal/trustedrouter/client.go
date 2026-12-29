// Package trustedrouter is the metadata-only control-plane client used by the
// attested gateway. It sends API-key lookup hashes, model/routing preferences,
// and token counts; it never sends prompt or completion text.
package trustedrouter

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/requesttiming"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowobserve"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/speech"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/transcription"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const internalTokenHeader = "x-trustedrouter-internal-token"

// timeLeftHeader tells the control plane how many milliseconds an authorize's
// caller goes on waiting, counted from the moment this try is sent. All tries
// share one budget, so a second try has less than the control plane's own
// limit; a hold that it made after this client had given up would belong to no
// request and stay until it expires.
const timeLeftHeader = "X-TR-Time-Left-Ms"

const trustedSyntheticApp = "TrustedRouter Synthetic"

const imageOutputTokenEstimate = 1290

const signedReceiptTotalFeeBasisPoints = 1200
const rampartFeeBasisPoints = 550

const (
	publicModelsFreshTTL = 5 * time.Minute
	publicModelsStaleTTL = 30 * time.Minute
	publicModelsMaxBytes = 8 << 20

	// Per-model endpoint manifests are small (the largest, 50 routes, is
	// about 94 KB) but keyed by caller-chosen IDs, so the anonymous cache is
	// bounded by count and bytes and an oversized manifest is served
	// without being retained.
	publicModelEndpointsCacheEntries  = 2048
	publicModelEndpointsCacheBytes    = 16 << 20
	publicModelEndpointsEntryMaxBytes = 1 << 20
	// Approximate per-entry bookkeeping charged against the byte budget, so
	// many tiny `{"data":[]}` manifests cannot hide behind their body size.
	publicModelEndpointsEntryOverhead = 128
	// Longest accepted author/slug model ID. Real IDs are under 100 bytes.
	publicModelIDMaxBytes = 256
)

var imageDataURLPattern = regexp.MustCompile(`data:image/[^;"\s]+;base64,[A-Za-z0-9+/=_-]+`)

var requestLogIDPattern = regexp.MustCompile(`^rlog_[0-9a-f]{32}$`)

type requestLogIDContextKey struct{}

type clientContextContextKey struct{}

// WithRequestLogID associates the enclave audit-log ID with control-plane
// settlement and refund calls made for the request.
func WithRequestLogID(ctx context.Context, requestLogID string) context.Context {
	return context.WithValue(ctx, requestLogIDContextKey{}, requestLogID)
}

// RequestLogIDFromContext returns the request's well-formed audit-log ID, or "".
func RequestLogIDFromContext(ctx context.Context) string {
	return requestLogIDFromContext(ctx)
}

func requestLogIDFromContext(ctx context.Context) string {
	requestLogID, _ := ctx.Value(requestLogIDContextKey{}).(string)
	if !requestLogIDPattern.MatchString(requestLogID) {
		return ""
	}
	return requestLogID
}

// WithClientContext associates bounded, content-free SDK and retry telemetry
// with settlement and refund calls made for the request.
func WithClientContext(ctx context.Context, clientContext *qtypes.ClientContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if clientContext == nil {
		return ctx
	}
	return context.WithValue(ctx, clientContextContextKey{}, clientContext)
}

// ClientContextFromContext returns the client context attached by
// WithClientContext, or nil. Exported so the enclave's settlement retry queue
// can carry the value on its job (the retry worker runs on the queue's own
// context) exactly like the request log id.
func ClientContextFromContext(ctx context.Context) *qtypes.ClientContext {
	if ctx == nil {
		return nil
	}
	clientContext, _ := ctx.Value(clientContextContextKey{}).(*qtypes.ClientContext)
	return clientContext
}

type Client struct {
	peanutTime           peanutClock
	openAISafety         bool
	auctionGrantsEnabled bool
	asyncShadow          bool
	asyncNegotiate       bool
	asyncTicketKeys      map[string]asyncTicketKey
	asyncClock           func() time.Time
	shadow               shadowobserve.Observer
	shadowBoundary       shadowobserve.Boundary
	shadowSigner         spendlease.DigestSigner
	// baseURLs is ordered: index 0 is the configured billing authority, and
	// later entries are fallbacks used only when an earlier one cannot be
	// dialled. Observer/status services are never valid entries. See
	// endpoints.go for why only dial failures may advance it.
	baseURLs             []string
	configurationError   error
	internalToken        string
	httpc                *http.Client
	region               string
	authorizeRetry       retryPolicy
	credentialGuard      CredentialGuard
	billingBackoff       *BillingBackoff
	modelsMu             sync.Mutex
	modelsBody           []byte
	modelsFetched        time.Time
	fullModelsMu         sync.Mutex
	fullModelsBody       []byte
	fullModelsFetched    time.Time
	compactModelsMu      sync.Mutex
	compactModelsBody    []byte
	compactModelsFetched time.Time
	imageModelsMu        sync.Mutex
	imageModelsBody      []byte
	imageModelsFetched   time.Time
	videoModelsMu        sync.Mutex
	videoModelsBody      []byte
	videoModelsFetched   time.Time
	// Anonymous per-model endpoint manifests, keyed by validated model ID.
	modelEndpointsMu    sync.Mutex
	modelEndpoints      map[string]publicCatalogEntry
	modelEndpointsBytes int
	spendLease          *spendLeaseProtocol
	stageDBootSigner    spendlease.DigestSigner
	bootCapabilities    BootCapabilities
}

// CachedModelOutputLimit returns a known output cap from the public catalog
// already held by this enclave. It never fetches on the inference path. Zero
// means unknown (including absent/null limits), not unlimited provider output.
// Do not confuse context_length, which includes input, with an output cap.
func (c *Client) CachedModelOutputLimit(model string) int {
	if c == nil {
		return 0
	}
	c.modelsMu.Lock()
	defer c.modelsMu.Unlock()
	var catalog struct {
		Data []struct {
			ID              string `json:"id"`
			MaxOutputTokens int    `json:"max_output_tokens"`
			TopProvider     struct {
				MaxCompletionTokens int `json:"max_completion_tokens"`
			} `json:"top_provider"`
		} `json:"data"`
	}
	if json.Unmarshal(c.modelsBody, &catalog) != nil {
		return 0
	}
	limit := 0
	for _, row := range catalog.Data {
		if row.ID == model {
			for _, n := range []int{row.MaxOutputTokens, row.TopProvider.MaxCompletionTokens} {
				if n > 0 && (limit == 0 || n < limit) {
					limit = n
				}
			}
		}
	}
	return limit
}

// CredentialGuard lets the enclave reject repeated definitive credential
// failures before they reach the control plane. Implementations receive only
// the existing one-way API-key lookup hash, never the raw bearer.
type CredentialGuard interface {
	BeforeCredentialCheck(context.Context, string) error
	AfterCredentialCheck(context.Context, string, error)
}

// SetCredentialGuard installs the in-enclave credential abuse control. Startup
// calls this before the serving loop begins, so request goroutines only read it.
func (c *Client) SetCredentialGuard(guard CredentialGuard) {
	if c != nil {
		c.credentialGuard = guard
	}
}

// CheckCredential applies the cheap pre-control-plane half of the guard. The
// public request router uses it for missing-bearer failures that never call an
// authorization method; individual client methods repeat it defensively.
//
// An item of a sealed Pool batch passes without it. It runs under its order,
// which goes on when the key that placed it is disabled
// (docs/design/sealed-pool-orders.md, "The buyer's key"), so a refusal of that
// key that this gateway still remembers says nothing about the item.
func (c *Client) CheckCredential(ctx context.Context, bearer string) error {
	if _, _, sealed := SealedItem(ctx); sealed && auctionGrantRunFromContext(ctx) != nil {
		return nil
	}
	_, err := c.beforeCredentialCheck(ctx, bearer)
	return err
}

// ObserveCredentialResult records a definitive credential rejection that was
// produced at the router's bearer gate rather than by a client method.
func (c *Client) ObserveCredentialResult(ctx context.Context, bearer string, err error) {
	lookupHash := requestLookupHash(ctx, bearer)
	c.afterCredentialCheck(ctx, lookupHash, err)
}

func (c *Client) beforeCredentialCheck(ctx context.Context, bearer string) (string, error) {
	lookupHash := requestLookupHash(ctx, bearer)
	if c == nil || c.credentialGuard == nil {
		return lookupHash, nil
	}
	err := c.credentialGuard.BeforeCredentialCheck(ctx, lookupHash)
	// A negative-cache hit is already a definitive credential rejection.
	var controlErr *ControlPlaneError
	if IsDefinitiveInvalidCredential(err) || (errors.As(err, &controlErr) && controlErr.StatusCode == http.StatusUnauthorized && controlErr.Type == "auth_cached_reject") {
		c.billingBackoff.ForgetCredential(lookupHash)
	}
	return lookupHash, err
}

func (c *Client) afterCredentialCheck(ctx context.Context, lookupHash string, err error) {
	if c != nil && IsDefinitiveInvalidCredential(err) {
		c.billingBackoff.ForgetCredential(lookupHash)
	}
	if c != nil && c.credentialGuard != nil {
		c.credentialGuard.AfterCredentialCheck(ctx, lookupHash, err)
	}
}

func NewFromEnv() *Client {
	baseURLs, configurationError := parseControlPlaneEndpoints(os.Getenv("TR_CONTROL_PLANE_BASE_URL"))
	return &Client{
		asyncNegotiate:     asyncFlag(nil),
		asyncShadow:        shadowFlag(nil),
		asyncTicketKeys:    asyncPublicKeys(nil),
		baseURLs:           baseURLs,
		configurationError: configurationError,
		internalToken:      os.Getenv("TR_INTERNAL_GATEWAY_TOKEN"),
		region:             os.Getenv("TR_REGION"),
		httpc:              newControlPlaneHTTPClient(),
		authorizeRetry:     defaultAuthorizeRetryPolicy(),
		billingBackoff:     billingBackoffFromEnv(),
	}
}

func NewFromBootstrap(boot *qtypes.BootstrapData) *Client {
	baseURLs, configurationError := parseControlPlaneEndpoints(os.Getenv("TR_CONTROL_PLANE_BASE_URL"))
	if configurationError == nil && len(baseURLs) == 0 && boot != nil {
		baseURLs, configurationError = parseControlPlaneEndpoints(boot.TrustedRouterBaseURL)
	}
	internalToken := os.Getenv("TR_INTERNAL_GATEWAY_TOKEN")
	if internalToken == "" && boot != nil {
		internalToken = boot.TrustedRouterInternalToken
	}
	region := os.Getenv("TR_REGION")
	if region == "" && boot != nil {
		region = boot.Region
	}
	return &Client{
		asyncNegotiate:     asyncFlag(boot),
		asyncShadow:        shadowFlag(boot),
		asyncTicketKeys:    asyncPublicKeys(boot),
		baseURLs:           baseURLs,
		configurationError: configurationError,
		internalToken:      strings.TrimSpace(internalToken),
		region:             region,
		httpc:              newControlPlaneHTTPClient(),
		authorizeRetry:     defaultAuthorizeRetryPolicy(),
		billingBackoff:     billingBackoffFromEnv(),
	}
}

func New(baseURL, internalToken string, httpc *http.Client) *Client {
	if httpc == nil {
		httpc = newControlPlaneHTTPClient()
	}
	baseURLs, configurationError := parseControlPlaneEndpoints(baseURL)
	return &Client{
		asyncNegotiate:     asyncFlag(nil),
		asyncShadow:        shadowFlag(nil),
		asyncTicketKeys:    asyncPublicKeys(nil),
		baseURLs:           baseURLs,
		configurationError: configurationError,
		internalToken:      internalToken,
		httpc:              httpc,
		authorizeRetry:     defaultAuthorizeRetryPolicy(),
		billingBackoff:     billingBackoffFromEnv(),
	}
}

func (c *Client) Enabled() bool {
	if c == nil {
		return false
	}
	return c.configurationError != nil || (len(c.baseURLs) > 0 && c.internalToken != "")
}

// EnableOpenAISafetyIdentifiers declares support on internal authorization
// requests. Configure once at gateway startup, before serving traffic.
func (c *Client) EnableOpenAISafetyIdentifiers() { c.openAISafety = true }

// ConfigurationError reports a fail-closed control-plane configuration error.
// Callers that own process startup should treat it as fatal so health checks
// cannot stay green while every metered request is guaranteed to fail.
func (c *Client) ConfigurationError() error {
	if c == nil {
		return nil
	}
	return c.configurationError
}

// ProductionConfigurationError rejects both malformed and absent billing
// configuration. Local unit tests may construct a disabled Client explicitly,
// but a deployed enclave must never turn a missing URL or token into the
// legacy unmetered device-key path.
func (c *Client) ProductionConfigurationError() error {
	if c == nil {
		return fmt.Errorf("trustedrouter: control-plane client is nil")
	}
	if c.configurationError != nil {
		return c.configurationError
	}
	if len(c.baseURLs) == 0 {
		return fmt.Errorf("trustedrouter: control-plane endpoint is required")
	}
	if strings.TrimSpace(c.internalToken) == "" {
		return fmt.Errorf("trustedrouter: internal gateway token is required")
	}
	return nil
}

// PublicModels returns the public model catalog through the same attested
// origin clients use for inference. The catalog contains public metadata only;
// this request carries neither a user bearer nor the internal gateway token.
// A short cache avoids turning catalog discovery into a control-plane hot path,
// while a bounded stale copy keeps SDK discovery available during a brief
// control-plane interruption.
func (c *Client) PublicModels(ctx context.Context) ([]byte, error) {
	if err := c.publicCatalogConfigured(); err != nil {
		return nil, err
	}
	c.modelsMu.Lock()
	defer c.modelsMu.Unlock()
	return cachedPublicCatalog(&c.modelsBody, &c.modelsFetched, "enclave.models_stale_fallback", func() ([]byte, error) {
		return c.fetchPublicCatalog(ctx, "/v1/models", "/models", validPublicCatalogList)
	})
}

// PublicModelsWithEndpoints returns the complete public catalog, including
// each row's trustedrouter.endpoints, as served by the control plane for
// GET /v1/models?include=endpoints. It is a second copy with the same
// anonymous, bounded, stale-if-error semantics as PublicModels. A control
// plane that predates the slim default list ignores the parameter and returns
// the complete list, so either deploy order is correct.
func (c *Client) PublicModelsWithEndpoints(ctx context.Context) ([]byte, error) {
	if err := c.publicCatalogConfigured(); err != nil {
		return nil, err
	}
	c.fullModelsMu.Lock()
	defer c.fullModelsMu.Unlock()
	return cachedPublicCatalog(&c.fullModelsBody, &c.fullModelsFetched, "enclave.full_models_stale_fallback", func() ([]byte, error) {
		return c.fetchPublicCatalog(ctx, "/v1/models?include=endpoints", "/models?include=endpoints", validPublicCatalogList)
	})
}

// PublicModelsCompact returns the compact public catalog served by the control
// plane for GET /v1/models?view=compact. It is cached separately from
// PublicModels and PublicModelsWithEndpoints with the same semantics.
func (c *Client) PublicModelsCompact(ctx context.Context) ([]byte, error) {
	if err := c.publicCatalogConfigured(); err != nil {
		return nil, err
	}
	c.compactModelsMu.Lock()
	defer c.compactModelsMu.Unlock()
	return cachedPublicCatalog(&c.compactModelsBody, &c.compactModelsFetched, "enclave.compact_models_stale_fallback", func() ([]byte, error) {
		return c.fetchPublicCatalog(ctx, "/v1/models?view=compact", "/models?view=compact", validPublicCatalogList)
	})
}

// PublicImageModels returns the image-only capability catalog with the same
// anonymous, bounded, stale-if-error semantics as PublicModels.
func (c *Client) PublicImageModels(ctx context.Context) ([]byte, error) {
	if err := c.publicCatalogConfigured(); err != nil {
		return nil, err
	}
	c.imageModelsMu.Lock()
	defer c.imageModelsMu.Unlock()
	return cachedPublicCatalog(&c.imageModelsBody, &c.imageModelsFetched, "enclave.image_models_stale_fallback", func() ([]byte, error) {
		return c.fetchPublicCatalog(ctx, "/v1/images/models", "/images/models", validPublicCatalogList)
	})
}

func (c *Client) PublicVideoModels(ctx context.Context) ([]byte, error) {
	if err := c.publicCatalogConfigured(); err != nil {
		return nil, err
	}
	c.videoModelsMu.Lock()
	defer c.videoModelsMu.Unlock()
	return cachedPublicCatalog(&c.videoModelsBody, &c.videoModelsFetched, "enclave.video_models_stale_fallback", func() ([]byte, error) {
		return c.fetchPublicCatalog(ctx, "/v1/videos/models", "/videos/models", validPublicCatalogList)
	})
}

func (c *Client) publicCatalogConfigured() error {
	if c != nil && c.configurationError != nil {
		return c.configurationError
	}
	if c == nil || len(c.baseURLs) == 0 {
		return fmt.Errorf("trustedrouter: no control-plane endpoint configured")
	}
	return nil
}

// cachedPublicCatalog serves one cached catalog copy: fresh for
// publicModelsFreshTTL, then refetched, with the last good body served for up
// to publicModelsStaleTTL when a refresh fails. The caller holds the copy's
// mutex, which also collapses concurrent refreshes into one control-plane call.
// Callers always receive their own copy of the body.
func cachedPublicCatalog(body *[]byte, fetched *time.Time, staleEvent string, fetch func() ([]byte, error)) ([]byte, error) {
	now := time.Now()
	if len(*body) > 0 && now.Sub(*fetched) <= publicModelsFreshTTL {
		return append([]byte(nil), *body...), nil
	}
	fresh, err := fetch()
	if err == nil {
		*body = append((*body)[:0], fresh...)
		*fetched = now
		return append([]byte(nil), *body...), nil
	}
	if len(*body) > 0 && now.Sub(*fetched) <= publicModelsStaleTTL {
		fmt.Fprintf(os.Stderr, "%s err=%q\n", staleEvent, err.Error())
		return append([]byte(nil), *body...), nil
	}
	return nil, err
}

func validPublicCatalogList(body []byte) bool {
	var envelope struct {
		Data []json.RawMessage `json:"data"`
	}
	return json.Unmarshal(body, &envelope) == nil && len(envelope.Data) > 0
}

var publicModelIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._:-]+$`)

// ValidPublicModelID accepts exactly one author/slug pair. Model IDs are path
// data, never a free-form URL: the pattern admits exactly one '/' and no '?',
// '#', '%' or whitespace, and dot segments are refused so a decoded "../.."
// cannot be resolved into a different control-plane path.
func ValidPublicModelID(modelID string) bool {
	if len(modelID) > publicModelIDMaxBytes || !publicModelIDPattern.MatchString(modelID) {
		return false
	}
	for _, segment := range strings.Split(modelID, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// PublicModelEndpoints relays the public per-route manifest for one model,
// GET /v1/models/{author}/{slug}/endpoints. The control plane serves it with
// no principal; this request carries neither a user bearer nor the internal
// gateway token. Unknown IDs are answered by the control plane with an empty
// list, so an empty "data" array is valid. Manifests are cached per model ID
// with the catalog's fresh/stale TTLs, under a bounded count and byte budget.
func (c *Client) PublicModelEndpoints(ctx context.Context, modelID string) ([]byte, error) {
	modelID = strings.TrimSpace(modelID)
	if !ValidPublicModelID(modelID) {
		return nil, fmt.Errorf("trustedrouter: invalid model id")
	}
	if err := c.publicCatalogConfigured(); err != nil {
		return nil, err
	}
	now := time.Now()
	c.modelEndpointsMu.Lock()
	cached, ok := c.modelEndpoints[modelID]
	c.modelEndpointsMu.Unlock()
	if ok && now.Sub(cached.fetched) <= publicModelsFreshTTL {
		return append([]byte(nil), cached.body...), nil
	}
	body, err := c.fetchPublicCatalog(ctx, "/v1/models/"+modelID+"/endpoints", "/models/{model}/endpoints", func(body []byte) bool {
		var envelope struct {
			Data *[]json.RawMessage `json:"data"`
		}
		return json.Unmarshal(body, &envelope) == nil && envelope.Data != nil
	})
	if err == nil {
		c.storePublicModelEndpoints(modelID, body, now)
		return body, nil
	}
	if ok && now.Sub(cached.fetched) <= publicModelsStaleTTL {
		fmt.Fprintf(os.Stderr, "enclave.model_endpoints_stale_fallback err=%q\n", err.Error())
		return append([]byte(nil), cached.body...), nil
	}
	return nil, err
}

type publicCatalogEntry struct {
	body    []byte
	fetched time.Time
}

func publicModelEndpointsCost(modelID string, body []byte) int {
	return len(modelID) + len(body) + publicModelEndpointsEntryOverhead
}

// storePublicModelEndpoints retains a manifest, evicting the oldest entries
// until both the count and byte budgets hold. An oversized manifest is served
// by the caller but never retained.
func (c *Client) storePublicModelEndpoints(modelID string, body []byte, fetched time.Time) {
	if len(body) > publicModelEndpointsEntryMaxBytes {
		return
	}
	cost := publicModelEndpointsCost(modelID, body)
	c.modelEndpointsMu.Lock()
	defer c.modelEndpointsMu.Unlock()
	if c.modelEndpoints == nil {
		c.modelEndpoints = make(map[string]publicCatalogEntry)
	}
	if previous, ok := c.modelEndpoints[modelID]; ok {
		c.modelEndpointsBytes -= publicModelEndpointsCost(modelID, previous.body)
		delete(c.modelEndpoints, modelID)
	}
	for len(c.modelEndpoints) > 0 &&
		(len(c.modelEndpoints) >= publicModelEndpointsCacheEntries || c.modelEndpointsBytes+cost > publicModelEndpointsCacheBytes) {
		oldestID := ""
		var oldest time.Time
		for id, entry := range c.modelEndpoints {
			if oldestID == "" || entry.fetched.Before(oldest) {
				oldestID, oldest = id, entry.fetched
			}
		}
		c.modelEndpointsBytes -= publicModelEndpointsCost(oldestID, c.modelEndpoints[oldestID].body)
		delete(c.modelEndpoints, oldestID)
	}
	c.modelEndpoints[modelID] = publicCatalogEntry{body: append([]byte(nil), body...), fetched: fetched}
	c.modelEndpointsBytes += cost
}

// PublicImageModelEndpoints relays one public endpoint manifest. Model IDs are
// path data, never a free-form URL; reject traversal and query injection before
// building the control-plane request.
func (c *Client) PublicImageModelEndpoints(ctx context.Context, modelID string) ([]byte, error) {
	modelID = strings.TrimSpace(modelID)
	if !ValidPublicModelID(modelID) {
		return nil, fmt.Errorf("trustedrouter: invalid image model id")
	}
	path := "/v1/images/models/" + modelID + "/endpoints"
	return c.fetchPublicCatalog(ctx, path, "/images/models/{model}/endpoints", func(body []byte) bool {
		var envelope struct {
			ID        string            `json:"id"`
			Endpoints []json.RawMessage `json:"endpoints"`
		}
		return json.Unmarshal(body, &envelope) == nil && envelope.ID == modelID
	})
}

func (c *Client) fetchPublicCatalog(
	ctx context.Context,
	path string,
	label string,
	valid func([]byte) bool,
) ([]byte, error) {
	if auctionGrantRunFromContext(ctx) != nil {
		return nil, auctionGrantControlPlaneForbiddenError(path)
	}
	if c != nil && c.configurationError != nil {
		return nil, c.configurationError
	}
	requestCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var lastErr error
	for _, base := range c.baseURLs {
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, publicCatalogURL(base, path), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := sendcheck.Do(c.httpc, req)
		if err != nil {
			lastErr = fmt.Errorf("trustedrouter: get %s: %w", label, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, publicModelsMaxBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("trustedrouter: read %s: %w", label, readErr)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("trustedrouter: %s http %d", label, resp.StatusCode)
			continue
		}
		// A 200 is not enough. trustedrouter.com/models is a human-facing HTML
		// page and answers 200 happily; only the content type distinguishes it
		// from the API. Naming the type turns "invalid /models response" into a
		// message that identifies the mistake.
		// Specifically HTML. A 200 text/html body is the signature of hitting
		// the human-facing page instead of the API, and the JSON decode below
		// would report it as a malformed catalog. Anything else — including a
		// missing or sloppy content type — is left to the decoder, because a
		// control plane serving valid JSON without the header is still correct.
		if ct := resp.Header.Get("Content-Type"); strings.Contains(strings.ToLower(ct), "text/html") {
			lastErr = fmt.Errorf("trustedrouter: %s returned HTML (%q), not the API — wrong path?", label, ct)
			continue
		}
		if len(body) > publicModelsMaxBytes {
			lastErr = fmt.Errorf("trustedrouter: %s response too large", label)
			continue
		}
		if valid == nil || !valid(body) {
			lastErr = fmt.Errorf("trustedrouter: invalid %s response", label)
			continue
		}
		return body, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("trustedrouter: no control-plane endpoint configured")
	}
	return nil, lastErr
}

// primaryBaseURL is the configured billing authority used unless it cannot be
// dialled at all.
func (c *Client) primaryBaseURL() string {
	if c == nil || len(c.baseURLs) == 0 {
		return ""
	}
	return c.baseURLs[0]
}

type Authorization struct {
	delivery      *peanutDelivery
	peanutOpen    *opening
	openingFailed bool
	// Only set by the internal authorize response, never by public request metadata.
	ManagedKeyCutovers  map[string]string `json:"managed_key_cutovers,omitempty"`
	CreditReservationID string            `json:"credit_reservation_id,omitempty"`
	// Wire metadata alone cannot activate async behavior. async is bound only
	// after enclave opt-in; preserve raw snapshot bytes for canonical hashing.
	async                                 *asyncAuthorization
	hold                                  *holdState
	auctionRun                            *AuctionGrantRun
	shadowSettlement                      *shadowAuthorization
	shadowBindingPresent                  bool
	BillingShadowPolicy                   json.RawMessage       `json:"-"`
	BillingShadowExclusion                json.RawMessage       `json:"-"`
	BillingShadowBinding                  BillingSnapshotDigest `json:"billing_shadow_binding,omitempty"`
	BillingSnapshotHash                   BillingSnapshotDigest `json:"billing_snapshot_hash,omitempty"`
	AsyncEligible                         AsyncEligibility      `json:"async_eligible,omitempty"`
	GenerationID                          string                `json:"generation_id,omitempty"`
	SettlementMode                        string                `json:"settlement_mode,omitempty"`
	BillingSnapshot                       json.RawMessage       `json:"billing_snapshot,omitempty"`
	SettlementTicket                      string                `json:"settlement_ticket,omitempty"`
	SettlementStatusURL                   string                `json:"settlement_status_url,omitempty"`
	cacheAffinityKey                      string
	cacheAffinityExplicit                 bool
	InferenceLocation                     *InferenceLocationMetadata         `json:"inference_location,omitempty"`
	AuthorizationID                       string                             `json:"authorization_id"`
	IdempotentReplay                      bool                               `json:"idempotent_replay"`
	InvocationNonce                       string                             `json:"invocation_nonce"`
	WorkspaceID                           string                             `json:"workspace_id"`
	APIKeyHash                            string                             `json:"api_key_hash"`
	OpenAISafetyIdentifier                string                             `json:"openai_safety_identifier,omitempty"`
	Model                                 string                             `json:"model"`
	UpstreamModel                         string                             `json:"upstream_model"`
	EndpointID                            string                             `json:"endpoint_id"`
	Provider                              string                             `json:"provider"`
	ProviderName                          string                             `json:"provider_name"`
	WaferZDRRequired                      bool                               `json:"wafer_zdr_required"`
	RequestedModel                        string                             `json:"requested_model"`
	ResponseModel                         string                             `json:"response_model"`
	HidePublicMetadata                    bool                               `json:"hide_public_metadata"`
	Region                                string                             `json:"region"`
	UsageType                             string                             `json:"usage_type"`
	LimitUsageType                        string                             `json:"limit_usage_type"`
	BYOKSecretRef                         string                             `json:"byok_secret_ref"`
	BYOKEncryptedSecret                   *byokcache.EncryptedSecretEnvelope `json:"byok_encrypted_secret"`
	BYOKCacheKey                          string                             `json:"byok_cache_key"`
	BYOKProvider                          string                             `json:"byok_provider"`
	RouteCandidates                       []RouteCandidate                   `json:"route_candidates"`
	BroadcastDestinations                 []BroadcastDestination             `json:"broadcast_destinations"`
	CustomModel                           *CustomModel                       `json:"custom_model"`
	Tags                                  qtypes.TagMap                      `json:"tags"`
	RequestMetadataVersion                int                                `json:"request_metadata_version"`
	AdditionalCostReservationMicrodollars int                                `json:"additional_cost_reservation_microdollars"`
	VideoTokenBilling                     bool                               `json:"video_token_billing"`
	VideoTariffResolution                 string                             `json:"video_tariff_resolution,omitempty"`
	EstimatedCostMicrodollars             int                                `json:"estimated_cost_microdollars"`
	ReceiptFeeBasisPoints                 int                                `json:"receipt_fee_basis_points"`
	RampartFeeBasisPoints                 int                                `json:"rampart_fee_basis_points,omitempty"`
	NativeBatchEligible                   bool                               `json:"native_batch_eligible"`
	StandardOnly                          bool                               `json:"aligned_only,omitempty"` // the wire keeps the first name
	SpendLease                            *spendlease.Response               `json:"spend_lease,omitempty"`
	SpendLeaseAdmission                   *spendlease.AdmissionMarker        `json:"spend_lease_admission,omitempty"`
	SpendLeaseRemainingMicro              *int64                             `json:"spend_lease_remaining_micro,omitempty"`
	StageD                                StageDEligibility                  `json:"stage_d"`
	CandidateCostReporting                bool                               `json:"candidate_cost_reporting"`
	CandidatePrices                       []CandidatePrice                   `json:"candidate_prices"`
	CapMicro                              int64                              `json:"cap_micro"`
	RouteType                             string                             `json:"-"`
	// ControlPlaneEndpoint is enclave-local billing authority state. It is
	// never accepted from or exposed to the control plane or client. A settle
	// or refund must return to the same authority that created the hold.
	ControlPlaneEndpoint    int  `json:"-"`
	ControlPlaneEndpointSet bool `json:"-"`
	// GatewayRegion is enclave-local provenance, never supplied by the control
	// plane. Region remains the unchanged accounting/routing protocol field.
	GatewayRegion string `json:"-"`
	// sealed records that this authorization was created for a marked sealed
	// batch item, so later settlements and refunds apply the allowlisted body
	// even if sent after the request context ends.
	sealed     bool
	sealedMark *sealedSettlementRecord
}

// CopyForRetry returns a compacted copy carrying only the durable billing
// identity, endpoint pin, and sealed-item mark needed to freeze a queued
// settle or refund retry. Gateway-local auction grants never retry at the
// control plane, so CopyForRetry returns nil for them.
func (a *Authorization) CopyForRetry() *Authorization {
	if a == nil || a.auctionRun != nil || a.delivery != nil {
		return nil
	}
	return &Authorization{
		AuthorizationID:         a.AuthorizationID,
		Model:                   a.Model,
		EndpointID:              a.EndpointID,
		RouteType:               a.RouteType,
		ControlPlaneEndpoint:    a.ControlPlaneEndpoint,
		ControlPlaneEndpointSet: a.ControlPlaneEndpointSet,
		sealed:                  a.sealed,
	}
}

func (a *Authorization) ManagedKeyGeneration(provider, usage string) string {
	if a == nil || !strings.EqualFold(usage, "Credits") || (provider != "minimax" && provider != "fal") {
		return ""
	}
	return a.ManagedKeyCutovers[provider]
}

func (a *Authorization) pinControlPlaneEndpoint(endpoint int) {
	if a == nil || endpoint < 0 {
		return
	}
	a.ControlPlaneEndpoint = endpoint
	a.ControlPlaneEndpointSet = true
}

// ReportFALPrimary402 sends only rejection metadata to the issuer of this
// authorization. Never replay the paid request or move the report across ledgers.
func (c *Client) ReportFALPrimary402(ctx context.Context, auth *Authorization, endpointID, decision string) {
	gen, ok := strings.CutPrefix(decision, "primary:")
	if c == nil || !ok || len(gen) != 64 || auth.pinnedControlPlaneEndpoint() < 0 ||
		auth.AuthorizationID == "" || endpointID == "" || auth.ManagedKeyGeneration("fal", "Credits") != decision {
		return
	}
	reportCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	var ack struct {
		Accepted   bool   `json:"accepted"`
		Generation string `json:"generation"`
	}
	_, err := c.postJSONAtEndpoint(reportCtx, "/internal/gateway/fal-primary-402", map[string]any{
		"authorization_id": auth.AuthorizationID, "endpoint_id": endpointID, "primary_generation": gen, "upstream_status": http.StatusPaymentRequired,
	}, &ack, auth.pinnedControlPlaneEndpoint())
	if err != nil || !ack.Accepted || ack.Generation != gen {
		fmt.Fprintln(os.Stderr, "enclave.fal_primary_402_report_unacknowledged")
	}
}

func (a *Authorization) pinnedControlPlaneEndpoint() int {
	if a == nil || !a.ControlPlaneEndpointSet {
		return -1
	}
	return a.ControlPlaneEndpoint
}

type lenienceProbeContextKey struct{}

// WithLenienceProbe marks a key validation as the gateway asking whether the
// key is lenient before it drops a parameter. The control plane does not count
// a refusal attached to such a probe for a lenient key: that request goes on.
func WithLenienceProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, lenienceProbeContextKey{}, true)
}

func lenienceProbe(ctx context.Context) bool {
	probe, _ := ctx.Value(lenienceProbeContextKey{}).(bool)
	return probe
}

// KeyIdentity is metadata-only ownership information returned by the
// control plane's validation endpoint. It is safe for internal operational
// attribution: neither field is a raw credential, prompt, or response.
type KeyIdentity struct {
	WorkspaceID string `json:"workspace_id"`
	APIKeyHash  string `json:"api_key_hash"`
	// Lenient is the key's opt-in to drop unknown and unsupported request
	// parameters instead of refusing the request. Absent means strict.
	Lenient bool `json:"lenient,omitempty"`
}

type CustomModel struct {
	// Only recognize the legacy contract to reject it. Owner URLs, prompts,
	// credentials and execution settings are deliberately not decoded.
	ID string `json:"id"`
}

type RouteCandidate struct {
	InferenceLocation   *InferenceLocationMetadata         `json:"inference_location,omitempty"`
	EndpointID          string                             `json:"endpoint_id"`
	Model               string                             `json:"model"`
	UpstreamModel       string                             `json:"upstream_model"`
	Provider            string                             `json:"provider"`
	ProviderName        string                             `json:"provider_name"`
	WaferZDRRequired    bool                               `json:"wafer_zdr_required"`
	UsageType           string                             `json:"usage_type"`
	BYOKSecretRef       string                             `json:"byok_secret_ref"`
	BYOKEncryptedSecret *byokcache.EncryptedSecretEnvelope `json:"byok_encrypted_secret"`
	BYOKCacheKey        string                             `json:"byok_cache_key"`
	BYOKProvider        string                             `json:"byok_provider"`
}

// ownRoute is the route that the authorization names itself, the first of its
// candidates when it has any.
func (a *Authorization) ownRoute() RouteCandidate {
	return RouteCandidate{
		InferenceLocation:   a.InferenceLocation,
		EndpointID:          a.EndpointID,
		Model:               a.Model,
		UpstreamModel:       a.UpstreamModel,
		Provider:            a.Provider,
		ProviderName:        a.ProviderName,
		WaferZDRRequired:    a.WaferZDRRequired,
		UsageType:           a.UsageType,
		BYOKSecretRef:       a.BYOKSecretRef,
		BYOKEncryptedSecret: a.BYOKEncryptedSecret,
		BYOKCacheKey:        a.BYOKCacheKey,
		BYOKProvider:        a.BYOKProvider,
	}
}

// setOwnRoute makes route, one of the candidates, the one that the
// authorization names itself. An endpoint, model, provider or usage type that
// the candidate leaves out stays as it was, as it does when the candidate is
// used, and an upstream model that it leaves out is the model. The provider's
// name, the location, the Wafer flag and what belongs to a caller's own key are
// the candidate's, also when it has none.
func (a *Authorization) setOwnRoute(route RouteCandidate) {
	a.InferenceLocation = route.InferenceLocation
	a.EndpointID = cmp.Or(route.EndpointID, a.EndpointID)
	a.Model = cmp.Or(route.Model, a.Model)
	a.UpstreamModel = cmp.Or(route.UpstreamModel, a.Model)
	a.Provider = cmp.Or(route.Provider, a.Provider)
	a.ProviderName = route.ProviderName
	a.WaferZDRRequired = route.WaferZDRRequired
	a.UsageType = cmp.Or(route.UsageType, a.UsageType)
	a.BYOKSecretRef = route.BYOKSecretRef
	a.BYOKEncryptedSecret = route.BYOKEncryptedSecret
	a.BYOKCacheKey = route.BYOKCacheKey
	a.BYOKProvider = route.BYOKProvider
}

// InferenceLocationMetadata describes advertised availability, not proof of
// the machine that served a request. Gateway Region is deliberately separate.
type InferenceLocationMetadata struct {
	AdvertisedRegions             []string `json:"advertised_regions"`
	AdvertisedRegionScope         string   `json:"advertised_region_scope"`
	CatalogUpdatedAt              *string  `json:"catalog_updated_at"`
	ProviderDeclaredLocations     []string `json:"provider_declared_locations"`
	ProviderDeclarationReviewedOn *string  `json:"provider_declaration_reviewed_on"`
	ServingRegion                 *string  `json:"serving_region"`
	ServingRegionStatus           string   `json:"serving_region_status"`
	RegionPinningEnforced         bool     `json:"region_pinning_enforced"`
	DocumentationURL              string   `json:"documentation_url"`
}

type BroadcastDestination struct {
	ID               string                             `json:"id"`
	Type             string                             `json:"type"`
	Endpoint         string                             `json:"endpoint"`
	Method           string                             `json:"method"`
	IncludeContent   bool                               `json:"include_content"`
	APIKeyContext    string                             `json:"api_key_context"`
	HeadersContext   string                             `json:"headers_context"`
	EncryptedAPIKey  *byokcache.EncryptedSecretEnvelope `json:"encrypted_api_key"`
	EncryptedHeaders *byokcache.EncryptedSecretEnvelope `json:"encrypted_headers"`
}

type ControlPlaneError struct {
	ShadowScope shadowobserve.Identity
	RateScope   string
	Path        string
	StatusCode  int
	Message     string
	Type        string
	Reason      string
	Body        string
	// Retry-After from the control plane (e.g. a per-key window spend limit
	// 429 carries seconds-until-the-window-resets). Relayed to the client so
	// agents can back off precisely instead of guessing.
	RetryAfter string
	// noSealedRoute marks this client's own refusal of a sealed item that has
	// no route left (SealedItemHasNoRoute). No reply of the control plane sets it.
	noSealedRoute bool
}

func (e *ControlPlaneError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return fmt.Sprintf("trustedrouter: %s http %d: %s", e.Path, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("trustedrouter: %s http %d: %s", e.Path, e.StatusCode, e.Body)
}

type Usage struct {
	ShadowObservation ShadowObservation
	RequestID         string
	InputTokens       int
	OutputTokens      int
	ElapsedSeconds    float64
	FirstTokenSeconds float64
	UsageEstimated    bool
	ReasoningTokens   int
	// PriceTierInputTokens is a provider-private billing basis admitted only
	// for pinned contracts by the control plane. It never enters public usage.
	PriceTierInputTokens int
	FinishReason         string
	Streamed             bool
	RouteType            string
	SelectedModel        string
	SelectedEndpoint     string
	RouteFallbacks       int
	RouteFailures        []string
	User                 string
	SessionID            string
	Trace                map[string]any
	Metadata             map[string]any
	// Tags are frozen at authorize; settle never sends client-mutable tags.
	App           string
	HTTPReferer   string
	AppCategories []string
	// Prompt-cache token counts when the provider reported them. Settlement
	// prices cache reads and cache writes at their own rates.
	CacheReadInputTokens     int
	CacheCreationInputTokens int
	// CacheCreation1hInputTokens is the one-hour subset of
	// CacheCreationInputTokens, never more than it. Settlement prices it at
	// twice the input rate, and only the synchronous settle can carry it.
	CacheCreation1hInputTokens int
	AdditionalCostMicrodollars int
	ServiceTier                string
	VideoInputMode             string
	VideoDurationSeconds       int
	VideoResolution            string
	VideoAspectRatio           string
	VideoGenerateAudio         bool
	// InputExcludesCache is the stream's own cache convention, copied from the
	// adapter: true when InputTokens leaves out the cached tokens (a native
	// Anthropic message_start carried the usage). It is enclave-local, never
	// sent; the async settle refuses a frozen candidate whose convention
	// disagrees with it.
	InputExcludesCache bool
	// InputReported is true when only the output of an estimated usage is an
	// estimate, and the input is the provider's count. Enclave-local, never sent.
	InputReported bool
}

// RefundAttribution carries the same content-free request identifiers as a
// successful settlement. It never includes prompts, outputs, or credentials.
type RefundAttribution struct {
	User      string
	SessionID string
	Trace     map[string]any
}

func (c *Client) Authorize(ctx context.Context, bearer string, req *qtypes.OpenAIChatRequest) (*Authorization, error) {
	return c.AuthorizeWithRoute(ctx, bearer, req, "chat.completions")
}

// chatAuthorizeBody builds the ordinary authorize body. minted says whether
// this enclave minted idempotencyKey (gatewayMintedIdempotencyKey); only then
// does the body carry idempotency_key_source.
func chatAuthorizeBody(c *Client, lookupHash, idempotencyKey string, minted bool, req *qtypes.OpenAIChatRequest, routeType string) map[string]any {
	body := map[string]any{
		"api_key_lookup_hash":    lookupHash,
		"model":                  req.Model,
		"estimated_input_tokens": EstimateInputTokens(req) + req.HostedToolPromptTokens,
		"max_output_tokens":      OutputTokenEstimate(req),
		"max_tokens":             req.MaxTokens,
		"region":                 c.region,
		"route_type":             routeType,
		"idempotency_key":        idempotencyKey,
		"stream":                 req.Stream,
	}
	markIdempotencyKeySource(body, minted)
	if req.RequestFingerprint != "" {
		body["request_fingerprint"] = req.RequestFingerprint
	}
	if routeType == "tools.fetch" || routeType == "designs" {
		body["estimated_input_tokens"] = 0
	}
	if routeType == "videos" && req.VideoResolution != "" {
		body["video_resolution"] = req.VideoResolution
	}
	if routeType == "audio.speech" {
		body["speech_input_characters"] = req.SpeechInputCharacters
		if speech.Models[req.Model].Provider == "fish-audio" {
			body["speech_input_bytes"] = req.SpeechInputBytes
		}
		body["estimated_input_tokens"] = 0
		if speech.Models[req.Model].TokenBilled() {
			body["estimated_input_tokens"] = speech.GeminiInputLimit
		}
	}
	if routeType == "audio.transcriptions" {
		body["transcription_duration_ms"] = req.TranscriptionDurationMS
		body["estimated_input_tokens"] = 0
		if transcription.Models[req.Model].TokenBilled() {
			body["estimated_input_tokens"] = transcription.MaxInputTokens
		}
	}
	if key, explicit := cacheAffinity(lookupHash, req, routeType); key != "" {
		body["cache_affinity_key"] = key
		body["cache_affinity_explicit"] = explicit
	}
	if req.InferenceReceipt.Requested {
		body["inference_receipt"] = true
	}
	if req.RampartApplied {
		body["rampart_applied"] = true
	}
	if req.AdditionalCostReservationMicrodollars > 0 {
		body["additional_cost_reservation_microdollars"] = req.AdditionalCostReservationMicrodollars
	}
	if req.ServiceTier != "" {
		body["service_tier"] = req.ServiceTier
	}
	if len(req.Models) > 0 {
		body["models"] = req.Models
	}
	if req.AllowFallbacks != nil {
		body["allow_fallbacks"] = *req.AllowFallbacks
	}
	if req.Provider != nil {
		body["provider"] = req.Provider
	}
	if len(req.RequestedParameters) > 0 {
		body["requested_parameters"] = req.RequestedParameters
	}
	if modalities := qtypes.RequestInputModalities(req); len(modalities) > 0 {
		body["input_modalities"] = modalities
	}
	if req.User != "" {
		body["user"] = req.User
	}
	if req.SessionID != "" {
		body["session_id"] = req.SessionID
	}
	if req.Trace != nil {
		body["trace"] = req.Trace
	}
	if req.Metadata != nil {
		body["metadata"] = req.Metadata
	}
	if req.Tags != nil {
		body["tags"] = req.Tags.Values()
	}
	if req.App != "" {
		body["app"] = req.App
	}
	if req.HTTPReferer != "" {
		body["http_referer"] = req.HTTPReferer
	}
	if len(req.AppCategories) > 0 {
		body["app_categories"] = req.AppCategories
	}
	return body
}

func (c *Client) ValidateKey(ctx context.Context, bearer string, routeType string) error {
	_, err := c.ValidateKeyInfo(ctx, bearer, routeType)
	return err
}

// ValidateKeyInfo performs the same no-hold key validation as ValidateKey
// and returns the verified workspace/key identity. Error paths in
// the enclave use this after writing the client response so requests rejected
// before billing authorization remain attributable without creating a hold.
func (c *Client) ValidateKeyInfo(ctx context.Context, bearer string, routeType string) (*KeyIdentity, error) {
	if auctionGrantRunFromContext(ctx) != nil {
		return nil, auctionGrantControlPlaneForbiddenError("/internal/gateway/validate")
	}
	if sealedRequest(ctx, nil) && !sealedValidateRouteAllowed(routeType) {
		return nil, sealedRouteUnavailableError("/internal/gateway/validate")
	}
	lookupHash, err := c.beforeCredentialCheck(ctx, bearer)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"api_key_lookup_hash": lookupHash,
	}
	if routeType != "" {
		body["route_type"] = routeType
	}
	addContractRejection(ctx, body, routeType)
	if lenienceProbe(ctx) {
		body["lenience_probe"] = true
	}
	encoded, err := marshalControlPlaneBody(ctx, nil, "/internal/gateway/validate", body, sealedValidateBody)
	if err != nil {
		return nil, err
	}
	var decoded struct {
		Data KeyIdentity `json:"data"`
	}
	if _, err := c.postJSONBytesAtEndpoint(ctx, "/internal/gateway/validate", encoded, &decoded, -1); err != nil {
		c.afterCredentialCheck(ctx, lookupHash, err)
		return nil, err
	}
	c.afterCredentialCheck(ctx, lookupHash, nil)
	return &decoded.Data, nil
}

func (c *Client) AuthorizeWithRoute(ctx context.Context, bearer string, req *qtypes.OpenAIChatRequest, routeType string) (*Authorization, error) {
	sealed, err := validateSealedChatAuthorization(ctx, req, routeType, "/internal/gateway/authorize")
	if err != nil {
		return nil, err
	}
	// Child model calls can construct fresh requests. Keep their usage under
	// the same caller as the outer request before the normal hold is created.
	if s, _ := ctx.Value(callerSafetyKey{}).(*callerSafety); s != nil {
		if err := s.attach(req); err != nil {
			return nil, err
		}
	}
	if err := rejectRetiredModels(req.Model, req.Models); err != nil {
		return nil, err
	}
	if ConfidentialOnly(ctx) {
		if err := ValidateHostRouting(ctx, req.Provider); err != nil {
			return nil, err
		}
	}
	if run := auctionGrantRunFromContext(ctx); run != nil {
		return c.authorizeAuctionGrant(ctx, req, routeType, run)
	}
	idempotencyKey, minted, err := authorizationIdempotencyKey(req.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	lookupHash, err := c.beforeCredentialCheck(ctx, bearer)
	if err != nil {
		return nil, err
	}
	routing := req.Provider
	if routing != nil && len(req.InternalDecisionHosts) != 0 {
		// The decision engine synthesizes Only when the caller provided no
		// filter. Its selector prunes these candidates in order before I/O.
		// Preserve inherited caller pins and any independently requested floor.
		generated := *routing
		generated.Only = nil
		routing = &generated
	}
	ctx = WithRequestPrivacy(ctx, req.Model, req.Models, routing)
	body := chatAuthorizeBody(c, lookupHash, idempotencyKey, gatewayMintedIdempotencyKey(req, idempotencyKey, minted), req, routeType)
	if !sealed && c.asyncNegotiate && ticketRoute(routeType) && len(c.asyncTicketKeys) > 0 {
		ctx = context.WithValue(ctx, asyncModeKey{}, "async-v1")
	}
	if !sealed && c.asyncShadow && asyncCohort(routeType) {
		ctx = context.WithValue(ctx, asyncModeKey{}, "async-v1")
	}
	decoded, controlPlaneEndpoint, err := c.authorizeAtDecodeSeam(ctx, lookupHash, body, spendLeaseRequestForChat(c.region, routeType, req))
	if err != nil {
		c.afterCredentialCheck(ctx, lookupHash, err)
		return nil, explainSealedRefusal(ctx, err)
	}
	c.afterCredentialCheck(ctx, lookupHash, nil)
	if !decoded.PeanutDelivery() {
		decoded.trackHold()
	}
	decoded.pinControlPlaneEndpoint(controlPlaneEndpoint)
	decoded.sealed = sealed
	if sealed {
		decoded.sealedMark = ctx.Value(sealedItemKey{}).(sealedItem).settled
	}
	if !sealed {
		decoded.cacheAffinityKey, decoded.cacheAffinityExplicit = cacheAffinity(lookupHash, req, routeType)
	}
	decoded.RouteType = routeType
	if !sealed && !decoded.PeanutDelivery() && ticketRoute(routeType) {
		c.bindAsyncAuthorization(decoded, req, routeType)
	}
	if !sealed && !decoded.PeanutDelivery() {
		startupStart := c.recordStartupAdmissionStart(decoded, routeType)
		c.retainShadowAuthorization(decoded, req, routeType)
		startupStart.record(decoded.shadowSettlement != nil)
	}
	if err := keepUsableRoutes(ctx, decoded, req.FallbacksAllowed(), "/internal/gateway/authorize"); err != nil {
		_ = c.Refund(ctx, decoded, err.StatusCode, err.Type, 0.001, nil)
		return nil, err
	}
	if err := validateConfidentialAuthorization(ctx, decoded); err != nil {
		_ = c.Refund(ctx, decoded, err.StatusCode, err.Type, 0.001, nil)
		return nil, err
	}
	if decoded.openingFailed {
		_ = c.Refund(ctx, decoded, 503, "heartbeat_unavailable", 0.001, nil)
		return nil, &ControlPlaneError{Path: "/internal/gateway/authorize", StatusCode: 503, Type: "heartbeat_unavailable", Message: "usage heartbeat unavailable"}
	}
	if (req.RampartApplied && decoded.RampartFeeBasisPoints != rampartFeeBasisPoints) ||
		(!req.RampartApplied && decoded.RampartFeeBasisPoints != 0) {
		_ = c.Refund(ctx, decoded, 503, "rampart_billing_unavailable", 0.001, nil)
		return nil, &ControlPlaneError{Path: "/internal/gateway/authorize", StatusCode: 503,
			Type: "rampart_billing_unavailable", Message: "de-identification billing terms unavailable"}
	}
	if req.InferenceReceipt.Requested && decoded.ReceiptFeeBasisPoints != signedReceiptTotalFeeBasisPoints {
		_ = c.Refund(ctx, decoded, 503, "receipt_billing_unavailable", 0.001, nil)
		return nil, &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: 503,
			Type:       "receipt_billing_unavailable",
			Message:    "signed-receipt billing is not available on the active control plane",
		}
	}
	if routeType != "videos" && routeType != "images" && req.AdditionalCostReservationMicrodollars > 0 &&
		decoded.AdditionalCostReservationMicrodollars != req.AdditionalCostReservationMicrodollars {
		_ = c.Refund(ctx, decoded, 503, "hosted_tool_billing_unavailable", 0.001, nil)
		return nil, &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: 503,
			Type:       "hosted_tool_billing_unavailable",
			Message:    "hosted-tool billing is not available on the active control plane",
		}
	}
	if routeType == "audio.speech" && ((!speech.Models[req.Model].TokenBilled() && decoded.AdditionalCostReservationMicrodollars <= 0) || (speech.Models[req.Model].TokenBilled() && (decoded.EstimatedCostMicrodollars <= 0 || decoded.AdditionalCostReservationMicrodollars != 0))) {
		_ = c.Refund(ctx, decoded, 502, "speech_quote_missing", 0, nil)
		return nil, errors.New("speech authorization did not reserve its billing basis")
	}
	if routeType == "videos" && decoded.AdditionalCostReservationMicrodollars <= 0 &&
		!(decoded.VideoTokenBilling && decoded.EstimatedCostMicrodollars > 0 && req.MaxTokens != nil && *req.MaxTokens > 1) {
		_ = c.Refund(ctx, decoded, 503, "video_billing_unavailable", 0.001, nil)
		return nil, &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: 503,
			Type:       "video_billing_unavailable",
			Message:    "video billing is not available on the active control plane",
		}
	}
	if routeType == "images" && req.AdditionalCostReservationMicrodollars > 0 &&
		decoded.AdditionalCostReservationMicrodollars != req.AdditionalCostReservationMicrodollars {
		_ = c.Refund(ctx, decoded, 503, "image_billing_unavailable", 0.001, nil)
		return nil, &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: 503,
			Type:       "image_billing_unavailable",
			Message:    "fixed-price image billing is not available on the active control plane",
		}
	}
	if !sealed && req.Tags != nil && decoded.RequestMetadataVersion < 1 {
		_ = c.Refund(ctx, decoded, 503, "request_metadata_unavailable", 0.001, nil)
		return nil, &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: 503,
			Type:       "request_metadata_unavailable",
			Message:    "request tagging is not available on the active control plane",
		}
	}
	if !sealed && decoded.RequestMetadataVersion >= 1 {
		req.Tags = qtypes.NewRequestTags(decoded.Tags)
	}
	return decoded, nil
}

// AuthorizeEmbeddings authorizes a POST /v1/embeddings request. Embeddings
// have no completion phase, so max_output_tokens is the schema minimum (1)
// and the per-endpoint completion price is 0 — the cost estimate falls out
// of the input tokens alone. Metadata-only, like AuthorizeWithRoute: model,
// token count, region — never the input text.
func (c *Client) AuthorizeEmbeddings(ctx context.Context, bearer string, req *qtypes.EmbeddingRequest, inputTokens int) (*Authorization, error) {
	return c.AuthorizeEmbeddingsWithRoute(ctx, bearer, req, inputTokens, "embeddings")
}

func (c *Client) AuthorizeEmbeddingsWithRoute(
	ctx context.Context,
	bearer string,
	req *qtypes.EmbeddingRequest,
	inputTokens int,
	routeType string,
) (*Authorization, error) {
	return c.authorizeEmbeddingsWithRoute(ctx, bearer, req, inputTokens, routeType, true)
}

// AuthorizeEmbeddingsWithRouteSync keeps hosted requests with images synchronous.
func (c *Client) AuthorizeEmbeddingsWithRouteSync(ctx context.Context, bearer string, req *qtypes.EmbeddingRequest, inputTokens int, routeType string) (*Authorization, error) {
	return c.authorizeEmbeddingsWithRoute(ctx, bearer, req, inputTokens, routeType, false)
}

func (c *Client) authorizeEmbeddingsWithRoute(ctx context.Context, bearer string, req *qtypes.EmbeddingRequest, inputTokens int, routeType string, allowAsync bool) (*Authorization, error) {
	if auctionGrantRunFromContext(ctx) != nil {
		return nil, auctionGrantUnsupportedRouteError("/internal/gateway/authorize")
	}
	// The route is settled before it is checked: what is checked is what
	// goes on the wire.
	if strings.TrimSpace(routeType) == "" {
		routeType = "embeddings"
	}
	sealed, err := validateSealedEmbeddingsAuthorization(ctx, req, routeType, "/internal/gateway/authorize")
	if err != nil {
		return nil, err
	}
	if routeType == "rerank" {
		ctx = context.WithValue(ctx, rerankSyncKey{}, true)
	}
	if err := rejectRetiredModels(req.Model, nil); err != nil {
		return nil, err
	}
	if ConfidentialOnly(ctx) {
		if err := ValidateHostRouting(ctx, req.Provider); err != nil {
			return nil, err
		}
	}
	if inputTokens < 1 {
		inputTokens = 1
	}
	ctx = WithRequestPrivacy(ctx, req.Model, nil, req.Provider)
	idempotencyKey, minted, err := authorizationIdempotencyKey(req.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	lookupHash, err := c.beforeCredentialCheck(ctx, bearer)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"api_key_lookup_hash":    lookupHash,
		"model":                  req.Model,
		"estimated_input_tokens": inputTokens,
		"max_output_tokens":      1,
		"region":                 c.region,
		"route_type":             routeType,
		"idempotency_key":        idempotencyKey,
	}
	if routeType == "rerank" {
		body["stream"] = false
	}
	markIdempotencyKeySource(body, minted)
	if req.Provider != nil {
		body["provider"] = req.Provider
	}
	if req.User != "" {
		body["user"] = req.User
	}
	if req.SessionID != "" {
		body["session_id"] = req.SessionID
	}
	if req.Metadata != nil {
		body["metadata"] = req.Metadata
	}
	if req.Trace != nil {
		body["trace"] = req.Trace
	}
	if req.Tags != nil {
		body["tags"] = req.Tags.Values()
	}
	if req.App != "" {
		body["app"] = req.App
	}
	if req.HTTPReferer != "" {
		body["http_referer"] = req.HTTPReferer
	}
	if len(req.AppCategories) > 0 {
		body["app_categories"] = req.AppCategories
	}
	maxTokens := int64(1)
	estimate := spendLeaseRequestForChat(c.region, routeType, &qtypes.OpenAIChatRequest{
		Model: req.Model, Provider: req.Provider,
	})
	estimate.EstimatedInputTokens = int64(inputTokens)
	estimate.MaxTokens = &maxTokens
	negotiate := !sealed && allowAsync && routeType == "decide" && !c.asyncShadow && c.asyncNegotiate && len(c.asyncTicketKeys) > 0
	if negotiate {
		ctx = context.WithValue(ctx, asyncModeKey{}, "async-v1")
	}
	decoded, controlPlaneEndpoint, err := c.authorizeAtDecodeSeam(ctx, lookupHash, body, estimate)
	if err != nil {
		c.afterCredentialCheck(ctx, lookupHash, err)
		return nil, explainSealedRefusal(ctx, err)
	}
	c.afterCredentialCheck(ctx, lookupHash, nil)
	decoded.trackHold()
	decoded.pinControlPlaneEndpoint(controlPlaneEndpoint)
	decoded.sealed = sealed
	if sealed {
		decoded.sealedMark = ctx.Value(sealedItemKey{}).(sealedItem).settled
	}
	decoded.RouteType = routeType
	if negotiate {
		c.bindAsyncAuthorization(decoded, &qtypes.OpenAIChatRequest{}, routeType)
	}
	if !sealed {
		startupStart := c.recordStartupAdmissionStart(decoded, routeType)
		c.retainShadowAuthorization(decoded, &qtypes.OpenAIChatRequest{}, routeType)
		startupStart.record(decoded.shadowSettlement != nil)
	}
	fallbacks := req.Provider == nil || req.Provider.AllowFallbacks == nil || *req.Provider.AllowFallbacks
	if err := keepUsableRoutes(ctx, decoded, fallbacks, "/internal/gateway/authorize"); err != nil {
		_ = c.Refund(ctx, decoded, err.StatusCode, err.Type, 0.001, nil)
		return nil, err
	}
	if err := validateConfidentialAuthorization(ctx, decoded); err != nil {
		_ = c.Refund(ctx, decoded, err.StatusCode, err.Type, 0.001, nil)
		return nil, err
	}
	if !sealed && req.Tags != nil && decoded.RequestMetadataVersion < 1 {
		_ = c.Refund(ctx, decoded, 503, "request_metadata_unavailable", 0.001, nil)
		return nil, &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: 503,
			Type:       "request_metadata_unavailable",
			Message:    "request tagging is not available on the active control plane",
		}
	}
	if !sealed && decoded.RequestMetadataVersion >= 1 {
		req.Tags = qtypes.NewRequestTags(decoded.Tags)
	}
	return decoded, nil
}

type SettleResult struct {
	// Set only by verified async acceptance; legacy decoding ignores this extension.
	TrustedRouterSettlement *PendingSettlement `json:"-"`
	// ByTicket is an answer to a settle with a ticket: it gives the cost, and
	// not what served or how that was paid.
	ByTicket bool `json:"-"`
	// CostMicrodollarsKnown preserves a real zero across JSON decoding. A
	// missing/null cost must never become a reported free request.
	CostMicrodollarsKnown bool    `json:"-"`
	GenerationID          string  `json:"generation_id"`
	CostMicrodollars      int     `json:"cost_microdollars"`
	Cost                  float64 `json:"cost"`
	InputTokens           int     `json:"input_tokens"`
	OutputTokens          int     `json:"output_tokens"`
	ReasoningTokens       int     `json:"reasoning_tokens"`
	CacheReadInputTokens  int     `json:"cache_read_input_tokens"`
	UsageType             string  `json:"usage_type"`
	Model                 string  `json:"model"`
	Provider              string  `json:"provider"`
	Region                string  `json:"region"`
	Settled               bool    `json:"settled"`
	AlreadySettled        bool    `json:"already_settled"`
	FinalizationOutcome   string  `json:"finalization_outcome"`
	Disposition           string  `json:"disposition"`
}

func (c *Client) Settle(ctx context.Context, auth *Authorization, usage Usage) (result *SettleResult, err error) {
	if auth.PeanutDelivery() {
		return nil, errOpening
	}
	if auth != nil && auth.RouteType == "rerank" {
		ctx = context.WithValue(ctx, rerankSyncKey{}, true)
	}
	phases := requesttiming.FromContext(ctx)
	settleStarted := phases.Now()
	defer func() {
		outcome := "failed"
		if err == nil && result != nil {
			outcome = "ok"
			if result.Disposition == DispositionIntentDurable {
				outcome = "deferred"
			}
		}
		phases.SettleDone(settleStarted, outcome)
	}()
	if auth == nil {
		return nil, fmt.Errorf("trustedrouter: nil authorization")
	}
	ctx, err = bindBilling(ctx, auth, settlePath)
	if err != nil {
		return nil, err
	}
	auth.noteTerminalAttempt()
	if auth.auctionRun != nil {
		if auth.sealed {
			usage = sealedAuctionUsage(usage)
		}
		auth.auctionRun.recordSettled(usage)
		return &SettleResult{Model: auth.Model, Provider: auth.Provider}, nil
	}
	if !sealedRequest(ctx, auth) {
		if c.AsyncSettlementNegotiated(auth) {
			// Async, snapshot sync and any final legacy recovery share one budget.
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, settlementRetryBudget)
			defer cancel()
		}
		if pending, asyncErr := c.tryAsyncSettlement(ctx, auth, usage); pending != nil || asyncErr != nil {
			return pending, asyncErr
		}
		if c.AsyncSettlementNegotiated(auth) {
			defer func() {
				auth.async.attemptMu.Lock()
				defer auth.async.attemptMu.Unlock()
				if auth.async.attempted {
					logAsyncAmount(auth.async.charge, result)
				}
			}()
		}
		ctx = c.withShadowHeader(ctx, auth, usage, "settle")
	}
	body, err := buildSettleBody(ctx, auth, usage)
	if err != nil {
		noteUnansweredSealedSettlement(ctx, usage)
		return nil, err
	}
	if sealedRequest(ctx, auth) {
		return c.postSealedSettlement(ctx, auth, body, usage)
	}
	var decoded struct {
		Data SettleResult `json:"data"`
	}
	if err := c.postSettlementJSON(ctx, auth, body, &decoded); err != nil {
		noteUnansweredSealedSettlement(ctx, usage)
		return nil, err
	}
	recordSealedSettlement(ctx, usage, &decoded.Data)
	return &decoded.Data, nil
}

// buildSettleBody returns the exact bytes a settle sends for auth and usage.
// The request log id and client context are read from ctx. A queued retry
// freezes these bytes once (FreezeSettle), so this is the single source of the
// settle wire body.
func buildSettleBody(ctx context.Context, auth *Authorization, usage Usage) ([]byte, error) {
	finishReason := usage.FinishReason
	if finishReason == "" {
		finishReason = "stop"
	}
	selectedModel := strings.TrimSpace(usage.SelectedModel)
	if selectedModel == "" {
		selectedModel = auth.Model
	}
	selectedEndpoint := strings.TrimSpace(usage.SelectedEndpoint)
	if selectedEndpoint == "" {
		selectedEndpoint = auth.EndpointID
	}
	app := usage.App
	if app == "" || strings.EqualFold(app, trustedSyntheticApp) {
		app = "attested-gateway"
	}
	body := map[string]any{
		"authorization_id":     auth.AuthorizationID,
		"actual_input_tokens":  usage.InputTokens,
		"actual_output_tokens": usage.OutputTokens,
		"request_id":           usage.RequestID,
		"finish_reason":        finishReason,
		"status":               "success",
		"streamed":             usage.Streamed,
		"usage_estimated":      usage.UsageEstimated,
		"elapsed_seconds":      usage.ElapsedSeconds,
		"selected_model":       selectedModel,
		"selected_endpoint":    selectedEndpoint,
		"app":                  app,
	}
	if requestLogID := requestLogIDFromContext(ctx); requestLogID != "" {
		body["gateway_request_id"] = requestLogID
	}
	if auth.cacheAffinityKey != "" {
		body["cache_affinity_key"] = auth.cacheAffinityKey
		body["cache_affinity_explicit"] = auth.cacheAffinityExplicit
	}
	if clientContext := ClientContextFromContext(ctx); clientContext != nil && clientContext.Validate() == nil {
		body["client"] = clientContext.AsBody()
	}
	if usage.AdditionalCostMicrodollars > 0 {
		body["additional_cost_microdollars"] = usage.AdditionalCostMicrodollars
	}
	if usage.RouteFallbacks > 0 {
		body["route_fallbacks"] = usage.RouteFallbacks
		body["route_failures"] = usage.RouteFailures[:min(8, len(usage.RouteFailures))]
	}
	routeType := usage.RouteType
	if sealedRequest(ctx, auth) {
		// A sealed item settles under the route it was authorized for,
		// never one taken from the usage.
		routeType = auth.RouteType
	}
	if routeType != "" {
		body["route_type"] = routeType
	}
	if usage.RouteType == "videos" {
		body["video_input_mode"] = usage.VideoInputMode
		body["video_duration_seconds"] = usage.VideoDurationSeconds
		body["video_resolution"] = usage.VideoResolution
		body["video_aspect_ratio"] = usage.VideoAspectRatio
		body["video_generate_audio"] = usage.VideoGenerateAudio
	}
	if usage.User != "" {
		body["user"] = usage.User
	}
	if usage.SessionID != "" {
		body["session_id"] = usage.SessionID
	}
	if usage.Trace != nil {
		body["trace"] = usage.Trace
	}
	if usage.Metadata != nil {
		body["metadata"] = usage.Metadata
	}
	if usage.HTTPReferer != "" {
		body["http_referer"] = usage.HTTPReferer
	}
	if len(usage.AppCategories) > 0 {
		body["app_categories"] = usage.AppCategories
	}
	if usage.FirstTokenSeconds > 0 {
		body["first_token_seconds"] = usage.FirstTokenSeconds
	}
	if usage.ReasoningTokens > 0 {
		body["reasoning_tokens"] = usage.ReasoningTokens
	}
	if usage.PriceTierInputTokens > 0 {
		body["price_tier_input_tokens"] = usage.PriceTierInputTokens
	}
	if usage.CacheReadInputTokens > 0 {
		body["cache_read_input_tokens"] = usage.CacheReadInputTokens
	}
	if usage.CacheCreationInputTokens > 0 {
		body["cache_creation_input_tokens"] = usage.CacheCreationInputTokens
	}
	if usage.CacheCreation1hInputTokens > 0 {
		body["cache_creation_1h_input_tokens"] = usage.CacheCreation1hInputTokens
	}
	if usage.ServiceTier != "" {
		body["service_tier"] = usage.ServiceTier
	}
	return marshalControlPlaneBody(ctx, auth, settlePath, body, sealedSettleBody)
}

// refundDeadline bounds a refund now that it no longer inherits the request's
// cancellation (see refundDetailed).
const refundDeadline = 10 * time.Second

func (c *Client) Refund(ctx context.Context, auth *Authorization, status int, errorType string, elapsedSeconds float64, metadata map[string]any) error {
	_, err := c.RefundDetailed(ctx, auth, status, errorType, elapsedSeconds, metadata)
	return err
}

// RefundDetailed preserves the control plane's idempotency outcome. Most
// real-time callers only need Refund's error, while durable Batch workers must
// distinguish an already-refunded replay from a late refund that lost to a
// successful settlement.
func (c *Client) RefundDetailed(ctx context.Context, auth *Authorization, status int, errorType string, elapsedSeconds float64, metadata map[string]any) (*SettleResult, error) {
	return c.refundDetailed(
		ctx, auth, status, errorType, elapsedSeconds, metadata, RefundAttribution{},
	)
}

// RefundDetailedAttributed preserves content-free request attribution for
// durable workers whose refund may occur long after the original request.
func (c *Client) RefundDetailedAttributed(
	ctx context.Context,
	auth *Authorization,
	status int,
	errorType string,
	elapsedSeconds float64,
	metadata map[string]any,
	attribution RefundAttribution,
) (*SettleResult, error) {
	return c.refundDetailed(
		ctx, auth, status, errorType, elapsedSeconds, metadata, attribution,
	)
}

func (c *Client) refundDetailed(
	ctx context.Context,
	auth *Authorization,
	status int,
	errorType string,
	elapsedSeconds float64,
	metadata map[string]any,
	attribution RefundAttribution,
) (*SettleResult, error) {
	if auth == nil || auth.PeanutDelivery() {
		return &SettleResult{}, nil
	}
	ctx, err := bindBilling(ctx, auth, refundPath)
	if err != nil {
		return nil, err
	}
	auth.noteTerminalAttempt()
	if auth.auctionRun != nil {
		auth.auctionRun.recordFailed(status, errorType)
		return &SettleResult{}, nil
	}
	if sealedItemStopped(ctx) {
		// The item did not fail. It can be run again, and that attempt gets
		// this hold back under the item's key and closes it. Given back here,
		// the hold would leave the next attempt an authorization that can no
		// longer be charged. If no attempt comes, the hold ends with the
		// control plane's expiry sweep.
		return &SettleResult{}, nil
	}
	if !sealedRequest(ctx, auth) {
		ctx = c.withShadowHeader(ctx, auth, Usage{}, "refund")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	body, err := buildRefundBody(ctx, auth, status, errorType, elapsedSeconds, metadata, attribution)
	if err != nil {
		noteUnansweredSealedSettlement(ctx, Usage{})
		return nil, err
	}
	var result *SettleResult
	err = c.untilAnswered(unlessStopped(ctx), auth, func(ctx context.Context) (err error) {
		result, err = c.postRefund(ctx, auth, auth.pinnedControlPlaneEndpoint(), body, "")
		return err
	})
	return result, err
}

// buildRefundBody returns the exact bytes a refund sends. The request log id
// and client context are read from ctx. A queued retry freezes these bytes
// once (FreezeRefund), so this is the single source of the refund wire body.
func buildRefundBody(
	ctx context.Context,
	auth *Authorization,
	status int,
	errorType string,
	elapsedSeconds float64,
	metadata map[string]any,
	attribution RefundAttribution,
) ([]byte, error) {
	if status < 100 {
		status = 502
	}
	if errorType == "" {
		errorType = "provider_error"
	}
	body := map[string]any{
		"authorization_id":  auth.AuthorizationID,
		"error_status":      status,
		"error_type":        errorType,
		"elapsed_seconds":   maxFloat(elapsedSeconds, 0.001),
		"streamed":          true,
		"selected_model":    auth.Model,
		"selected_endpoint": auth.EndpointID,
		"app":               "attested-gateway",
	}
	if requestLogID := requestLogIDFromContext(ctx); requestLogID != "" {
		body["gateway_request_id"] = requestLogID
	}
	if clientContext := ClientContextFromContext(ctx); clientContext != nil && clientContext.Validate() == nil {
		body["client"] = clientContext.AsBody()
	}
	if auth.RouteType != "" {
		body["route_type"] = auth.RouteType
	}
	if metadata != nil {
		body["metadata"] = metadata
	}
	if attribution.User != "" {
		body["user"] = attribution.User
	}
	if attribution.SessionID != "" {
		body["session_id"] = attribution.SessionID
	}
	if attribution.Trace != nil {
		body["trace"] = attribution.Trace
	}
	return marshalControlPlaneBody(ctx, auth, refundPath, body, sealedRefundBody)
}

// postRefund sends auth's refund once, at endpoint (-1: the first dialable
// authority). auth is nil for a refund that was frozen.
//
// A refund closes an authorization, so it must LEAVE, whatever has happened
// to the request it belongs to. A draining gateway cancels in-flight
// requests, and a refund sent on a cancelled context never leaves the
// process: the caller's hold is stranded until the control plane reaps it.
// This used to be each call site's job, and review found sites that had
// not done it three rounds running (Fusion's, the key-resolution one, the
// version-skew ones in this file). It is a property of a refund, so it
// lives here: the request's values are kept, its cancellation is dropped,
// and the call gets its own deadline. An item of a sealed batch is the
// exception. Nothing leaves for it when its job may send nothing more, and no
// refund once its run was stopped (unlessStopped): the item's next attempt
// needs the hold.
func (c *Client) postRefund(ctx context.Context, auth *Authorization, endpoint int, body []byte, bootAuth string) (*SettleResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refundDeadline)
	defer cancel()
	if sealedRequest(ctx, nil) {
		return c.postSealedRefund(ctx, auth, endpoint, body, bootAuth)
	}
	var decoded struct {
		Data SettleResult `json:"data"`
	}
	if _, err := c.postJSONBytesWithBootAuthAtEndpoint(ctx, refundPath, body, &decoded, endpoint, bootAuth); err != nil {
		return nil, err
	}
	return &decoded.Data, nil
}

// FetchImage asks the control plane to fetch a remote image URL on the
// enclave's behalf. Used on AWS Nitro builds where the enclave has NO
// network stack of its own — the parent's vsock-proxy daemon only
// knows about a small allowlist of pre-provisioned upstream hosts
// (api.anthropic.com etc., plus this client's own trustedrouter.com
// tunnel on port 8040). User-supplied image URLs go through the
// control plane, which does the DNS resolve + SSRF check + HTTP fetch
// + size cap server-side and returns base64+media_type back over the
// existing TLS-passthrough vsock tunnel.
//
// On GCP confidential VMs the enclave has direct network access, so
// llm/multimodal_direct.go handles fetches inline and this method is
// not used. Both paths share the same Anthropic image-source shape
// downstream of llm.normalizeImageBytes.
func (c *Client) FetchImage(ctx context.Context, url string) (string, []byte, error) {
	// An image's address is part of a sealed item's content, which the
	// control plane is never sent.
	if _, _, sealed := SealedItem(ctx); sealed {
		return "", nil, sealedRouteUnavailableError("/internal/gateway/fetch-image")
	}
	if !c.Enabled() {
		return "", nil, fmt.Errorf("trustedrouter: control plane not configured")
	}
	body := map[string]any{"url": url}
	var decoded struct {
		Data struct {
			MediaType  string `json:"media_type"`
			DataBase64 string `json:"data_base64"`
		} `json:"data"`
	}
	if err := c.postJSON(ctx, "/internal/gateway/fetch-image", body, &decoded); err != nil {
		return "", nil, err
	}
	if decoded.Data.MediaType == "" || decoded.Data.DataBase64 == "" {
		return "", nil, fmt.Errorf("trustedrouter: empty fetch-image response")
	}
	data, err := base64.StdEncoding.DecodeString(decoded.Data.DataBase64)
	if err != nil {
		return "", nil, fmt.Errorf("trustedrouter: decode fetch-image data: %w", err)
	}
	return decoded.Data.MediaType, data, nil
}

// postToFirstDialable POSTs to the ordered control-plane endpoints, moving to
// the next ONLY when the current one could not be dialled.
//
// That restriction is the whole safety argument: net/http runs DialContext
// before writing any request byte, so a dial failure proves this request
// reached no server and cannot have escrowed credits or booked usage. Every
// other error is ambiguous — notably a connection dropped mid-response, where
// the server HAS processed the request and we merely failed to read the answer.
// Re-sending that to a DIFFERENT plane with a DIFFERENT database (idempotency
// keys do not travel between them) could reserve or bill twice.
func (c *Client) postToControlPlane(
	ctx context.Context,
	path string,
	body []byte,
	pinnedEndpoint int,
) (*http.Response, int, error) {
	return c.postToControlPlaneWithBootAuth(ctx, path, body, pinnedEndpoint, "")
}

func (c *Client) postToControlPlaneWithBootAuth(
	ctx context.Context,
	path string,
	body []byte,
	pinnedEndpoint int,
	bootAuthHeader string,
) (*http.Response, int, error) {
	if auctionGrantRunFromContext(ctx) != nil {
		return nil, -1, auctionGrantControlPlaneForbiddenError(path)
	}
	if c != nil && c.configurationError != nil {
		return nil, -1, c.configurationError
	}
	if len(c.baseURLs) == 0 {
		return nil, -1, fmt.Errorf("trustedrouter: no control-plane endpoint configured")
	}
	if sealedRequest(ctx, nil) {
		switch path {
		case settlePath, refundPath:
			if pinnedEndpoint < 0 && len(c.baseURLs) != 1 {
				return nil, -1, sealedRouteUnavailableError(path)
			}
		case "/internal/gateway/authorize", "/internal/gateway/validate":
			if sealedDetached(ctx) {
				return nil, -1, sealedRouteUnavailableError(path)
			}
		default:
			return nil, -1, sealedRouteUnavailableError(path)
		}
	}
	start, end := 0, len(c.baseURLs)
	if pinnedEndpoint >= 0 {
		if pinnedEndpoint >= len(c.baseURLs) {
			return nil, -1, fmt.Errorf("trustedrouter: invalid control-plane endpoint index %d", pinnedEndpoint)
		}
		start, end = pinnedEndpoint, pinnedEndpoint+1
	}
	for i := start; i < end; i++ {
		base := c.baseURLs[i]
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+sentPath(ctx, path), bytes.NewReader(body))
		if err != nil {
			return nil, -1, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(internalTokenHeader, c.internalToken)
		if strings.HasPrefix(path, "/internal/gateway/video/jobs/") &&
			(path == "/internal/gateway/video/jobs/claim" || strings.HasSuffix(path, "/lookup")) {
			if models, _ := ctx.Value(videoPollModelsKey{}).(string); models != "" {
				req.Header.Set("X-Quill-Video-Poll-Models", models)
			}
		}
		if c.openAISafety && path == "/internal/gateway/authorize" {
			req.Header.Set("X-TR-OpenAI-Safety", "v1")
		}
		if !sealedRequest(ctx, nil) {
			if c.asyncShadow && path == "/internal/gateway/authorize" && ctx.Value(rerankSyncKey{}) != true && ctx.Value(peanutAuthorizeKey{}) == nil {
				req.Header.Set(shadowPolicyHeader, shadowPolicyV2)
			}
			if mode, _ := ctx.Value(asyncModeKey{}).(string); ctx.Value(rerankSyncKey{}) != true && (mode == "async-v1" || mode == "sync") && (path == "/internal/gateway/authorize" || path == "/internal/gateway/settle") {
				req.Header.Set(asyncSettlementHeader, mode)
			}
			if header, _ := ctx.Value(shadowHeaderKey{}).(string); header != "" && (path == "/internal/gateway/settle" || path == "/internal/gateway/refund") {
				req.Header.Del(asyncSettlementHeader)
				req.Header.Set(shadowSettlementHeader, header)
			}
		}
		if bootAuthHeader != "" {
			req.Header.Set(spendlease.BootAuthHeader, bootAuthHeader)
		}

		if path == "/internal/gateway/authorize" {
			if allowed := videoAllowedProviders(ctx); allowed != nil && !sealedRequest(ctx, nil) {
				req.Header.Set("X-Quill-Video-Allowed-Providers", strings.Join(allowed, ","))
			}
			if deadline, ok := ctx.Deadline(); ok {
				req.Header.Set(timeLeftHeader, strconv.FormatInt(max(0, time.Until(deadline).Milliseconds()), 10))
			}
			requesttiming.FromContext(ctx).AuthorizeAttempt(req.URL.String())
		}
		httpc := c.httpc
		if sealedRequest(ctx, nil) || ctx.Value(peanutAuthorizeKey{}) != nil {
			// A redirect cannot supply a receipt from the pinned authority.
			local := *httpc
			local.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			httpc = &local
		}
		resp, err := sendcheck.Do(httpc, req)
		nameFirstPath(err, sentPath(ctx, path), path)
		if err == nil {
			if pinnedEndpoint < 0 && i > 0 {
				// A silent fallback reads as health: the primary could be down
				// for days while every request quietly succeeds on the standby.
				fmt.Fprintf(os.Stderr,
					"enclave.control_plane_failover path=%q endpoint_index=%d\n", path, i)
			}
			return resp, i, nil
		}
		if pinnedEndpoint >= 0 || !isDialFailure(err) || i == end-1 {
			// This may be a lost acknowledgement. Receipt-aware retries must
			// retain the selected authority even without response headers.
			return nil, i, fmt.Errorf("trustedrouter: post %s: %w", path, err)
		}
		fmt.Fprintf(os.Stderr,
			"enclave.control_plane_undialable path=%q endpoint_index=%d err=%v\n", path, i, err)
	}
	return nil, -1, fmt.Errorf("trustedrouter: post %s: no endpoint dialable", path)
}

func (c *Client) postToFirstDialable(ctx context.Context, path string, body []byte) (*http.Response, error) {
	resp, _, err := c.postToControlPlane(ctx, path, body, -1)
	return resp, err
}

func (c *Client) postJSON(ctx context.Context, path string, payload any, out any) error {
	_, err := c.postJSONAtEndpoint(ctx, path, payload, out, -1)
	return err
}

// postJSONAtEndpoint returns the endpoint that actually received the request.
// Passing a non-negative endpoint pins the request to that authority. This is
// load-bearing for authorization retries: idempotency is local to one billing
// database, so a retry must never move after an authority has responded.
func (c *Client) postJSONAtEndpoint(
	ctx context.Context,
	path string,
	payload any,
	out any,
	pinnedEndpoint int,
) (int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return -1, err
	}
	return c.postJSONBytesAtEndpoint(ctx, path, body, out, pinnedEndpoint)
}

func (c *Client) postJSONBytesAtEndpoint(
	ctx context.Context,
	path string,
	body []byte,
	out any,
	pinnedEndpoint int,
) (int, error) {
	return c.postJSONBytesWithBootAuthAtEndpoint(ctx, path, body, out, pinnedEndpoint, "")
}

func (c *Client) postJSONBytesWithBootAuthAtEndpoint(
	ctx context.Context,
	path string,
	body []byte,
	out any,
	pinnedEndpoint int,
	bootAuthHeader string,
) (int, error) {
	var sampleAt time.Time
	if path == spendlease.AuthorizePath && bootAuthHeader != "" && !sealedRequest(ctx, nil) && c.peanutTime.due() {
		sampleAt = time.Now()
	}
	resp, selectedEndpoint, err := c.postToControlPlaneWithBootAuth(ctx, path, body, pinnedEndpoint, bootAuthHeader)
	if err != nil {
		return selectedEndpoint, err
	}
	if sample := shadowAttemptFromContext(ctx); sample != nil {
		resp.Body = &shadowTimingBody{ReadCloser: resp.Body, sample: sample}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if readErr != nil {
			return selectedEndpoint, fmt.Errorf("trustedrouter: read %s error body: %w", path, readErr)
		}
		controlErr := &ControlPlaneError{
			Path:       path,
			StatusCode: resp.StatusCode,
			Body:       string(errBody),
			RetryAfter: sanitizeRetryAfter(resp.Header.Get("Retry-After")),
		}
		var envelope struct {
			Error struct {
				Message string `json:"message"`
				Type    string `json:"type"`
				Reason  string `json:"reason"`
			} `json:"error"`
		}
		if json.Unmarshal(errBody, &envelope) == nil {
			controlErr.Message = strings.TrimSpace(envelope.Error.Message)
			controlErr.Type = strings.TrimSpace(envelope.Error.Type)
			controlErr.Reason = strings.TrimSpace(envelope.Error.Reason)
		}
		// Proposed; not emitted by the router today. Decode optional observation
		// metadata separately: malformed shadow fields
		// must never change ordinary error decoding, including when shadow is off.
		if c.shadow != nil {
			c.shadowCall(func() {
				var envelope struct {
					Data struct {
						WorkspaceID  string `json:"workspace_id"`
						KeyID        string `json:"key_id"`
						LookupDigest string `json:"lookup_digest"`
						RateScope    string `json:"rate_scope"`
					} `json:"data"`
				}
				if json.Unmarshal(errBody, &envelope) == nil {
					controlErr.ShadowScope = shadowobserve.Identity{WorkspaceID: envelope.Data.WorkspaceID, KeyID: envelope.Data.KeyID, LookupDigest: envelope.Data.LookupDigest}
					controlErr.RateScope = envelope.Data.RateScope
				}
			})
		}

		return selectedEndpoint, controlErr
	}
	sealedBilling := restrictedReply(ctx, path)
	if sealedBilling && resp.StatusCode != http.StatusOK {
		return selectedEndpoint, fmt.Errorf("trustedrouter: unexpected status for restricted reply")
	}
	if out == nil {
		return selectedEndpoint, nil
	}
	// Optional shadow metadata observes the bytes consumed by the
	// same decoder as the primary request.
	var source io.Reader = resp.Body
	var limited *io.LimitedReader
	if sealedBilling {
		limited = &io.LimitedReader{R: resp.Body, N: (1 << 20) + 1}
		source = limited
	}
	if capture, ok := ctx.Value(shadowCaptureKey{}).(*shadowCapture); ok && !sealedRequest(ctx, nil) {
		*capture = shadowCapture{}
		source = io.TeeReader(source, capture)
	}
	dec := json.NewDecoder(source)
	if err := dec.Decode(out); err != nil {
		return selectedEndpoint, err
	}
	if sealedBilling {
		// Require EOF on this decoder. It may already have buffered
		// a second value or other trailing bytes from the response.
		if _, err := dec.Token(); err != io.EOF || limited.N == 0 {
			return selectedEndpoint, fmt.Errorf("trustedrouter: invalid length or trailing data in restricted reply")
		}
	}
	if !sampleAt.IsZero() {
		c.peanutTime.observe(resp, c.baseURLs[selectedEndpoint]+sentPath(ctx, path), sampleAt, time.Now())
	}
	return selectedEndpoint, nil
}

// KeyInfo serves the /v1/key passthrough: agents read their own key's budget
// (limits, per-window remaining, resets_at) through the attested endpoint they
// send inference to. The RAW BEARER NEVER LEAVES THE ENCLAVE — same contract
// as authorize: the control plane's /internal/gateway/key is keyed by the
// key's lookup hash + the internal gateway token. Returns the control-plane
// status + JSON body verbatim (the caller allowlists statuses).
func (c *Client) KeyInfo(ctx context.Context, bearer string) (int, []byte, error) {
	if auctionGrantRunFromContext(ctx) != nil {
		return 0, nil, auctionGrantControlPlaneForbiddenError("/internal/gateway/key")
	}
	lookupHash, err := c.beforeCredentialCheck(ctx, bearer)
	if err != nil {
		return 0, nil, err
	}
	payload, err := json.Marshal(map[string]string{
		"api_key_lookup_hash": lookupHash,
	})
	if err != nil {
		return 0, nil, err
	}
	resp, err := c.postToFirstDialable(ctx, "/internal/gateway/key", payload)
	if err != nil {
		c.afterCredentialCheck(ctx, lookupHash, err)
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		err = fmt.Errorf("trustedrouter: read /internal/gateway/key body: %w", err)
		c.afterCredentialCheck(ctx, lookupHash, err)
		return 0, nil, err
	}
	if resp.StatusCode >= http.StatusBadRequest {
		controlErr := &ControlPlaneError{
			Path:       "/internal/gateway/key",
			StatusCode: resp.StatusCode,
			Body:       string(body),
		}
		var envelope struct {
			Error struct {
				Message string `json:"message"`
				Type    string `json:"type"`
			} `json:"error"`
		}
		if json.Unmarshal(body, &envelope) == nil {
			controlErr.Message = strings.TrimSpace(envelope.Error.Message)
			controlErr.Type = strings.TrimSpace(envelope.Error.Type)
		}
		c.afterCredentialCheck(ctx, lookupHash, controlErr)
	} else {
		c.afterCredentialCheck(ctx, lookupHash, nil)
	}
	return resp.StatusCode, body, nil
}

// sanitizeRetryAfter keeps only a bare delta-seconds value (the form the
// control plane sends — seconds until a spend window resets). Anything else
// (an HTTP-date we don't emit, or any CRLF/control chars) is dropped, so a
// relayed Retry-After can never inject into the enclave's hand-written HTTP
// response headers (codex #93 enclave review).
func sanitizeRetryAfter(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return v
}

func lookupHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

type apiKeyLookupHashContextKey struct{}

// WithAPIKeyLookupHash returns an enclave-internal context that authorizes by
// an already-derived lookup hash. It exists for delayed batch execution so a
// raw API key never has to be persisted. Public HTTP requests cannot set Go
// context values, and callers must still pass through the normal authorize,
// reserve, settle, refund, and key-revocation checks.
func WithAPIKeyLookupHash(ctx context.Context, value string) (context.Context, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size || len(value) != sha256.Size*2 {
		return nil, fmt.Errorf("trustedrouter: invalid API key lookup hash")
	}
	return context.WithValue(ctx, apiKeyLookupHashContextKey{}, value), nil
}

func requestLookupHash(ctx context.Context, bearer string) string {
	if ctx != nil {
		if value, ok := ctx.Value(apiKeyLookupHashContextKey{}).(string); ok && value != "" {
			return value
		}
	}
	return lookupHash(bearer)
}

// LookupHash returns the one-way lookup identifier used by the control plane.
// It is safe to persist as batch ownership metadata; raw API keys are never
// persisted, including in encrypted batch artifacts.
func LookupHash(raw string) string {
	return lookupHash(raw)
}

// EstimateInputTokens is the prompt estimate authorize prices: len/4 of each
// message's content plus 4, plus len/4 of the tool definitions' JSON. The
// provider bills tool definitions as prompt; before they were counted here a
// tools-heavy request was priced as a few-token prompt (2026-11-19 report).
// It stays an estimate: a provider's tool-use system prompt and a tokenizer
// finer than four characters a token are not modelled, and Stage D's cap
// allows for a delivered prompt above it (stageDController.
// promptOverrunMicroLocked).
func EstimateInputTokens(req *qtypes.OpenAIChatRequest) int {
	total := 0
	for _, message := range req.Messages {
		total += qtypes.ContentTokenEstimate(message.Content) + 4
	}
	tools := req.Tools
	if req.Response != nil && req.Response.NativeCustom != nil {
		// Count the actual declarations, including the grammar, not the
		// shared chat projection which only carries the tool's name.
		tools = req.Response.Tools
		for _, message := range req.Messages {
			for _, call := range message.ToolCalls {
				total += (len(call.Function.Name) + len(call.Function.Arguments) + 3) / 4
			}
		}
	}
	if len(tools) > 0 {
		if encoded, err := json.Marshal(tools); err == nil {
			total += len(encoded) / 4
		}
	}
	if total < 1 {
		return 1
	}
	return total
}

// RequestLookupHash is the credential identifier authorize sends for this
// request: the batch owner's lookup hash when the context carries one,
// otherwise the one-way hash of the bearer.
func RequestLookupHash(ctx context.Context, bearer string) string {
	return requestLookupHash(ctx, bearer)
}

// OutputTokenEstimate is the output budget that the authorization of a request
// prices: the caller's limit, or 512 tokens if there is none.
func OutputTokenEstimate(req *qtypes.OpenAIChatRequest) int {
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		return *req.MaxTokens
	}
	return 512
}

func EstimateOutputTokensFromBytes(n int) int {
	if n <= 0 {
		return 1
	}
	tokens := n / 4
	if tokens < 1 {
		return 1
	}
	return tokens
}

func EstimateOutputTokens(text string) int {
	imageCount := len(imageDataURLPattern.FindAllStringIndex(text, -1))
	textOnly := imageDataURLPattern.ReplaceAllString(text, "")
	tokens := len(textOnly)/4 + imageCount*imageOutputTokenEstimate
	if tokens < 1 {
		return 1
	}
	return tokens
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

// publicModelsURL builds the versioned catalog URL from a control-plane base.
//
// THE BASE IS NOT VERSIONED, AND EVERY OTHER CALLER RELIES ON THAT. The
// internal endpoints are absolute from the domain root
// (/internal/gateway/authorize, /internal/gateway/settle, …), so GCP ships
// TR_CONTROL_PLANE_BASE_URL=https://trustedrouter.com and that is correct for
// them. PublicModels was the only method that assumed the base already carried
// /v1, so it fetched https://trustedrouter.com/models — the human-facing HTML
// page, which answers 200 with text/html. The status check passed, the JSON
// decode failed, and the enclave served 503 "model catalog unavailable" while
// inference was perfectly healthy.
//
// Normalising here rather than changing the deploy variable keeps the two
// conventions from silently disagreeing again: whichever form a cloud passes,
// this resolves to exactly one /v1/models.
func publicModelsURL(base string) string {
	return publicCatalogURL(base, "/v1/models")
}

func publicCatalogURL(base, path string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(base), "/")
	trimmed = strings.TrimSuffix(trimmed, "/v1")
	return trimmed + "/" + strings.TrimLeft(path, "/")
}

// IsDefinitiveInvalidCredential is intentionally narrow. Only control-plane
// verdicts that explicitly name an invalid, unknown, or revoked API key are
// safe to remember. A status alone is insufficient: a bare 401 can mean a
// broken enclave-to-control-plane credential, while quota, billing, timeouts,
// cancellation, network errors, 429s, and 5xx can all affect a valid customer.
func IsDefinitiveInvalidCredential(err error) bool {
	var controlErr *ControlPlaneError
	if !errors.As(err, &controlErr) {
		return false
	}
	if controlErr.StatusCode != http.StatusUnauthorized && controlErr.StatusCode != http.StatusForbidden {
		return false
	}
	// EXACTLY the control plane's ErrorType.INVALID_API_KEY and nothing else.
	// This string is a WIRE CONTRACT: quill-router emits it at every
	// bad-customer-key site in the internal gateway and pins it with
	// tests/test_gateway_error_taxonomy.py; the test below pins this side.
	// The earlier draft allowlisted five plausible spellings -- none of which
	// the control plane has ever emitted, so the cache would have been
	// "configured, healthy, and empty": never firing, never noticed. A generic
	// "unauthorized" 401 stays UNCACHED on purpose -- the plane also says that
	// when the ENCLAVE'S OWN internal credential is broken, and caching it
	// would turn one auth misconfiguration into every customer locked out.
	switch strings.ToLower(strings.TrimSpace(controlErr.Type)) {
	case "invalid_api_key":
		return true
	default:
		return false
	}
}
