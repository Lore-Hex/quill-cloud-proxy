package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
)

// DecideClient is implemented by gateway clients that can reach a HOSTED
// decision model (the vendor's POST {baseURL}/systemone, or a relay's POST
// {baseURL}/evaluate). Like EmbeddingClient it is kept
// off the Client interface so single-backend builds need not implement it; the
// route does a runtime type assertion and 501s otherwise.
type DecideClient interface {
	InvokeDecide(ctx context.Context, req *DecideRequest, options ...InvokeOptions) (*DecideResponse, error)
}

// DecideRequest is the upstream wire body. Questions are re-marshalled from
// the validated form, never forwarded as raw caller bytes.
type DecideRequest struct {
	Model     string                     `json:"model"`
	State     json.RawMessage            `json:"state"`
	Questions map[string]decide.Question `json:"questions"`
	Images    []string                   `json:"images,omitempty"`
}

// DecideResponse is the upstream result BEFORE verification. The caller must
// run decide.Verify on Answers; nothing here is trusted.
type DecideResponse struct {
	Answers           map[string]decide.Answer
	InputTokens       int
	CachedInputTokens int
	OutputTokens      int
}

// maxDecideResponseBytes bounds the upstream body. It must never be smaller
// than a CORRECT answer to a request the host accepted: the host has been paid
// by then, and discarding its answer buys a second paid call and a refund. The
// host bounds the request for us -- TypeSafe takes 64k tokens per request, a
// few hundred KB of questions at most -- and an answer is that text once or
// twice over (option names as keys, labels echoed as a legend), at worst
// \uXXXX-escaped by whatever encoder the host uses. 8 MiB clears that with
// room; a request-side size estimate was tried instead and was wrong both ways.
const maxDecideResponseBytes = 8 << 20

// DecideError is the ONLY error InvokeDecide returns, and it is content-free by
// construction: a class from a closed vocabulary, the provider, and for an HTTP
// failure the status. It never holds an upstream body or a decoder message.
// Both can echo the caller's state (a vendor 422 quotes the request; a decode
// error quotes the offending literal), and this enclave does not write request
// content to a log. There is nothing here to redact because nothing was kept.
type DecideError struct {
	Provider string
	Class    string
	Status   int // upstream HTTP status; 0 when the failure was not an HTTP response
}

// DecideError classes.
const (
	DecideErrConfig    = "config"          // no key, base URL or transport for this provider
	DecideErrCanceled  = "canceled"        // our context was cancelled
	DecideErrDeadline  = "deadline"        // our context timed out
	DecideErrTransport = "transport"       // the request never got an HTTP response
	DecideErrHTTP      = "http_status"     // a response that was not 200; see Status
	DecideErrTooLarge  = "response_size"   // body above maxDecideResponseBytes
	DecideErrDecode    = "response_decode" // body is not the documented JSON
	DecideErrDuplicate = "duplicate_key"   // body repeats a JSON key
)

func (e *DecideError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("llm/%s: decide %s %d", e.Provider, e.Class, e.Status)
	}
	return fmt.Sprintf("llm/%s: decide %s", e.Provider, e.Class)
}

// DecideErrorClass is the loggable description of an InvokeDecide failure. A
// foreign error is "unknown": its text is never returned, because nothing is
// known about what it holds.
func DecideErrorClass(err error) string {
	var failed *DecideError
	if !errors.As(err, &failed) {
		return "unknown"
	}
	if failed.Status != 0 {
		return fmt.Sprintf("%s_%d", failed.Class, failed.Status)
	}
	return failed.Class
}

// DecideErrorStatus is the upstream HTTP status behind err, if there was one.
func DecideErrorStatus(err error) (int, bool) {
	var failed *DecideError
	if errors.As(err, &failed) && failed.Status != 0 {
		return failed.Status, true
	}
	return 0, false
}

func decideTransportError(ctx context.Context, provider string, err error) *DecideError {
	switch {
	case errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
		return &DecideError{Provider: provider, Class: DecideErrCanceled}
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		return &DecideError{Provider: provider, Class: DecideErrDeadline}
	}
	return &DecideError{Provider: provider, Class: DecideErrTransport}
}

// decodeDecideBody unmarshals an upstream body that has already been checked
// for repeated keys, returning content-free errors for both failures.
func decodeDecideBody(provider string, raw []byte, into any) error {
	if err := decide.CheckNoDuplicateKeys(raw); err != nil {
		if decide.ViolationKind(err) == decide.KindDuplicate {
			return &DecideError{Provider: provider, Class: DecideErrDuplicate}
		}
		return &DecideError{Provider: provider, Class: DecideErrDecode}
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return &DecideError{Provider: provider, Class: DecideErrDecode}
	}
	return nil
}

const subquadraticBase = "https://api.subq.ai/v1"

func managedDecisionBase(provider string) string {
	switch provider {
	case "near-ai":
		return nearCloudAPI
	case "fireworks":
		return fireworksBase
	case "deepinfra":
		return "https://api.deepinfra.com/v1/openai"
	case "upstage":
		return "https://api.upstage.ai/v1"
	case "siliconflow":
		return "https://api.siliconflow.com/v1"
	case "subquadratic":
		return subquadraticBase
	}
	return ""
}

const cfDecisionHost = "cloudflare-workers-ai"

// The account is boot configuration, not a request parameter.
var cfDecisionBase = regexp.MustCompile(`^https://api\.cloudflare\.com/client/v4/accounts/[0-9a-f]{32}/ai/v1$`)

func (c *openAICompatibleClient) InvokeDecide(ctx context.Context, req *DecideRequest, options ...InvokeOptions) (*DecideResponse, error) {
	option := firstOptions(options)
	provider := c.provider
	if option.Provider != "" {
		provider = normalizeDirectProvider(option.Provider)
	}
	if c.provider == "maple" || provider == "maple" {
		return nil, &DecideError{Provider: "maple", Class: DecideErrConfig}
	}
	if c.provider == "privatemode" || provider == "privatemode" {
		return nil, &DecideError{Provider: "privatemode", Class: DecideErrConfig}
	}
	if c.provider == "river" || provider == "river" {
		return nil, &DecideError{Provider: "river", Class: DecideErrConfig}
	}
	if req == nil || ((c.provider == googleDecisionHost || provider == googleDecisionHost || req.Model == googleDecisionModel) &&
		(c.provider != googleDecisionHost || provider != googleDecisionHost || req.Model != googleDecisionModel ||
			(option.UpstreamModel != "" && option.UpstreamModel != "gemini-decision-1") || len(req.Images) > 0 ||
			option.ProviderAPIKey != "" || strings.EqualFold(option.UsageType, "BYOK"))) {
		return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
	}
	var apiKey string
	baseURL := c.baseURL
	if c.provider == "tinfoil" || provider == "tinfoil" || decide.IsTinfoilModel(req.Model) {
		native := decide.TinfoilNative(req.Model)
		if native == "" || option.Model != req.Model || option.UpstreamModel != native ||
			c.provider != "tinfoil" || option.Provider != "tinfoil" || option.ProviderAPIKey != "" ||
			option.UsageType != "Credits" || option.EndpointID != req.Model+"@tinfoil/prepaid" || len(req.Images) != 0 {
			return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
		}
	}
	host, native := decide.ManagedDecision(req.Model)
	if (host == "fireworks" || c.provider == "fireworks" || provider == "fireworks") && !fireworksPrepaid(option, fireworksRune) {
		return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
	}
	if host != "" || managedDecisionBase(c.provider) != "" || managedDecisionBase(provider) != "" || c.provider == cfDecisionHost || provider == cfDecisionHost {
		validBase := baseURL == managedDecisionBase(host)
		if host == cfDecisionHost {
			validBase = cfDecisionBase.MatchString(baseURL) && option.EndpointID == req.Model+"@"+host+"/prepaid"
		}
		if host == "near-ai" && option.EndpointID != decide.Sage2+"@near-ai/prepaid" {
			return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
		}
		if host == "subquadratic" && option.EndpointID != req.Model+"@subquadratic/prepaid" {
			return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
		}
		if host == "" || c.provider != host || provider != host || option.Provider != host ||
			option.Model != req.Model || option.UpstreamModel != native || option.ProviderAPIKey != "" ||
			option.UsageType != "Credits" || len(req.Images) != 0 || !validBase {
			return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
		}
	}
	if option.ProviderAPIKey != "" || strings.EqualFold(option.UsageType, "BYOK") {
		if provider != normalizeDirectProvider(c.provider) {
			return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
		}
		apiKey = strings.TrimSpace(option.ProviderAPIKey)
		baseURL = directBaseURL(provider)
	} else {
		var err error
		apiKey, err = c.managedKey(option)
		if err != nil {
			return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
		}
	}
	if strings.TrimSpace(apiKey) == "" || strings.TrimSpace(baseURL) == "" {
		return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
	}
	httpc, err := c.resolveHTTPClient(ctx)
	if err != nil {
		return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
	}
	if (c.provider == "tinfoil" || provider == "tinfoil") &&
		(c.provider != "tinfoil" || provider != "tinfoil" || c.httpcGetter == nil || httpc == nil) {
		return nil, &DecideError{Provider: "tinfoil", Class: DecideErrConfig}
	}
	model := req.Model
	if provider == googleDecisionHost {
		return invokeGoogleDecision(ctx, httpc, apiKey, req)
	}
	if upstream := strings.TrimSpace(option.UpstreamModel); upstream != "" {
		model = upstream
	}
	if provider == "tinfoil" {
		return invokeTinfoilDecide(ctx, httpc, baseURL, apiKey, model, req)
	}
	// Baseten's shared base URL also serves chat models. Only a reviewed
	// System One model may be sent to its decision endpoint, checked before
	// any paid call.
	if provider == basetenProvider && !isBasetenSystemOneModel(model) {
		return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
	}
	// Hosts expose different decision wire shapes. Translate both protocols
	// to decide.Answer, then enforce the same decide.Verify contract.
	if provider == typeSafeProvider || system1Tier(provider) != "" || provider == "azure" || provider == "regolo" || provider == basetenProvider || host != "" {
		return invokeSystemOne(ctx, httpc, provider, baseURL, apiKey, model, req)
	}
	wire := *req
	wire.Model = model
	raw, err := postDecideJSON(ctx, httpc, provider, baseURL+"/evaluate", apiKey, wire)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Answers map[string]decide.Answer `json:"answers"`
		Usage   struct {
			InputTokens  int `json:"inputTokens"`
			OutputTokens int `json:"outputTokens"`
		} `json:"usage"`
	}
	if err := decodeDecideBody(provider, raw, &parsed); err != nil {
		return nil, err
	}
	return &DecideResponse{Answers: parsed.Answers, InputTokens: parsed.Usage.InputTokens, OutputTokens: parsed.Usage.OutputTokens}, nil
}

func postDecideJSON(ctx context.Context, httpc *http.Client, provider, url, apiKey string, body any) ([]byte, error) {
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
	}
	if provider == googleDecisionHost {
		if url != googleDecisionURL {
			return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
		}
		httpReq.Header.Set("x-goog-api-key", apiKey)
	} else if provider == "azure" {
		httpReq.Header.Set("api-key", apiKey)
	} else {
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "TrustedRouter/1.0")
	if provider == cfDecisionHost {
		if httpc == nil {
			return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
		}
		cloudflareGatewayHeaders(httpReq.Header)
		client := *httpc
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		httpc = &client
	}
	// A fixed provider identity selects both the key and tariff. Caller headers
	// never choose a tier, and an EU request has no Global fallback candidate.
	if tier := system1Tier(provider); tier != "" {
		httpReq.Header.Set("S1-Region", tier)
	}
	if httpc == nil {
		httpc = defaultHTTPClient()
	}
	if provider == "near-ai" {
		// Only the exact, managed Sage route may request this egress exception.
		httpReq = httpReq.WithContext(context.WithValue(ctx, sageDecisionKey{}, true))
		client := *httpc
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		httpc = &client
	}
	if provider == "subquadratic" {
		client := *httpc
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		httpc = &client
	}
	if provider == "fireworks" {
		httpc = fireworksFixedClient(httpc)
	}
	resp, err := httpc.Do(httpReq)
	if err != nil {
		return nil, decideTransportError(ctx, provider, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// The body is drained for connection reuse and then DROPPED. A vendor
		// 4xx quotes the request it rejected, so the status is all we keep.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, &DecideError{Provider: provider, Class: DecideErrHTTP, Status: resp.StatusCode}
	}
	if tier := system1Tier(provider); tier != "" && resp.Header.Get("S1-Region") != tier {
		return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDecideResponseBytes+1))
	if err != nil {
		return nil, decideTransportError(ctx, provider, err)
	}
	if len(raw) > maxDecideResponseBytes {
		return nil, &DecideError{Provider: provider, Class: DecideErrTooLarge}
	}
	return raw, nil
}

// typeSafeProvider is TypeSafe AI's own API (POST {base}/systemone): the model
// vendor directly, so the request crosses one third party instead of two.
const typeSafeProvider = "typesafe"

// basetenProvider serves System One decision models on POST {base}/systemone,
// beside its OpenAI-compatible chat API on the same base URL.
const basetenProvider = "baseten"

func isBasetenSystemOneModel(model string) bool {
	return strings.HasPrefix(model, "decision-models/baseten-") && decide.HostedModels[model]
}

// Baseten's public request slugs and native serving identifiers can differ.
// The three pairs below were checked against the model cards and paid receipts.
// Do not normalize sizes or versions across families.
func basetenDecisionIdentity(requested, returned string) bool {
	if !isBasetenSystemOneModel(requested) {
		return false
	}
	if returned == requested {
		return true
	}
	switch requested {
	case "decision-models/baseten-bison-latest":
		return returned == "decision-models/baseten-bison-31b-latest"
	case "decision-models/baseten-groundhog-latest":
		return returned == "decision-models/baseten-groundhog-26b-latest"
	case "decision-models/baseten-joey-2b-latest":
		return returned == "decision-models/baseten-joey-latest"
	default:
		return false
	}
}

// TypeSafe names the yes/no primitive "noul" and returns its probability in a
// field of the same name. Everything else lines up with the public contract.
const typeSafeBoolean = "noul"

func system1Tier(provider string) string {
	switch provider {
	case "system1models", "decisionmodelsio":
		return "global"
	case "system1models-eu", "decisionmodelsio-eu":
		return "eu"
	}
	return ""
}

func azureDecisionPair(id, deployment string) bool {
	return (id == "microsoft/microsoft-decision-1" && deployment == "tr-decision-1") ||
		(id == "microsoft/microsoft-decision-1.1" && deployment == "tr-decision-1-1")
}

func invokeSystemOne(ctx context.Context, httpc *http.Client, provider, baseURL, apiKey, model string, req *DecideRequest) (*DecideResponse, error) {
	questions := make(map[string]decide.Question, len(req.Questions))
	for name, question := range req.Questions {
		if question.Type == decide.TypeBoolean {
			question.Type = typeSafeBoolean
		}
		questions[name] = question
	}
	wire := struct {
		Model     string                     `json:"model"`
		State     json.RawMessage            `json:"state"`
		Questions map[string]decide.Question `json:"questions"`
		Images    []string                   `json:"images,omitempty"`
		Store     *bool                      `json:"store,omitempty"`
	}{
		Model:     model,
		State:     req.State,
		Questions: questions,
		Images:    req.Images,
	}
	if provider == "subquadratic" {
		noStore := false
		wire.Store = &noStore
	}
	endpoint := baseURL + "/systemone"
	if provider == cfDecisionHost {
		wire.Model = strings.TrimPrefix(model, "@cf/cloudflare/")
		endpoint = strings.TrimSuffix(baseURL, "/v1") + "/run/" + model
	}
	if provider == "deepinfra" {
		endpoint = "https://api.deepinfra.com/v1/decisions"
	}
	raw, err := postDecideJSON(ctx, httpc, provider, endpoint, apiKey, wire)
	if err != nil {
		return nil, err
	}
	if provider == cfDecisionHost {
		var envelope struct {
			Success bool              `json:"success"`
			Errors  []json.RawMessage `json:"errors"`
			Result  json.RawMessage   `json:"result"`
		}
		if err := decodeDecideBody(provider, raw, &envelope); err != nil {
			return nil, err
		}
		if !envelope.Success || len(envelope.Errors) != 0 {
			return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
		}
		raw = envelope.Result
	}
	var parsed struct {
		Model   string `json:"model"`
		Tier    string `json:"tier"`
		Answers map[string]struct {
			Type          string             `json:"type"`
			Noul          *float64           `json:"noul"`
			Choice        *string            `json:"choice"`
			Score         *float64           `json:"score"`
			Probabilities map[string]float64 `json:"probabilities"`
		} `json:"answers"`
		Usage struct {
			InputTokens  int  `json:"input_tokens"`
			OutputTokens *int `json:"output_tokens"`
			CachedInput  *int `json:"cached_input_tokens"`
			Decisions    int  `json:"decisions"`
		} `json:"usage"`
	}
	if err := decodeDecideBody(provider, raw, &parsed); err != nil {
		return nil, err
	}
	if provider == cfDecisionHost && (parsed.Model != wire.Model || parsed.Usage.InputTokens <= 0 || parsed.Usage.InputTokens > 65536 || parsed.Usage.OutputTokens == nil || *parsed.Usage.OutputTokens != 0) {
		return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
	}
	if tier := system1Tier(provider); tier != "" && (parsed.Tier != tier || parsed.Model != model || parsed.Usage.InputTokens <= 0 || parsed.Usage.OutputTokens == nil || *parsed.Usage.OutputTokens != 0 || parsed.Usage.Decisions != 1) {
		return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
	}
	// Regolo's decision endpoint has an input-only tariff. Do not settle a
	// different model, missing usage, or newly billed output as Clef-Flash.
	if provider == "regolo" && (model != "clef-flash" || parsed.Model != model || parsed.Usage.InputTokens <= 0 || parsed.Usage.OutputTokens == nil || *parsed.Usage.OutputTokens != 0) {
		return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
	}
	// Baseten reports output tokens but prices these models on input only.
	if provider == basetenProvider && (!basetenDecisionIdentity(model, parsed.Model) || parsed.Usage.InputTokens <= 0 || parsed.Usage.OutputTokens == nil || *parsed.Usage.OutputTokens < 0) {
		return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
	}
	// NEAR's external System One route returns a versioned Levanto ID.
	// Hosted decisions settle input only, so reject any billable output.
	expectedModel := model
	if provider == "near-ai" {
		if model != decide.Sage2 || parsed.Usage.InputTokens > 32768 ||
			parsed.Usage.OutputTokens == nil || *parsed.Usage.OutputTokens != 0 ||
			(parsed.Usage.CachedInput != nil && *parsed.Usage.CachedInput != 0) {
			return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
		}
		expectedModel = "levanto-sage-2.1"
	}
	if provider == "subquadratic" {
		if model != "subq-snap-1.3" || parsed.Model != model || parsed.Usage.InputTokens < 1 ||
			parsed.Usage.InputTokens > 393216 || parsed.Usage.OutputTokens == nil || *parsed.Usage.OutputTokens != 0 {
			return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
		}
	}
	if managedDecisionBase(provider) != "" && (parsed.Model != expectedModel || parsed.Usage.InputTokens <= 0 || parsed.Usage.OutputTokens == nil || *parsed.Usage.OutputTokens < 0) {
		return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
	}
	nemotron := provider == "deepinfra" && model == decide.NemotronDecisionNative
	if nemotron && parsed.Usage.InputTokens > 131072 {
		return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
	}
	cachedInput := 0
	if provider == "fireworks" {
		if parsed.Usage.InputTokens > 262144 || *parsed.Usage.OutputTokens != 0 || parsed.Usage.CachedInput == nil || *parsed.Usage.CachedInput < 0 || *parsed.Usage.CachedInput > parsed.Usage.InputTokens {
			return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
		}
		cachedInput = *parsed.Usage.CachedInput
	}
	// Azure returns the underlying model identity rather than its deployment
	// name. Output tokens are counted, but the published tariff is input-only.
	if provider == "azure" && (!azureDecisionPair(req.Model, model) || "microsoft/"+parsed.Model != req.Model || parsed.Usage.InputTokens <= 0 || parsed.Usage.OutputTokens == nil || *parsed.Usage.OutputTokens < 0) {
		return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
	}
	// Translate NAMES only, and carry every answer field across. Whether the
	// result honours the contract is for decide.Verify to say, exactly as it
	// does for every other backend -- which it can only do if it sees what the
	// vendor sent. Dropping choice/score/probabilities from a "noul" answer
	// here would turn a self-contradictory answer into a clean boolean. Vendor
	// metadata (confidence, legend) is not part of the public contract.
	answers := make(map[string]decide.Answer, len(parsed.Answers))
	for name, answer := range parsed.Answers {
		translated := decide.Answer{Type: answer.Type, Probability: answer.Noul, Choice: answer.Choice, Score: answer.Score, Probabilities: answer.Probabilities}
		if answer.Type == typeSafeBoolean {
			translated.Type = decide.TypeBoolean
			// DeepInfra's Nemotron repeats noul as a binary distribution.
			// Collapse only that exact redundancy; Verify still sees any
			// contradictory choice or score and enforces the requested type.
			if nemotron && answer.Probabilities != nil {
				yes, hasYes := answer.Probabilities["yes"]
				no, hasNo := answer.Probabilities["no"]
				if len(answer.Probabilities) != 2 || !hasYes || !hasNo || answer.Noul == nil ||
					yes != *answer.Noul || yes < 0 || yes > 1 || no < 0 || no > 1 || math.Abs(yes+no-1) > 1e-12 {
					return nil, &DecideError{Provider: provider, Class: DecideErrDecode}
				}
				translated.Probabilities = nil
			}
		}
		answers[name] = translated
	}
	outputTokens := 0
	if parsed.Usage.OutputTokens != nil {
		outputTokens = *parsed.Usage.OutputTokens
	}
	return &DecideResponse{Answers: answers, InputTokens: parsed.Usage.InputTokens, CachedInputTokens: cachedInput, OutputTokens: outputTokens}, nil
}
