package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	upstreamIdentityMessageID = "msg_bdrk_01UpstreamIdentity"
	upstreamIdentityModel     = "claude-upstream-identity-2099"
	routedIdentityModel       = "anthropic/claude-routed-identity"
	routedIdentityProvider    = "provider-identity-x"
	routedIdentityEndpoint    = "endpoint-identity-x"
	upstreamIdentityRequestID = "req_upstream_identity"
	hiddenIdentityModel       = "private/proxy-model"
	customIdentityModel       = "custom/legal-review"
	identityRegion            = "identity-x-region"
	identityLocation          = "identity-x-location"
)

// upstreamIdentityLeaks are the strings that name what served a request.
var upstreamIdentityLeaks = []string{upstreamIdentityMessageID, upstreamIdentityModel, routedIdentityModel, routedIdentityProvider, routedIdentityEndpoint, upstreamIdentityRequestID, "identity-x"}

// upstreamIdentityLLM is a native Anthropic relay that names its provider and
// model wherever a provider might: a ping first, then a message_start whose
// SSE id, comment, message ID, model and service tier carry them. With fail
// set it fails before any output with a provider error that names them too.
type upstreamIdentityLLM struct {
	tier       string
	fail       bool
	failMidway bool // fail after the stream has started
}

// upstreamIdentityError is a provider failure whose body, request ID and
// message name the provider and model.
type upstreamIdentityError struct{}

func (upstreamIdentityError) Error() string { return "llm/upstream: http 400: provider error" }
func (upstreamIdentityError) UpstreamResponse() (int, string) {
	return 400, `{"type":"error","error":{"type":"invalid_request_error","message":"` + routedIdentityProvider + ` cannot serve ` + upstreamIdentityModel + ` with these parameters"}}`
}
func (upstreamIdentityError) UpstreamRequestID() string { return upstreamIdentityRequestID }

func (l upstreamIdentityLLM) InvokeStreaming(_ context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	if l.fail {
		return upstreamIdentityError{}
	}
	if l.failMidway {
		if _, err := fmt.Fprintf(out, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":%q,\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":%q,\"usage\":{\"input_tokens\":14,\"output_tokens\":1}}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\n", upstreamIdentityMessageID, upstreamIdentityModel); err != nil {
			return err
		}
		return upstreamIdentityError{}
	}
	_, err := fmt.Fprintf(out, `event: ping
data: {"type":"ping"}

: served by %[2]s
id: %[1]s-0
event: message_start
data: {"type":"message_start","message":{"id":%[1]q,"type":"message","role":"assistant","content":[],"model":%[2]q,"stop_reason":null,"usage":{"input_tokens":14,"output_tokens":1,"service_tier":%[3]q}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":6,"service_tier":%[3]q}}

event: message_stop
data: {"type":"message_stop"}

`, upstreamIdentityMessageID, upstreamIdentityModel, l.tier)
	return err
}

// identityRun is one request through a real serve path.
type identityRun struct {
	status int
	body   []byte
	settle [][]byte
}

// identityAuthorization is the authorization the gateway returns for access:
// a public route; a private-proxy model, with a response model or
// ("private-proxy-bare") naming no public model at all; or a custom model
// whose authorization does not also set HidePublicMetadata or ResponseModel,
// with its ID or ("custom-blank") a blank one. Each carries a gateway region
// and an inference location that a public reply shows.
func identityAuthorization(access string) (*trustedrouter.Authorization, string) {
	auth := costReportingAuthorization()
	auth.AuthorizationID, auth.Model, auth.Provider, auth.EndpointID = "identity-auth", routedIdentityModel, routedIdentityProvider, routedIdentityEndpoint
	auth.GatewayRegion = identityRegion
	auth.InferenceLocation = &trustedrouter.InferenceLocationMetadata{ProviderDeclaredLocations: []string{identityLocation}}
	requested := routedIdentityModel
	switch access {
	case "private-proxy":
		requested = hiddenIdentityModel
		auth.HidePublicMetadata, auth.ResponseModel = true, hiddenIdentityModel
	case "private-proxy-bare":
		requested = hiddenIdentityModel
		auth.HidePublicMetadata = true
	case "custom-model":
		requested = customIdentityModel
		auth.CustomModel = &trustedrouter.CustomModel{ID: customIdentityModel}
	case "custom-blank":
		requested = customIdentityModel
		auth.CustomModel = &trustedrouter.CustomModel{}
	}
	if access != "private-proxy-bare" {
		auth.RequestedModel = requested
	}
	return auth, requested
}

// identityPublicModel is the model name a hidden access's reply carries.
func identityPublicModel(access string) string {
	if strings.HasPrefix(access, "custom") {
		return customIdentityModel
	}
	return hiddenIdentityModel
}

func runIdentityRequest(t *testing.T, access, route string, stream bool, provider llm.Client) identityRun {
	t.Helper()
	settlementRetries = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 100)}
	auth, requested := identityAuthorization(access)
	var run identityRun
	gateway := trustedrouter.New("http://127.0.0.1:18080", "test", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := `{"data":{}}`
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			encoded, _ := json.Marshal(map[string]any{"data": auth})
			body = string(encoded)
		case "/internal/gateway/settle":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			run.settle = append(run.settle, raw)
			// The gateway answers with the model and provider that served.
			body = fmt.Sprintf(`{"data":{"cost_microdollars":21,"disposition":"finalized","model":%q,"provider":%q}}`, routedIdentityModel, routedIdentityProvider)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})})
	req := &types.OpenAIChatRequest{Model: requested, Stream: stream, StreamOptions: &types.ChatStreamOptions{IncludeUsage: true}, Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hi"}}, OpenRouterMetadata: true}
	if route == "responses" {
		// Responses replies report the tier from the request's response state.
		req.Response = &types.ResponseRequestMeta{}
	}
	options := []llm.InvokeOptions{{Model: routedIdentityModel, Provider: routedIdentityProvider, EndpointID: routedIdentityEndpoint}}
	var out bytes.Buffer
	switch {
	case route == "messages":
		body := []byte(fmt.Sprintf(`{"model":%q,"max_tokens":32,"stream":%t,"messages":[{"role":"user","content":"hi"}]}`, requested, stream))
		serveMessages(context.Background(), &out, provider, body, gateway, nil, "test-key", "", "upstream-identity", requestAttributionHeaders{OpenRouterMetadata: true})
	case stream:
		serveStreaming(context.Background(), &out, provider, req, &types.AnthropicMessagesRequest{}, options, gateway, auth, nil, time.Now(), nil, route, "upstream-identity", requested)
	case route == "responses":
		serveResponsesNonStreaming(context.Background(), &out, provider, req, &types.AnthropicMessagesRequest{}, options, gateway, auth, nil, time.Now(), nil, "upstream-identity", requested)
	default:
		serveChatNonStreaming(context.Background(), &out, provider, req, &types.AnthropicMessagesRequest{}, options, gateway, auth, nil, time.Now(), nil, "upstream-identity", requested)
	}
	response, err := http.ReadResponse(bufio.NewReader(&out), nil)
	if err != nil {
		t.Fatal(err)
	}
	run.body, err = io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	run.status = response.StatusCode
	return run
}

// identityAccesses lists the accesses each route can be driven with:
// serveMessages authorizes for itself, and authorization refuses a custom
// model (410, retired) before any reply is written.
func identityAccesses(route string) []string {
	if route == "messages" {
		return []string{"public", "private-proxy", "private-proxy-bare"}
	}
	return []string{"public", "private-proxy", "private-proxy-bare", "custom-model", "custom-blank"}
}

// settleVaryingFields are the settle body fields that differ between any two
// runs: the gateway's request ID and timings.
var settleVaryingFields = regexp.MustCompile(`"(request_id|elapsed_seconds|first_token_seconds)":("[^"]*"|[0-9.e+-]+)`)

// Private-proxy and custom-model routes hide what serves them. No reply on
// any route or format carries the provider's message ID, model, name,
// endpoint or request ID, or the routed model; the native Messages stream's
// message_start carries the gateway's message ID (the one settlement records)
// and the public model name, and the service tier is the API shape's neutral
// word. Settlement is byte for byte the public route's. A public route still
// shows all of it.
func TestHiddenRoutesDoNotRelayUpstreamIdentity(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	originalQueue := settlementRetries
	t.Cleanup(func() { settlementRetries = originalQueue })
	for _, route := range []string{"messages", "chat.completions", "responses"} {
		// Each shape gets the other provider family's word for the ordinary
		// tier, so a hidden route has to translate it.
		providerTier, neutralTier := "standard", "default"
		if route == "messages" {
			providerTier, neutralTier = "default", "standard"
		}
		for _, stream := range []bool{false, true} {
			settles := map[string]string{}
			for _, access := range identityAccesses(route) {
				t.Run(fmt.Sprintf("%s/%s/stream=%t", access, route, stream), func(t *testing.T) {
					run := runIdentityRequest(t, access, route, stream, upstreamIdentityLLM{tier: providerTier})
					if run.status != 200 || len(run.settle) != 1 {
						t.Fatalf("status = %d, settles = %d: %s", run.status, len(run.settle), run.body)
					}
					var wire struct {
						RequestID string `json:"request_id"`
					}
					if err := json.Unmarshal(run.settle[0], &wire); err != nil || wire.RequestID == "" {
						t.Fatalf("settle body %s: %v", run.settle[0], err)
					}
					settles[access] = settleVaryingFields.ReplaceAllString(string(run.settle[0]), `"$1":""`)
					publishesTier := !(route == "messages" && !stream)
					// The routing metadata X-OpenRouter-Metadata asks for.
					publicRouting := []string{`"requested":"` + routedIdentityModel + `"`, `"summary":"available=1, selected=` + routedIdentityProvider + `"`, `"gateway_region":"` + identityRegion + `"`, `"is_byok":false`, identityLocation}
					if access == "public" {
						// Positive controls: the checks below can see each leak.
						var wants []string
						switch {
						case route == "messages" && stream:
							wants = []string{upstreamIdentityMessageID, upstreamIdentityModel, `"service_tier":"` + providerTier + `"`}
						case route == "messages":
							// Settlement-only usage names what the gateway says served.
							wants = []string{`"selected_model":"` + routedIdentityModel + `"`, `"selected_provider":"` + routedIdentityProvider + `"`}
						case !stream:
							wants = append([]string{routedIdentityProvider, routedIdentityEndpoint, routedIdentityModel, `"service_tier":"` + providerTier + `"`}, publicRouting...)
						default:
							wants = append([]string{`"model":"` + routedIdentityModel + `"`, `"service_tier":"` + providerTier + `"`}, publicRouting...)
						}
						for _, want := range wants {
							if !bytes.Contains(run.body, []byte(want)) {
								t.Fatalf("public reply lost %q: %s", want, run.body)
							}
						}
						return
					}
					for _, leak := range upstreamIdentityLeaks {
						if bytes.Contains(run.body, []byte(leak)) {
							t.Fatalf("hidden route leaked %q: %s", leak, run.body)
						}
					}
					if bytes.Contains(run.body, []byte(`"service_tier":"`+providerTier+`"`)) || publishesTier && !bytes.Contains(run.body, []byte(`"service_tier":"`+neutralTier+`"`)) {
						t.Fatalf("hidden route service tier, want %q: %s", neutralTier, run.body)
					}
					publicModel := identityPublicModel(access)
					if !bytes.Contains(run.body, []byte(`"`+publicModel+`"`)) {
						t.Fatalf("hidden reply does not name %q: %s", publicModel, run.body)
					}
					if route != "messages" {
						// The routing metadata names the public model (none when the
						// authorization names none) and provider "trustedrouter" only.
						requested := publicModel
						if access == "private-proxy-bare" {
							requested = ""
						}
						for _, want := range []string{`"requested":"` + requested + `"`, `"summary":"available=1, selected=trustedrouter"`} {
							if !bytes.Contains(run.body, []byte(want)) {
								t.Fatalf("hidden routing metadata lost %q: %s", want, run.body)
							}
						}
						if bytes.Contains(run.body, []byte(`"is_byok"`)) {
							t.Fatalf("hidden routing metadata names its billing: %s", run.body)
						}
						return
					}
					if !stream && !bytes.Contains(run.body, []byte(`"selected_provider":"trustedrouter"`)) {
						t.Fatalf("hidden settlement-only usage not redacted: %s", run.body)
					}
					// The Messages reply names the gateway's message and the public model.
					var message map[string]any
					if stream {
						if !bytes.HasPrefix(run.body, []byte("event: ping\n")) || bytes.Count(run.body, []byte("event: message_start")) != 1 || bytes.Count(run.body, []byte("event: content_block_start")) != 1 {
							t.Fatalf("hidden native stream framing changed: %s", run.body)
						}
						for _, line := range strings.Split(string(run.body), "\n") {
							var event map[string]any
							if strings.HasPrefix(line, "data: {") && json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event) == nil && event["type"] == "message_start" {
								message, _ = event["message"].(map[string]any)
							}
						}
						if bytes.Contains(run.body, []byte("\nid:")) || bytes.Contains(run.body, []byte("\n:")) {
							t.Fatalf("hidden native stream kept an SSE id or comment line: %s", run.body)
						}
					} else if err := json.Unmarshal(run.body, &message); err != nil {
						t.Fatal(err)
					}
					if message["id"] != wire.RequestID || !strings.HasPrefix(wire.RequestID, "msg_") || message["model"] != hiddenIdentityModel {
						t.Fatalf("message id = %v, model = %v; want id %q, model %q: %s", message["id"], message["model"], wire.RequestID, hiddenIdentityModel, run.body)
					}
				})
			}
			for access, settle := range settles {
				if public := settles["public"]; settle != public {
					t.Fatalf("%s/stream=%t: %s settle body differs from public:\n%s\n%s", route, stream, access, settle, public)
				}
			}
		}
	}
}

// A provider failure on a hidden route reads "upstream provider error",
// without the provider's message, name or request ID, on every route and
// format, before output or after a stream has started. A public route still
// carries them.
func TestHiddenRoutesRedactProviderErrors(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	originalQueue := settlementRetries
	t.Cleanup(func() { settlementRetries = originalQueue })
	for _, route := range []string{"messages", "chat.completions", "responses"} {
		for _, mode := range []string{"before-output", "stream=false", "midway"} {
			stream := mode != "stream=false"
			for _, access := range identityAccesses(route) {
				t.Run(fmt.Sprintf("%s/%s/%s", access, route, mode), func(t *testing.T) {
					run := runIdentityRequest(t, access, route, stream, upstreamIdentityLLM{fail: mode != "midway", failMidway: mode == "midway"})
					if access == "public" {
						// Credential redaction rebuilds the error on these paths, so the
						// request ID is checked directly in TestProviderErrorBodyHidesCustomModels.
						if !bytes.Contains(run.body, []byte(routedIdentityProvider)) || !bytes.Contains(run.body, []byte(upstreamIdentityModel)) {
							t.Fatalf("public provider error lost its metadata: %s", run.body)
						}
						return
					}
					if !bytes.Contains(run.body, []byte("upstream provider error")) {
						t.Fatalf("hidden provider error not neutral: %s", run.body)
					}
					for _, leak := range append([]string{"cannot serve"}, upstreamIdentityLeaks...) {
						if bytes.Contains(run.body, []byte(leak)) {
							t.Fatalf("hidden provider error leaked %q: %s", leak, run.body)
						}
					}
				})
			}
		}
	}
}

// A custom-model authorization hides a provider error's message, metadata
// and request ID as a private-proxy one does.
func TestProviderErrorBodyHidesCustomModels(t *testing.T) {
	err := fmt.Errorf("llm/boundless: %w", upstreamIdentityError{})
	for _, auth := range []*trustedrouter.Authorization{{}, {HidePublicMetadata: true}, {CustomModel: &trustedrouter.CustomModel{ID: customIdentityModel}}} {
		_, body := providerErrorBody(err, auth)
		encoded, _ := json.Marshal(body)
		if hidesUpstreamIdentity(auth) {
			if _, ok := body["metadata"]; ok || body["message"] != "upstream provider error" || bytes.Contains(encoded, []byte("identity")) {
				t.Fatalf("hidden provider error = %s", encoded)
			}
			if publicProviderErrorMessage("from "+routedIdentityProvider, err, auth) != "upstream provider error" {
				t.Fatalf("hidden public message not neutral")
			}
			continue
		}
		metadata, _ := body["metadata"].(map[string]any)
		if metadata["provider_request_id"] != upstreamIdentityRequestID || !bytes.Contains(encoded, []byte(routedIdentityProvider)) {
			t.Fatalf("public provider error = %s", encoded)
		}
	}
}

// A custom model's receipt masks its backing route as a private-proxy
// model's does, and names the custom model even without a ResponseModel.
func TestCustomModelReceiptMasksBackingRoute(t *testing.T) {
	authorization := &trustedrouter.Authorization{
		RequestedModel: customIdentityModel,
		CustomModel:    &trustedrouter.CustomModel{ID: customIdentityModel},
		Model:          routedIdentityModel,
		Provider:       routedIdentityProvider,
		EndpointID:     routedIdentityEndpoint,
	}
	tracker := newSelectedRouteTracker()
	tracker.Select(llm.InvokeOptions{Model: routedIdentityModel, Provider: routedIdentityProvider, EndpointID: routedIdentityEndpoint})
	verifiedAt := time.Unix(1_788_000_000, 0)
	ctx := llm.WithUpstreamVerification(context.Background(), "identity-x-policy", verifiedAt, verifiedAt.Add(5*time.Minute))
	claims := receiptClaims(ctx, &types.OpenAIChatRequest{Model: customIdentityModel}, "chat.completions", "response-id", "generation-id", customIdentityModel, tracker, authorization, sha256.Sum256(nil), "body", nil, nil)
	encoded, _ := json.Marshal(claims)
	if claims.Model.Selected != customIdentityModel || claims.Model.Provider != "trustedrouter" || claims.Model.Endpoint != "" || claims.Upstream.Policy != "" || bytes.Contains(encoded, []byte("identity-x")) || bytes.Contains(encoded, []byte(routedIdentityModel)) {
		t.Fatalf("custom-model receipt leaked its backing route: %s", encoded)
	}
}

// An async (pending) settlement annotates a hidden reply with the public
// model and provider "trustedrouter", and the neutral service tier, as a
// booked one does.
func TestHiddenPendingSettlementMetadata(t *testing.T) {
	// A tier only one provider has is omitted, not relayed.
	flexAuth := &trustedrouter.Authorization{HidePublicMetadata: true}
	flex, err := annotateSettledResponseMetadata([]byte(`{"service_tier":"flex","usage":{}}`), flexAuth, &trustedrouter.SettleResult{}, nil, nil, adapter.StreamResult{Usage: &adapter.StreamUsage{ServiceTier: "flex"}}, false, cacheHintsForRequest(nil, nil, flexAuth, time.Time{}))
	if err != nil || bytes.Contains(flex, []byte("service_tier")) {
		t.Fatalf("provider-only tier on a hidden route: %s, %v", flex, err)
	}
	for _, access := range []string{"private-proxy", "custom-model"} {
		auth, _ := identityAuthorization(access)
		pending := &trustedrouter.PendingSettlement{V: 1, SettlementID: "auth.settle", SettlementStatus: "pending", CostMicrodollars: 2, StatusURL: "/v1/settlements/auth.settle", PollAfterMS: 1000}
		settlement := &trustedrouter.SettleResult{TrustedRouterSettlement: pending, CostMicrodollars: 2, CostMicrodollarsKnown: true, Model: routedIdentityModel, Provider: routedIdentityProvider}
		result := adapter.StreamResult{Usage: &adapter.StreamUsage{InputTokens: 1, OutputTokens: 1, ServiceTier: "standard"}}
		body, err := annotateSettledResponseMetadata([]byte(`{"service_tier":"standard","usage":{"prompt_tokens":1,"completion_tokens":1}}`), auth, settlement, nil, nil, result, false, cacheHintsForRequest(nil, nil, auth, time.Time{}))
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range upstreamIdentityLeaks {
			if bytes.Contains(body, []byte(leak)) {
				t.Fatalf("%s: pending metadata leaked %q: %s", access, leak, body)
			}
		}
		if !bytes.Contains(body, []byte(`"trusted_router_settlement"`)) || !bytes.Contains(body, []byte(`"selected_provider":"trustedrouter"`)) || !bytes.Contains(body, []byte(`"service_tier":"default"`)) || bytes.Contains(body, []byte(`"standard"`)) {
			t.Fatalf("%s: pending metadata = %s", access, body)
		}
	}
}

func TestHidesUpstreamIdentity(t *testing.T) {
	for _, tc := range []struct {
		auth *trustedrouter.Authorization
		want bool
	}{
		{nil, false},
		{&trustedrouter.Authorization{}, false},
		{&trustedrouter.Authorization{HidePublicMetadata: true}, true},
		{&trustedrouter.Authorization{CustomModel: &trustedrouter.CustomModel{ID: customIdentityModel}}, true},
	} {
		if got := hidesUpstreamIdentity(tc.auth); got != tc.want {
			t.Fatalf("hidesUpstreamIdentity(%+v) = %t, want %t", tc.auth, got, tc.want)
		}
	}
}

// A hidden route names the custom model, the public response model or the
// requested model, never the model that served it.
func TestHiddenRouteModel(t *testing.T) {
	for _, tc := range []struct {
		auth *trustedrouter.Authorization
		want string
	}{
		{nil, ""},
		{&trustedrouter.Authorization{Model: routedIdentityModel}, ""},
		{&trustedrouter.Authorization{Model: routedIdentityModel, RequestedModel: hiddenIdentityModel}, hiddenIdentityModel},
		{&trustedrouter.Authorization{Model: routedIdentityModel, RequestedModel: "private/alias", ResponseModel: hiddenIdentityModel}, hiddenIdentityModel},
		{&trustedrouter.Authorization{Model: routedIdentityModel, ResponseModel: hiddenIdentityModel, CustomModel: &trustedrouter.CustomModel{ID: " " + customIdentityModel + " "}}, customIdentityModel},
		{&trustedrouter.Authorization{Model: routedIdentityModel, RequestedModel: customIdentityModel, CustomModel: &trustedrouter.CustomModel{}}, customIdentityModel},
	} {
		if got := hiddenRouteModel(tc.auth); got != tc.want {
			t.Fatalf("hiddenRouteModel(%+v) = %q, want %q", tc.auth, got, tc.want)
		}
	}
}

// Settlement-only usage, decision routing and inference location hide a
// custom model's backing route and gateway region as a private-proxy
// model's, and a public route still shows them.
func TestCustomModelSettlementMetadataHidesBackingRoute(t *testing.T) {
	location := &trustedrouter.InferenceLocationMetadata{}
	for _, access := range []string{"public", "private-proxy", "custom-model"} {
		auth, _ := identityAuthorization(access)
		auth.GatewayRegion, auth.InferenceLocation = "identity-x-region", location
		settlement := &trustedrouter.SettleResult{Model: routedIdentityModel, Provider: routedIdentityProvider}
		body, err := annotateSettlementOnlyUsage([]byte(`{"usage":{}}`), settlement, auth)
		if err != nil {
			t.Fatal(err)
		}
		decided, _ := json.Marshal(decideTrustedRouterRouting(auth, settlement, decideRoutingMetadata{}))
		located := selectedInferenceLocation(auth, routedIdentityEndpoint, routedIdentityProvider, routedIdentityModel) != nil
		for name, encoded := range map[string][]byte{"settlement-only usage": body, "decide routing": decided} {
			if leaked := bytes.Contains(encoded, []byte("identity-x")) || bytes.Contains(encoded, []byte(routedIdentityModel)); leaked != (access == "public") {
				t.Fatalf("%s %s: leaked = %t: %s", access, name, leaked, encoded)
			}
		}
		if located != (access == "public") {
			t.Fatalf("%s: inference location published = %t", access, located)
		}
	}
}

// A web-search chat reply whose final step ran on a hidden route shows the
// neutral service tier.
func TestHiddenWebSearchChatServiceTier(t *testing.T) {
	for _, access := range []string{"public", "custom-model"} {
		auth, requested := identityAuthorization(access)
		outcome := responsesWebSearchOutcome{Final: fusionCallResult{Authorization: auth, Result: adapter.StreamResult{Text: "Hello", FinishReason: "stop", Usage: &adapter.StreamUsage{ServiceTier: "standard"}}}}
		var out bytes.Buffer
		serveChatWebSearchJSON(&out, "chatcmpl-identity", requested, outcome, &types.OpenAIChatRequest{Model: requested})
		published := bytes.Contains(out.Bytes(), []byte(`"service_tier":"standard"`))
		if published != (access == "public") || access != "public" && !bytes.Contains(out.Bytes(), []byte(`"service_tier":"default"`)) {
			t.Fatalf("%s: %s", access, out.Bytes())
		}
	}
}
