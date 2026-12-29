package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func annotateSettledResponseMetadata(
	body []byte,
	authorization *trustedrouter.Authorization,
	settlement *trustedrouter.SettleResult,
	selectedRoute *selectedRouteTracker,
	invokeOptions []llm.InvokeOptions,
	result adapter.StreamResult,
	includeOpenRouterMetadata bool,
	cache cacheRequest,
	billedUsage ...trustedrouter.Usage,
) ([]byte, error) {
	if len(body) == 0 {
		return body, nil
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	usage, _ := payload["usage"].(map[string]any)
	if usage == nil {
		usage = map[string]any{}
		payload["usage"] = usage
	}
	if len(billedUsage) > 0 {
		annotateEstimatedTokenUsage(usage, billedUsage[0])
	}
	annotateCache(usage, result.Usage, authorization, cache, payload["object"] == "chat.completion")

	routeUsage := selectedRouteUsage(authorization, settlement, selectedRoute, invokeOptions)
	cacheRead := 0
	if result.Usage != nil {
		cacheRead = result.Usage.CacheReadInputTokens
		cacheCreated := result.Usage.CacheCreationInputTokens
		if cacheRead > 0 {
			usage["cache_read_input_tokens"] = cacheRead
			routeUsage["cache_read_input_tokens"] = cacheRead
		}
		if cacheCreated > 0 {
			usage["cache_creation_input_tokens"] = cacheCreated
			routeUsage["cache_creation_input_tokens"] = cacheCreated
		}
		if result.Usage.ReasoningTokens > 0 {
			routeUsage["reasoning_tokens"] = result.Usage.ReasoningTokens
		}
		if tier := result.Usage.ServiceTier; tier != "" {
			if hidesUpstreamIdentity(authorization) {
				// The provider's word for the ordinary tier tells which
				// provider served; settlement already has the original.
				tier = adapter.NeutralServiceTier(tier, false)
			}
			if tier != "" {
				payload["service_tier"] = tier
				routeUsage["service_tier"] = tier
			} else {
				delete(payload, "service_tier")
			}
		}
	}
	if promptTokens := tokenCountFromUsage(usage, "prompt_tokens", "input_tokens"); promptTokens > 0 {
		uncached := promptTokens - cacheRead
		if uncached < 0 {
			uncached = 0
		}
		usage["uncached_input_tokens"] = uncached
		routeUsage["uncached_input_tokens"] = uncached
	}
	if outputTokens := tokenCountFromUsage(usage, "completion_tokens", "output_tokens"); outputTokens > 0 {
		routeUsage["output_tokens"] = outputTokens
	}
	if settlement != nil {
		if settlement.TrustedRouterSettlement != nil {
			payload["trusted_router_settlement"] = settlement.TrustedRouterSettlement
		}
		annotateUsageCost(usage, settlement)
		annotateUsageCost(routeUsage, settlement)
		if settlement.GenerationID != "" {
			routeUsage["generation_id"] = settlement.GenerationID
		}
		if settlement.UsageType != "" {
			routeUsage["usage_type"] = settlement.UsageType
		}
	}
	routeUsage = pruneEmptyProviderUsage(routeUsage)
	selectedEndpoint, _ := routeUsage["selected_endpoint"].(string)
	selectedProvider, _ := routeUsage["selected_provider"].(string)
	selectedModel, _ := routeUsage["selected_model"].(string)
	annotateInferenceLocation(usage, authorization, selectedEndpoint, selectedProvider, selectedModel)
	usage["provider_usage"] = routeUsage
	payload["trustedrouter"] = mergeTrustedRouterRouting(payload["trustedrouter"], routeUsage)
	if includeOpenRouterMetadata {
		payload["openrouter_metadata"] = openRouterRoutingMetadata(
			authorization,
			selectedRoute,
		)
	}

	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

// JSON and chat streams share winner attribution and private-route redaction.
func selectedRouteUsage(authorization *trustedrouter.Authorization, settlement *trustedrouter.SettleResult, selectedRoute *selectedRouteTracker, invokeOptions []llm.InvokeOptions) map[string]any {
	selectedModel, selectedEndpoint, selectedProvider := "", "", ""
	if selectedRoute != nil {
		selectedModel = selectedRoute.Model("", authorization)
		selectedEndpoint = selectedRoute.Endpoint("", authorization)
		selectedProvider = selectedRoute.Provider("", authorization)
	}
	if settlement != nil {
		if settlement.Model != "" {
			selectedModel = settlement.Model
		}
		if settlement.Provider != "" {
			selectedProvider = settlement.Provider
		}
	}
	// Custom models hide what serves them as private-proxy models do; their
	// streams already omit this object (withChatRoutingMetadata).
	if hidesUpstreamIdentity(authorization) {
		selectedModel = hiddenRouteModel(authorization)
		selectedProvider = "trustedrouter"
		selectedEndpoint = ""
	}
	candidateCount := routeCandidateCount(authorization, invokeOptions)
	attemptCount, fallbackCount := 0, 0
	if selectedRoute != nil {
		attemptCount = selectedRoute.AttemptCount()
		fallbackCount = selectedRoute.FallbackCount()
	}
	if attemptCount == 0 && candidateCount > 0 {
		attemptCount = 1
	}
	routeUsage := map[string]any{
		"router":                        "direct",
		"selected_model":                selectedModel,
		"selected_provider":             selectedProvider,
		"selected_endpoint":             selectedEndpoint,
		"fallback_candidate_count":      candidateCount,
		"upstream_attempt_count":        attemptCount,
		"fallback_attempt_count":        fallbackCount,
		"contains_prompt_or_completion": false,
	}
	if region := publicGatewayRegion(authorization); region != "" {
		routeUsage["gateway_region"] = region
	}
	return routeUsage
}

// namingTheRoute is the settlement as annotateMessagesUsage needs it: with what
// served and how that was paid. Only the answer to a settle with a ticket gives
// neither; a settlement of another kind stays as it is, also one that has
// nothing but a cost worked out here.
func namingTheRoute(settlement *trustedrouter.SettleResult, authorization *trustedrouter.Authorization, selectedRoute *selectedRouteTracker) *trustedrouter.SettleResult {
	if settlement == nil || !settlement.ByTicket {
		return settlement
	}
	named := *settlement
	named.Model = selectedRoute.Model("", authorization)
	named.Provider = selectedRoute.Provider("", authorization)
	named.UsageType = authorization.UsageType
	return &named
}

// annotateSettlementOnlyUsage adds TrustedRouter's integer cost and billing
// mode to response shapes that do not pass through the chat metadata adapter
// (currently native Messages and embeddings). Batch aggregation can then use
// one response-level accounting contract for every supported API shape.
func annotateSettlementOnlyUsage(
	body []byte,
	settlement *trustedrouter.SettleResult,
	authorization *trustedrouter.Authorization,
	billedUsage ...trustedrouter.Usage,
) ([]byte, error) {
	return annotateMessagesUsage(body, settlement, authorization, nil, cacheRequest{}, billedUsage...)
}

// annotateMessagesUsage is annotateSettlementOnlyUsage for a native Messages
// reply, which gains usage.cache in the same JSON pass.
func annotateMessagesUsage(
	body []byte,
	settlement *trustedrouter.SettleResult,
	authorization *trustedrouter.Authorization,
	reported *adapter.StreamUsage,
	cache cacheRequest,
	billedUsage ...trustedrouter.Usage,
) ([]byte, error) {
	if settlement == nil || len(body) == 0 {
		return body, nil
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	usage, _ := payload["usage"].(map[string]any)
	if usage == nil {
		usage = map[string]any{}
		payload["usage"] = usage
	}
	annotateUsageCost(usage, settlement)
	if len(billedUsage) > 0 {
		annotateEstimatedTokenUsage(usage, billedUsage[0])
	}
	annotateCache(usage, reported, authorization, cache, false)
	providerUsage, _ := usage["provider_usage"].(map[string]any)
	if providerUsage == nil {
		providerUsage = map[string]any{}
	}
	// Do not preserve upstream-supplied or legacy gateway location claims.
	delete(providerUsage, "region")
	delete(providerUsage, "gateway_region")
	if settlement.UsageType != "" {
		providerUsage["usage_type"] = settlement.UsageType
	}
	selectedModel := settlement.Model
	selectedProvider := settlement.Provider
	if hidesUpstreamIdentity(authorization) {
		selectedModel = hiddenRouteModel(authorization)
		selectedProvider = "trustedrouter"
	}
	if selectedModel != "" {
		providerUsage["selected_model"] = selectedModel
	}
	if selectedProvider != "" {
		providerUsage["selected_provider"] = selectedProvider
	}
	if region := publicGatewayRegion(authorization); region != "" {
		providerUsage["gateway_region"] = region
	}
	providerUsage["contains_prompt_or_completion"] = false
	usage["provider_usage"] = providerUsage
	return json.Marshal(payload)
}

func annotateBatchSettlementOnlyUsage(
	ctx context.Context,
	body []byte,
	settlement *trustedrouter.SettleResult,
	authorization *trustedrouter.Authorization,
) ([]byte, error) {
	if !isBatchExecutionContext(ctx) {
		return body, nil
	}
	return annotateSettlementOnlyUsage(body, settlement, authorization)
}

func publicGatewayRegion(authorization *trustedrouter.Authorization) string {
	if authorization == nil || hidesUpstreamIdentity(authorization) {
		return ""
	}
	return authorization.GatewayRegion
}

func openRouterRoutingMetadata(
	authorization *trustedrouter.Authorization,
	selectedRoute *selectedRouteTracker,
) map[string]any {
	requested := ""
	region := publicGatewayRegion(authorization)
	usageType := ""
	// A hidden route names only hiddenRouteModel: never the backing model,
	// even when the authorization carries no public name at all.
	hidden := hidesUpstreamIdentity(authorization)
	if authorization != nil {
		requested = authorization.RequestedModel
		if requested == "" {
			requested = authorization.Model
		}
		usageType = authorization.UsageType
	}
	selectedModel := ""
	selectedProvider := ""
	selectedEndpoint := ""
	if selectedRoute != nil {
		selectedModel = selectedRoute.Model("", authorization)
		selectedProvider = selectedRoute.Provider("", authorization)
		selectedEndpoint = selectedRoute.Endpoint("", authorization)
	}
	if authorization != nil {
		if selectedModel == "" {
			selectedModel = authorization.Model
		}
		if selectedProvider == "" {
			selectedProvider = authorization.Provider
		}
		if selectedEndpoint == "" {
			selectedEndpoint = authorization.EndpointID
		}
	}
	selectedModelInternal := selectedModel
	selectedProviderInternal := selectedProvider
	selectedEndpointInternal := selectedEndpoint
	privateModelID := ""
	if hidden {
		privateModelID = hiddenRouteModel(authorization)
		requested = privateModelID
		selectedModel = privateModelID
		selectedProvider = "trustedrouter"
		selectedEndpoint = ""
	}
	attempt := 0
	fallbacks := 0
	if selectedRoute != nil {
		attempt = selectedRoute.AttemptCount()
		fallbacks = selectedRoute.FallbackCount()
	}
	if attempt == 0 && authorization != nil {
		attempt = 1
	}
	strategy := "direct"
	if fallbacks > 0 {
		strategy = "fallback"
	} else if strings.HasPrefix(requested, "trustedrouter/") {
		strategy = "alias"
	}
	attempted := selectedRoute.AttemptedRoutes()
	available := make([]map[string]any, 0, len(attempted))
	for _, route := range attempted {
		model := route.model
		provider := route.provider
		selected := route.endpoint != "" && route.endpoint == selectedEndpointInternal
		if route.endpoint == "" {
			selected = route.model == selectedModelInternal && route.provider == selectedProviderInternal
		}
		if hidden {
			model = privateModelID
			provider = "trustedrouter"
		}
		available = append(available, map[string]any{
			"provider": provider,
			"model":    model,
			"selected": selected,
		})
	}
	if len(available) == 0 && selectedModel != "" {
		available = append(available, map[string]any{
			"provider": selectedProvider,
			"model":    selectedModel,
			"selected": true,
		})
	}
	metadata := map[string]any{
		"requested": requested,
		"strategy":  strategy,
		"summary": fmt.Sprintf(
			"available=%d, selected=%s",
			len(available),
			selectedProvider,
		),
		"attempt": attempt,
		"endpoints": map[string]any{
			"total":     len(available),
			"available": available,
		},
	}
	if !hidden {
		if region != "" {
			metadata["gateway_region"] = region
		}
		metadata["is_byok"] = strings.EqualFold(usageType, "BYOK")
	}
	return metadata
}

func applyUsageProviderSummary(usage map[string]any, providerUsage map[string]any) {
	if len(usage) == 0 || len(providerUsage) == 0 {
		return
	}
	for _, key := range []string{
		"orchestration",
		"subcall_count",
		"panel_count",
		"advisor_call_count",
		"subagent_call_count",
		"total_cost_microdollars",
	} {
		if value, ok := providerUsage[key]; ok && !providerUsageEmpty(value) {
			usage[key] = value
		}
	}
}

func routeCandidateCount(authorization *trustedrouter.Authorization, invokeOptions []llm.InvokeOptions) int {
	if len(invokeOptions) > 0 {
		return len(invokeOptions)
	}
	if authorization != nil && len(authorization.RouteCandidates) > 0 {
		return len(authorization.RouteCandidates)
	}
	if authorization != nil {
		return 1
	}
	return 0
}

func tokenCountFromUsage(usage map[string]any, keys ...string) int {
	for _, key := range keys {
		if value, ok := usage[key]; ok {
			if n := providerUsageInt(value); n > 0 {
				return n
			}
		}
	}
	return 0
}

type decideRoutingMetadata struct {
	Served         llm.InvokeOptions
	CandidateCount int
	AttemptCount   int
	FallbackCount  *int
}

func decideTrustedRouterRouting(authorization *trustedrouter.Authorization, settlement *trustedrouter.SettleResult, routing decideRoutingMetadata) map[string]any {
	selectedModel := routing.Served.Model
	selectedProvider := routing.Served.Provider
	selectedEndpoint := routing.Served.EndpointID
	if settlement != nil {
		if settlement.Model != "" {
			selectedModel = settlement.Model
		}
		if settlement.Provider != "" {
			selectedProvider = settlement.Provider
		}
	}
	// A native decision may wrap an upstream chat model, so missing provider
	// metadata alone does not establish that TrustedRouter served it itself.
	if hidesUpstreamIdentity(authorization) {
		selectedModel = hiddenRouteModel(authorization)
		selectedProvider = "trustedrouter"
		selectedEndpoint = ""
	}
	routeUsage := map[string]any{
		"selected_model":    selectedModel,
		"selected_provider": selectedProvider,
		"selected_endpoint": selectedEndpoint,
	}
	// Zero attempts/candidates here mean unknown; a known zero fallbacks is
	// meaningful and is retained, as on chat responses.
	if routing.CandidateCount > 0 {
		routeUsage["fallback_candidate_count"] = routing.CandidateCount
	}
	if routing.AttemptCount > 0 {
		routeUsage["upstream_attempt_count"] = routing.AttemptCount
	}
	if routing.FallbackCount != nil {
		routeUsage["fallback_attempt_count"] = *routing.FallbackCount
	}
	return mergeTrustedRouterRouting(nil, pruneEmptyProviderUsage(routeUsage))
}

func mergeTrustedRouterRouting(existing any, routeUsage map[string]any) map[string]any {
	out, _ := existing.(map[string]any)
	if out == nil {
		out = map[string]any{}
	}
	out["routing"] = pruneEmptyProviderUsage(map[string]any{
		"selected_model":           routeUsage["selected_model"],
		"selected_provider":        routeUsage["selected_provider"],
		"selected_endpoint":        routeUsage["selected_endpoint"],
		"fallback_candidate_count": routeUsage["fallback_candidate_count"],
		"upstream_attempt_count":   routeUsage["upstream_attempt_count"],
		"fallback_attempt_count":   routeUsage["fallback_attempt_count"],
	})
	return out
}
