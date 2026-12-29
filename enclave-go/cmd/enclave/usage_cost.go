package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/billingv1"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// reportedSettlement fills only reporting metadata. The original settlement
// and the usage sent to billing are never changed. CandidateCostReporting is
// an affirmative control-plane assertion that settlement uses these prices
// without further adjustments. Eligible requests bill the authorization-time
// snapshot; older control planes omit this promise.
func reportedSettlement(settlement *trustedrouter.SettleResult, auth *trustedrouter.Authorization, usage trustedrouter.Usage, settleErr error) *trustedrouter.SettleResult {
	if settlement.HasCost() {
		local := candidateSettlement(nil, auth, usage, nil)
		if local.HasCost() && local.CostMicrodollars != settlement.CostMicrodollars {
			logUsageCostMismatch(auth, usage, local.CostMicrodollars, settlement.CostMicrodollars)
		}
		return settlement
	}
	return candidateSettlement(settlement, auth, usage, settleErr)
}

func candidateSettlement(settlement *trustedrouter.SettleResult, auth *trustedrouter.Authorization, usage trustedrouter.Usage, settleErr error) *trustedrouter.SettleResult {
	var rejected *trustedrouter.ControlPlaneError
	if errors.As(settleErr, &rejected) && rejected.StatusCode >= 400 && rejected.StatusCode < 500 && rejected.StatusCode != 408 && rejected.StatusCode != 429 {
		return settlement
	}
	if auth == nil || !auth.StageD.Eligible || !auth.CandidateCostReporting {
		return settlement
	}
	// An earlier attempt of a sealed item may have been charged under the same
	// authorization, for another usage than this attempt's.
	if auth.SealedItemAgain() {
		return settlement
	}
	// A durable intent freezes its own usage as well as its price. A retry's
	// final usage can differ from the preserved intent, so a missing intent
	// price cannot be reconstructed from this attempt even at immutable rates.
	if settlement != nil && settlement.Disposition == trustedrouter.DispositionIntentDurable {
		return settlement
	}
	// A terminal/refunded/reaped authorization can be charged on a different
	// usage snapshot. A missing cost in that response cannot be reconstructed.
	if settlement != nil && (settlement.AlreadySettled || settlement.Settled ||
		(settlement.Disposition != "" && settlement.Disposition != trustedrouter.DispositionIntentDurable) ||
		(settlement.FinalizationOutcome != "" && settlement.FinalizationOutcome != "pending")) {
		return settlement
	}
	if usage.FinishReason == "heartbeat_lost" || usage.AdditionalCostMicrodollars != 0 {
		return settlement
	}
	switch usage.RouteType {
	case "chat.completions", "responses", "messages":
	default:
		return settlement
	}
	if usage.ServiceTier != "" && types.OpenAIUltrafastEndpoint(usage.SelectedEndpoint) {
		// OpenAI served it at another tier: the charge is the plain model's
		// price, which the frozen candidate does not hold.
		return settlement
	}
	// Use the endpoint that actually served, including authorized fallbacks.
	// Never guess the first candidate when the selected endpoint is missing.
	if usage.SelectedEndpoint == "" {
		return settlement
	}
	provider, model, usageType := "", "", ""
	if usage.SelectedEndpoint == auth.EndpointID {
		provider, model, usageType = auth.Provider, auth.Model, auth.UsageType
	}
	for _, candidate := range auth.RouteCandidates {
		if candidate.EndpointID == usage.SelectedEndpoint {
			provider, model, usageType = candidate.Provider, candidate.Model, candidate.UsageType
			break
		}
	}
	if provider == "" || model != usage.SelectedModel || !strings.EqualFold(usageType, "Credits") {
		return settlement
	}
	// An absent candidate has no supported version/rounding and is rejected
	// by CostMicrodollars along with other unusable prices.
	price, _ := auth.CandidatePrice(usage.SelectedEndpoint)
	input := usage.InputTokens
	if input < 0 {
		return settlement
	}
	// Match normalized_prompt_accounting: a prompt count in Anthropic's own
	// format is exclusive of cache reads/writes, also where another provider
	// sells the model. Other counts include the cache.
	if billingv1.PromptConvention(provider, model) != "excludes_cache" {
		input -= min(input, usage.CacheReadInputTokens)
		input -= min(input, usage.CacheCreationInputTokens)
	}
	tierInput := 0
	if provider == "sakana" && model == "sakana-ai/fugu-ultra-v1.1" {
		tierInput = usage.PriceTierInputTokens
	}
	cost, ok := price.CostMicrodollars(input, usage.OutputTokens, usage.CacheReadInputTokens, usage.CacheCreationInputTokens, usage.CacheCreation1hInputTokens, tierInput)
	if !ok {
		return settlement
	}
	// A heartbeat that was refused as over the limit leaves usage that nobody
	// accepted. What such a stream costs is only known once it is settled, and so
	// is what one costs whose limit only the heartbeats' answers told.
	if usage.FinishReason == "cap_reached" && (auth.CapMicro <= 0 || int64(cost) > auth.CapMicro) {
		return settlement
	}
	reported := trustedrouter.SettleResult{}
	if settlement != nil {
		reported = *settlement
	}
	reported.CostMicrodollars = cost
	reported.CostMicrodollarsKnown = true
	return &reported
}

func annotateUsageCost(usage map[string]any, settlement *trustedrouter.SettleResult) {
	// Native Messages relays provider usage. Its optional price fields are not
	// evidence of the customer's TrustedRouter charge.
	delete(usage, "cost_microdollars")
	delete(usage, "total_cost_microdollars")
	if usage == nil || !settlement.HasCost() {
		return
	}
	usage["cost_microdollars"] = settlement.CostMicrodollars
	usage["total_cost_microdollars"] = settlement.CostMicrodollars
}

func annotateStreamUsageCost(usage map[string]any, settlement *trustedrouter.SettleResult) {
	annotateUsageCost(usage, settlement)
	if usage == nil {
		return
	}
	// A price derived from the frozen tariff is not a durable ledger result.
	// Missing cost is explicitly unknown, never an implied zero charge.
	usage["cost_status"] = "unknown"
	if !settlement.HasCost() {
		return
	}
	usage["cost_status"] = "estimated"
	if settlement.Disposition == trustedrouter.DispositionIntentDurable {
		usage["cost_status"] = "pending"
	} else if settlement.Settled || settlement.AlreadySettled || settlement.Disposition == trustedrouter.DispositionFinalized || settlement.Disposition == trustedrouter.DispositionReapedSnapshot || settlement.Disposition == trustedrouter.DispositionAlreadyFinalized {
		usage["cost_status"] = "final"
	}
}

// Copy only the reported scalar into the retry job; never retain pricing or secrets.
func costForRetry(reported *trustedrouter.SettleResult) *int {
	if !reported.HasCost() {
		return nil
	}
	cost := reported.CostMicrodollars
	return &cost
}

func logUsageCostMismatch(auth *trustedrouter.Authorization, usage trustedrouter.Usage, reported, settled int) {
	fmt.Fprintf(os.Stderr, "enclave.usage_cost_mismatch level=error authorization_id=%q endpoint_id=%q local_cost_microdollars=%d settled_cost_microdollars=%d\n", authorizationID(auth), usage.SelectedEndpoint, reported, settled)
}
