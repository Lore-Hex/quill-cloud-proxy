package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const trustedRouterSynthModel = "trustedrouter/synth"
const trustedRouterSynthCodeModel = "trustedrouter/synth-code"
const trustedRouterIrisModel = "trustedrouter/iris"
const trustedRouterPrometheusModel = "trustedrouter/prometheus"
const trustedRouterZeusModel = "trustedrouter/zeus"
const trustedRouterIris10Model = "trustedrouter/iris-1.0"
const trustedRouterIris20Model = "trustedrouter/iris-2.0"
const trustedRouterIris30Model = "trustedrouter/iris-3.0"
const trustedRouterPrometheus10Model = "trustedrouter/prometheus-1.0"
const trustedRouterPrometheus101MModel = "trustedrouter/prometheus-1.0-1m"
const trustedRouterPrometheus20Model = "trustedrouter/prometheus-2.0"
const trustedRouterPrometheus30Model = "trustedrouter/prometheus-3.0"
const trustedRouterPrometheus40Model = "trustedrouter/prometheus-4.0"
const trustedRouterZeus10Model = "trustedrouter/zeus-1.0"
const trustedRouterZeus10MiniModel = "trustedrouter/zeus-1.0-mini"
const trustedRouterZeus20Model = "trustedrouter/zeus-2.0"
const trustedRouterZeus30Model = "trustedrouter/zeus-3.0"
const trustedRouterIrisCodeModel = "trustedrouter/iris-code"
const trustedRouterPrometheusCodeModel = "trustedrouter/prometheus-code"
const trustedRouterZeusCodeModel = "trustedrouter/zeus-code"
const trustedRouterIrisCode10Model = "trustedrouter/iris-code-1.0"
const trustedRouterPrometheusCode10Model = "trustedrouter/prometheus-code-1.0"
const trustedRouterZeusCode10Model = "trustedrouter/zeus-code-1.0"
const trustedRouterOpenPatcherS1Model = "trustedrouter/openpatcher-s1"
const trustedRouterOpenPatcherS2Model = "trustedrouter/openpatcher-s2"
const trustedRouterOpenPatcherS3Model = "trustedrouter/openpatcher-s3"
const trustedRouterLiberty10Model = "trustedrouter/liberty-1.0"
const trustedRouterLiberty101MModel = "trustedrouter/liberty-1.0-1m"
const trustedRouterLiberty40Model = "trustedrouter/liberty-4.0"
const trustedRouterLiberty41Model = "trustedrouter/liberty-4.1"
const trustedRouterFusionModel = "trustedrouter/fusion"
const trustedRouterFusionCodeModel = "trustedrouter/fusion-code"
const trustedRouterSelectorModel = "trustedrouter/selector"
const trustedRouterMapReduceModel = "trustedrouter/mapreduce"
const trustedRouterSynthTool = "trustedrouter:synth"
const trustedRouterFusionTool = "trustedrouter:fusion"
const trustedRouterSelectorTool = "trustedrouter:selector"
const trustedRouterMapReduceTool = "trustedrouter:mapreduce"
const fusionModeSynth = "synth"
const fusionModeSelector = "selector"
const fusionModeMapReduce = "mapreduce"
const defaultFusionSelectionStrategy = "synthesize_non_refusals"
const fusionSelectorSelectionStrategy = "selector"
const maxMapReduceParts = 8
const defaultMapReduceParts = 4
const maxFusionSynthesisPromptBytes = 4000
const maxFusionPanelPromptBytes = 4000

// fusionPanelReasoningTokens raises each default inner output reservation from
// 2,048 to 32,768 tokens (16x), priced per member, independently of the caller
// limit on the final answer. Every inner request sends this explicit bound.
const fusionPanelReasoningTokens = 32768
const fusionPanelThinkingTokenBudget = 1000
const fusionFinalThinkingTokenBudget = 2000
const fusionPanelRescueMaxTokens = 800
const fusionFinalRescueMaxTokens = 1600
const fusionSynthCodeMetadataKey = "trustedrouter_synth_code"
const deepSeekV4Pro0423Model = "deepseek/deepseek-v4-pro-0423"
const deepSeekV4Pro0813Model = "deepseek/deepseek-v4-pro-0813"
const deepSeekV41FlashModel = "deepseek/deepseek-v4.1-flash"
const mimo26ProModel = "xiaomi/mimo-v2.6-pro"

var errFusionOverthinkingBudget = errors.New("trustedrouter/synth thinking budget exceeded")

const fusionOverthinkingRescueInstruction = `You have spent enough reasoning tokens. Stop deliberating.
Produce the next best concrete agentic step now.
If a tool call is appropriate, emit the tool call.
If no tool call is needed, emit the next concise implementation step or final answer.
Do not restart analysis.`

// fusion uses the general Kimi in its panel and the code-tuned Kimi for its
// default judge. trustedrouter/fusion-code is kept as an alias that also swaps
// any general Kimi panel model for the code-tuned Kimi (see applyFusionCodeSwap).
// Both judge/final paths fall back to minimax/minimax-m3.
const (
	fusionGeneralKimi = "moonshotai/kimi-k2.6"
	fusionCodeKimi    = "moonshotai/kimi-k2.7-code"
	fusionKimiK3      = "moonshotai/kimi-k3"
	fusionKimiK31Pro  = "moonshotai/kimi-k3.1-pro"
)

// Released orchestration presets are immutable. Add a new version and move
// only the rolling alias; never rewrite a released graph in place. In
// particular, OpenPatcher G1/G2 and all 0423-backed presets below stay frozen.
var fusionDefaultJudgeModels = []string{
	deepSeekV4Pro0813Model,
	fusionKimiK3,
	"minimax/minimax-m3",
}

var fusionDefaultFinalModels = []string{
	deepSeekV4Pro0813Model,
	"z-ai/glm-5.2",
	"minimax/minimax-m3",
}

var fusionQualityPanel = []string{
	"minimax/minimax-m3",
	fusionGeneralKimi,
	"z-ai/glm-5.2",
	"google/gemma-4-31b-it",
	deepSeekV4Pro0813Model,
}

var fusionPrometheus10Panel = []string{
	"minimax/minimax-m3",
	fusionGeneralKimi,
	"z-ai/glm-5.2",
	"google/gemma-4-31b-it",
	deepSeekV4Pro0423Model,
}

// Prometheus 1.0 1M is the one exception to the freeze above: every stage
// serves a 1M window (Joseph, 2026-10-01). A panel member whose window falls
// below 1M is removed, as the control plane's SYNTH_QUALITY_1M_MODEL_ORDER
// removes it. Its judges and finals are 1M models too: Prometheus 1.0's, with
// Kimi K3 in place of Kimi K2.7 Code (262,144), because the judge and the
// final stage both read the whole request. MiniMax M3 serves 1,000,000 by
// MiniMax's own model feed.
var fusionQuality1MPanel = []string{
	"minimax/minimax-m3",
	"xiaomi/mimo-v2.5-pro",
	"z-ai/glm-5.2",
	deepSeekV4Pro0423Model,
}

var fusionQuality1MJudgeModels = []string{fusionKimiK3, "minimax/minimax-m3"}

var fusionQuality1MFinalModels = []string{"z-ai/glm-5.2", "minimax/minimax-m3"}

var fusionPrometheus20Panel = []string{
	"minimax/minimax-m3",
	fusionKimiK3,
	"z-ai/glm-5.2",
	deepSeekV4Pro0423Model,
	"xiaomi/mimo-v2.5-pro",
}

var fusionPrometheus30Panel = []string{
	"minimax/minimax-m3",
	fusionKimiK3,
	"z-ai/glm-5.2",
	deepSeekV4Pro0813Model,
	"xiaomi/mimo-v2.5-pro",
}

// Prometheus 4.0 moved from Kimi K3 to Kimi K3.1 Pro in every stage (Joseph,
// 2026-11-05), an exception to the freeze above. Zeus 3.0 keeps Kimi K3.
var fusionPrometheus40Panel = []string{
	mimo26ProModel,
	"z-ai/glm-5.3",
	fusionKimiK31Pro,
	deepSeekV41FlashModel,
	"minimax/minimax-m3",
	"qwen/qwen3.8-2.4t-a95b",
}

var fusionZeus30Panel = []string{
	"openai/gpt-6-astra",
	"anthropic/claude-fable-5.1",
	"google/gemini-3.8-flash",
	mimo26ProModel,
	"z-ai/glm-5.3",
	fusionKimiK3,
	deepSeekV41FlashModel,
}

var fusionSeptember26FinalModels = []string{
	mimo26ProModel,
	fusionKimiK3,
	"z-ai/glm-5.3",
	deepSeekV41FlashModel,
}

var fusionSeptember26JudgeModels = []string{
	mimo26ProModel,
	deepSeekV41FlashModel,
	"z-ai/glm-5.3",
	fusionKimiK3,
}

var fusionPrometheus40FinalModels = []string{
	mimo26ProModel,
	fusionKimiK31Pro,
	"z-ai/glm-5.3",
	deepSeekV41FlashModel,
}

var fusionPrometheus40JudgeModels = []string{
	mimo26ProModel,
	deepSeekV41FlashModel,
	"z-ai/glm-5.3",
	fusionKimiK31Pro,
}

var fusionBudgetPanel = []string{
	"minimax/minimax-m3",
	fusionGeneralKimi,
	deepSeekV4Pro0813Model,
}

var fusionIris10Panel = []string{
	"minimax/minimax-m3",
	fusionGeneralKimi,
	deepSeekV4Pro0423Model,
}

var fusionIris20Panel = []string{
	"minimax/minimax-m3",
	fusionKimiK3,
	deepSeekV4Pro0423Model,
}

var fusionIris30Panel = []string{
	"minimax/minimax-m3",
	fusionKimiK3,
	deepSeekV4Pro0813Model,
}

var fusionFrontierPanel = []string{
	"anthropic/claude-opus-4.8",
	"openai/gpt-5.5",
	"google/gemini-3.1-pro-preview",
	"google/gemini-3.5-flash",
	"minimax/minimax-m3",
	"z-ai/glm-5.2",
	"xiaomi/mimo-v2.5-pro",
	deepSeekV4Pro0813Model,
}

var fusionFrontier10Panel = []string{
	"anthropic/claude-opus-4.8",
	"openai/gpt-5.5",
	"google/gemini-3.1-pro-preview",
	"google/gemini-3.5-flash",
	"minimax/minimax-m3",
	"z-ai/glm-5.2",
	"xiaomi/mimo-v2.5-pro",
	deepSeekV4Pro0423Model,
}

var fusionFrontierMiniPanel = []string{
	"google/gemini-3.1-pro-preview",
	"google/gemini-3.5-flash",
	"minimax/minimax-m3",
	"z-ai/glm-5.2",
	"xiaomi/mimo-v2.5-pro",
	deepSeekV4Pro0423Model,
}

var fusionOpenPatcherS1Panel = []string{
	fusionCodeKimi,
	"z-ai/glm-5.2",
}

var fusionOpenPatcherS2Panel = []string{
	fusionKimiK3,
	"z-ai/glm-5.2",
}

var fusionOpenPatcherS3Panel = []string{
	"z-ai/glm-5.2",
	deepSeekV4Pro0813Model,
}

var fusionLiberty10Panel = []string{
	"thinkingmachines/inkling",
	"nvidia/nemotron-3-ultra-550b-a55b",
	"google/gemma-4-31b-it",
}

var fusionLiberty101MPanel = []string{
	"thinkingmachines/inkling-1m",
	"nvidia/nemotron-3-ultra-550b-a55b",
}

// Liberty 4.0: American models on US-headquartered routes. The panel
// answers in parallel and Muse Spark Open fuses whatever returned; if it
// fails, Beam, then Nemotron take over as fuser. Nemotron 3 Ultra replaced
// Nemotron 3.5 Super on 2026-11-07 (it scored higher on DRACO); its routes
// serve 256K, so it sits out requests too long for that window while Muse
// Spark and Beam serve 1M.
var fusionLiberty40Panel = []string{
	fusionNemotron3Ultra,
	"reflection/beam-1.0",
	"meta-models/muse-spark-open",
}

var fusionLiberty40Fusers = []string{
	"meta-models/muse-spark-open",
	"reflection/beam-1.0",
	fusionNemotron3Ultra,
}

// Liberty 4.1 is Liberty 4.0 with Thinking Machines' Inkling 2 Small (its
// weights went public under Apache-2.0 on 2026-11-12) as a fourth panel
// member and as the first fuser: Inkling 2 Small fuses, then Muse Spark,
// Beam and Nemotron take over in Liberty 4.0's order, with the same
// failover. As in Liberty 4.0, where Muse Spark both answers and fuses, a
// model may sit on the panel and in the fuser list. Inkling 2 Small runs on
// Cloudflare Workers AI's US 1M route, so it serves Liberty's full window
// and is never dropped for length.
var fusionLiberty41Panel = []string{
	fusionNemotron3Ultra,
	"reflection/beam-1.0",
	"meta-models/muse-spark-open",
	fusionInkling2Small,
}

var fusionLiberty41Fusers = []string{
	fusionInkling2Small,
	"meta-models/muse-spark-open",
	"reflection/beam-1.0",
	fusionNemotron3Ultra,
}

const fusionInkling2Small = "thinkingmachines/inkling-2-small"

const fusionNemotron3Ultra = "nvidia/nemotron-3-ultra-550b-a55b"

// fusionShortWindowMembers are built-in panel members and fusers whose window
// is below their long-context combo's. Such a model is dropped from a request
// that would not fit, instead of failing upstream after the panel has been
// reserved.
var fusionShortWindowMembers = map[string]int{
	fusionNemotron3Ultra: 262_144,
}

// fusionWithoutOverlongMembers drops short-window models when a request's
// estimated input plus output tokens, and a safety margin, would exceed the
// model's window. It never empties the list and never mutates its input.
func fusionWithoutOverlongMembers(models []string, requestTokens int) []string {
	kept := models[:0:0]
	for _, model := range models {
		if limit, short := fusionShortWindowMembers[model]; short && requestTokens+8_000 > limit {
			continue
		}
		kept = append(kept, model)
	}
	if len(kept) == 0 {
		return models
	}
	return kept
}

// fusionBuiltInsThatFit applies fusionWithoutOverlongMembers to a long-context
// combo's built-in panel and fuser lists; a caller's explicit lists, and every
// other model, are left alone. Each stage is sized on what it is sent and may
// write: the panel reads the conversation and its tools; the judge also reads
// every panel answer; the final also reads the judge's analysis and writes up
// to the caller's max_tokens. Panel and judge outputs are bounded by the
// configured inner budget (fusionInnerMaxTokens).
func fusionBuiltInsThatFit(req *types.OpenAIChatRequest, config fusionConfig, builtInPanel bool, panel, finals, judges []string) ([]string, []string, []string) {
	if !isLongContextCombo(req.Model) {
		return panel, finals, judges
	}
	prompt := advisorEstimatedMessageTokens(req.Messages)
	if len(req.Tools) > 0 {
		if encoded, err := json.Marshal(req.Tools); err == nil {
			prompt += len(encoded) / 4
		}
	}
	inner := *fusionInnerMaxTokens(config.MaxCompletionTokens)
	finalOut := fusionPanelReasoningTokens
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		finalOut = *req.MaxTokens
	}
	if builtInPanel {
		panel = fusionWithoutOverlongMembers(panel, prompt+inner)
	}
	judgeTokens := prompt + len(panel)*inner + inner
	if len(config.JudgeModels) == 0 && config.JudgeModel == "" {
		judges = fusionWithoutOverlongMembers(judges, judgeTokens)
	}
	if len(config.FinalModels) == 0 && config.JudgeModel == "" {
		finals = fusionWithoutOverlongMembers(finals, judgeTokens+finalOut)
	}
	return panel, finals, judges
}

// applyFusionCodeSwap rewrites the single model trustedrouter/fusion-code
// differs on — the general Kimi -> the code-tuned Kimi — leaving everything else
// untouched. This is the only difference between fusion and fusion-code.
func applyFusionCodeSwap(models []string) []string {
	out := make([]string, len(models))
	for i, m := range models {
		if m == fusionGeneralKimi {
			out[i] = fusionCodeKimi
		} else {
			out[i] = m
		}
	}
	return out
}

var fusionModelAliases = map[string]string{
	"~anthropic/claude-opus-latest":   "anthropic/claude-opus-4.8",
	"~anthropic/claude-latest":        "anthropic/claude-opus-4.8",
	"~anthropic/claude-sonnet-latest": "anthropic/claude-sonnet-5",
	"~anthropic/claude-haiku-latest":  "anthropic/claude-haiku-4.5",
	"~openai/gpt-latest":              "openai/gpt-5.5",
	"~google/gemini-pro-latest":       "google/gemini-3.1-pro-preview",
	"~google/gemini-flash-latest":     "google/gemini-3-flash-preview",
	"~moonshotai/kimi-latest":         fusionKimiK3,
	"~kimi/latest":                    fusionKimiK3,
	"~zai/glm-latest":                 "z-ai/glm-5.2",
}

func isFusionModel(model string) bool {
	switch strings.ToLower(strings.TrimSpace(model)) {
	case trustedRouterSynthModel,
		trustedRouterSynthCodeModel,
		trustedRouterIrisModel,
		trustedRouterPrometheusModel,
		trustedRouterZeusModel,
		trustedRouterIris10Model,
		trustedRouterIris20Model,
		trustedRouterIris30Model,
		trustedRouterPrometheus10Model,
		trustedRouterPrometheus101MModel,
		trustedRouterPrometheus20Model,
		trustedRouterPrometheus30Model,
		trustedRouterPrometheus40Model,
		trustedRouterZeus10Model,
		trustedRouterZeus10MiniModel,
		trustedRouterZeus20Model,
		trustedRouterZeus30Model,
		trustedRouterIrisCodeModel,
		trustedRouterPrometheusCodeModel,
		trustedRouterZeusCodeModel,
		trustedRouterIrisCode10Model,
		trustedRouterPrometheusCode10Model,
		trustedRouterZeusCode10Model,
		trustedRouterOpenPatcherS1Model,
		trustedRouterOpenPatcherS2Model,
		trustedRouterOpenPatcherS3Model,
		trustedRouterLiberty10Model,
		trustedRouterLiberty101MModel,
		trustedRouterLiberty40Model,
		trustedRouterLiberty41Model,
		trustedRouterFusionModel,
		trustedRouterFusionCodeModel,
		trustedRouterSelectorModel,
		trustedRouterMapReduceModel:
		return true
	default:
		return false
	}
}

func isFusionCodeModel(model string) bool {
	switch strings.ToLower(strings.TrimSpace(model)) {
	case trustedRouterSynthCodeModel,
		trustedRouterIrisCodeModel,
		trustedRouterPrometheusCodeModel,
		trustedRouterZeusCodeModel,
		trustedRouterIrisCode10Model,
		trustedRouterPrometheusCode10Model,
		trustedRouterZeusCode10Model,
		trustedRouterFusionCodeModel:
		return true
	default:
		return false
	}
}

func fusionPresetPanelForModel(model string) (string, []string, bool) {
	switch strings.ToLower(strings.TrimSpace(model)) {
	case trustedRouterIrisModel,
		trustedRouterIris30Model:
		return "budget-3.0", append([]string(nil), fusionIris30Panel...), true
	case trustedRouterIris20Model:
		return "budget-2.0", append([]string(nil), fusionIris20Panel...), true
	case trustedRouterIris10Model,
		trustedRouterIrisCode10Model:
		return "budget-1.0", append([]string(nil), fusionIris10Panel...), true
	case trustedRouterIrisCodeModel:
		return "budget", append([]string(nil), fusionBudgetPanel...), true
	case trustedRouterSynthModel,
		trustedRouterSynthCodeModel,
		trustedRouterSelectorModel:
		return "", nil, false
	case trustedRouterFusionModel,
		trustedRouterFusionCodeModel:
		return "quality", append([]string(nil), fusionQualityPanel...), true
	case trustedRouterPrometheus10Model,
		trustedRouterPrometheusCode10Model:
		return "quality-1.0", append([]string(nil), fusionPrometheus10Panel...), true
	case trustedRouterPrometheusCodeModel:
		return "quality", append([]string(nil), fusionQualityPanel...), true
	case trustedRouterPrometheus101MModel:
		return "quality-1m", append([]string(nil), fusionQuality1MPanel...), true
	case trustedRouterPrometheusModel, trustedRouterPrometheus40Model:
		return "quality-4.0", append([]string(nil), fusionPrometheus40Panel...), true
	case trustedRouterPrometheus30Model:
		return "quality-3.0", append([]string(nil), fusionPrometheus30Panel...), true
	case trustedRouterPrometheus20Model:
		return "quality-2.0", append([]string(nil), fusionPrometheus20Panel...), true
	case trustedRouterZeusModel, trustedRouterZeus30Model:
		return "frontier-3.0", append([]string(nil), fusionZeus30Panel...), true
	case trustedRouterZeus20Model,
		trustedRouterZeusCodeModel:
		return "frontier-2.0", append([]string(nil), fusionFrontierPanel...), true
	case trustedRouterZeus10Model,
		trustedRouterZeusCode10Model:
		return "frontier-1.0", append([]string(nil), fusionFrontier10Panel...), true
	case trustedRouterZeus10MiniModel:
		return "frontier-mini", append([]string(nil), fusionFrontierMiniPanel...), true
	case trustedRouterOpenPatcherS1Model:
		return "openpatcher-s1", append([]string(nil), fusionOpenPatcherS1Panel...), true
	case trustedRouterOpenPatcherS2Model:
		return "openpatcher-s2", append([]string(nil), fusionOpenPatcherS2Panel...), true
	case trustedRouterOpenPatcherS3Model:
		return "openpatcher-s3", append([]string(nil), fusionOpenPatcherS3Panel...), true
	case trustedRouterLiberty10Model:
		return "liberty-1.0", append([]string(nil), fusionLiberty10Panel...), true
	case trustedRouterLiberty101MModel:
		return "liberty-1.0-1m", append([]string(nil), fusionLiberty101MPanel...), true
	case trustedRouterLiberty40Model:
		return "liberty-4.0", append([]string(nil), fusionLiberty40Panel...), true
	case trustedRouterLiberty41Model:
		return "liberty-4.1", append([]string(nil), fusionLiberty41Panel...), true
	default:
		return "", nil, false
	}
}

func fusionPresetFinalModelsForModel(model string) ([]string, bool) {
	switch strings.ToLower(strings.TrimSpace(model)) {
	case trustedRouterPrometheusModel, trustedRouterPrometheus40Model:
		return append([]string(nil), fusionPrometheus40FinalModels...), true
	case trustedRouterZeusModel, trustedRouterZeus30Model:
		return append([]string(nil), fusionSeptember26FinalModels...), true
	case trustedRouterPrometheus30Model:
		return []string{deepSeekV4Pro0813Model, fusionKimiK3, "z-ai/glm-5.2", "minimax/minimax-m3"}, true
	case trustedRouterPrometheus20Model:
		return []string{fusionKimiK3, "z-ai/glm-5.2", "minimax/minimax-m3"}, true
	case trustedRouterPrometheus10Model,
		trustedRouterPrometheusCode10Model:
		return []string{"z-ai/glm-5.2", "minimax/minimax-m3"}, true
	case trustedRouterPrometheus101MModel:
		return append([]string(nil), fusionQuality1MFinalModels...), true
	case trustedRouterIrisModel,
		trustedRouterIris30Model:
		return []string{deepSeekV4Pro0813Model, "z-ai/glm-5.2", "minimax/minimax-m3"}, true
	case trustedRouterIris10Model,
		trustedRouterIris20Model,
		trustedRouterIrisCode10Model:
		return []string{"z-ai/glm-5.2", "minimax/minimax-m3"}, true
	case trustedRouterZeus20Model:
		return []string{deepSeekV4Pro0813Model, "z-ai/glm-5.2", "minimax/minimax-m3"}, true
	case trustedRouterZeus10Model,
		trustedRouterZeus10MiniModel,
		trustedRouterZeusCode10Model:
		return []string{"z-ai/glm-5.2", "minimax/minimax-m3"}, true
	case trustedRouterOpenPatcherS1Model:
		return []string{"z-ai/glm-5.2"}, true
	case trustedRouterOpenPatcherS2Model:
		return []string{"z-ai/glm-5.2", fusionKimiK3, "minimax/minimax-m3"}, true
	case trustedRouterOpenPatcherS3Model:
		return []string{deepSeekV4Pro0813Model, "z-ai/glm-5.2", "minimax/minimax-m3"}, true
	case trustedRouterLiberty10Model:
		return []string{"nvidia/nemotron-3-ultra-550b-a55b"}, true
	case trustedRouterLiberty101MModel:
		return []string{"nvidia/nemotron-3-ultra-550b-a55b"}, true
	case trustedRouterLiberty40Model:
		return append([]string(nil), fusionLiberty40Fusers...), true
	case trustedRouterLiberty41Model:
		return append([]string(nil), fusionLiberty41Fusers...), true
	default:
		return nil, false
	}
}

func fusionPresetJudgeModelsForModel(model string) ([]string, bool) {
	switch strings.ToLower(strings.TrimSpace(model)) {
	case trustedRouterPrometheusModel, trustedRouterPrometheus40Model:
		return append([]string(nil), fusionPrometheus40JudgeModels...), true
	case trustedRouterZeusModel, trustedRouterZeus30Model:
		return append([]string(nil), fusionSeptember26JudgeModels...), true
	case trustedRouterPrometheus30Model:
		return []string{deepSeekV4Pro0813Model, "minimax/minimax-m3", fusionKimiK3}, true
	case trustedRouterPrometheus20Model:
		return []string{"minimax/minimax-m3", fusionKimiK3}, true
	case trustedRouterPrometheus10Model,
		trustedRouterPrometheusCode10Model:
		return []string{fusionCodeKimi, "minimax/minimax-m3"}, true
	case trustedRouterPrometheus101MModel:
		return append([]string(nil), fusionQuality1MJudgeModels...), true
	case trustedRouterIrisModel,
		trustedRouterIris30Model:
		return []string{deepSeekV4Pro0813Model, fusionKimiK3, "minimax/minimax-m3"}, true
	case trustedRouterIris20Model:
		return []string{fusionKimiK3, "minimax/minimax-m3"}, true
	case trustedRouterIris10Model,
		trustedRouterIrisCode10Model:
		return []string{fusionCodeKimi, "minimax/minimax-m3"}, true
	case trustedRouterZeus20Model:
		return []string{deepSeekV4Pro0813Model, "z-ai/glm-5.2", "minimax/minimax-m3"}, true
	case trustedRouterZeus10Model,
		trustedRouterZeus10MiniModel,
		trustedRouterZeusCode10Model:
		return []string{"z-ai/glm-5.2"}, true
	case trustedRouterOpenPatcherS1Model:
		return []string{fusionCodeKimi}, true
	case trustedRouterOpenPatcherS2Model:
		return []string{fusionKimiK3, "minimax/minimax-m3"}, true
	case trustedRouterOpenPatcherS3Model:
		return []string{deepSeekV4Pro0813Model, "minimax/minimax-m3", fusionKimiK3}, true
	case trustedRouterLiberty10Model:
		return []string{"nvidia/nemotron-3-ultra-550b-a55b"}, true
	case trustedRouterLiberty101MModel:
		return []string{"nvidia/nemotron-3-ultra-550b-a55b"}, true
	case trustedRouterLiberty40Model:
		return append([]string(nil), fusionLiberty40Fusers...), true
	case trustedRouterLiberty41Model:
		return append([]string(nil), fusionLiberty41Fusers...), true
	default:
		return nil, false
	}
}

func isFusionToolType(toolType string) bool {
	switch strings.ToLower(strings.TrimSpace(toolType)) {
	case trustedRouterSynthTool, trustedRouterFusionTool, trustedRouterSelectorTool, trustedRouterMapReduceTool:
		return true
	default:
		return false
	}
}

func isGenericFusionPrimitive(model string) bool {
	switch strings.ToLower(strings.TrimSpace(model)) {
	case trustedRouterSynthModel,
		trustedRouterSynthCodeModel,
		trustedRouterSelectorModel,
		trustedRouterMapReduceModel:
		return true
	default:
		return false
	}
}

type fusionConfig struct {
	Enabled              bool
	CodeModel            bool
	Mode                 string
	AnalysisModels       []string
	JudgeModel           string
	JudgeModels          []string
	FinalModels          []string
	SelectorModels       []string
	MapperModels         []string
	ParallelModels       []string
	ReducerModels        []string
	PanelPrompt          string
	SynthesisPrompt      string
	SelectorPrompt       string
	MapperPrompt         string
	ParallelPrompt       string
	ReducerPrompt        string
	BuiltInPanelPrompt   string
	BuiltInFinalPrompt   string
	MaxToolCalls         int
	MaxCompletionTokens  int
	MaxParts             int
	SelectionStrategy    string
	Preset               string
	ProviderJurisdiction string
	// FuserFailover lets the next judge/final model take over after a provider
	// error whose hold was refunded in full, not only after an unroutable model.
	// A failure that billed anything (metered partial usage, a queued settle)
	// still stops the chain, and a streamed answer never switches models once
	// content is committed.
	FuserFailover bool
}

type fusionPromptBundle struct {
	SynthPanel     string
	SynthFinal     string
	SynthCodePanel string
	SynthCodeFinal string
}

var fusionPromptMu sync.RWMutex
var fusionPromptCache fusionPromptBundle

func configureFusionPrompts(boot *types.BootstrapData) {
	if boot == nil {
		return
	}
	fusionPromptMu.Lock()
	defer fusionPromptMu.Unlock()
	fusionPromptCache = fusionPromptBundle{
		SynthPanel:     strings.TrimSpace(boot.SynthPanelPrompt),
		SynthFinal:     strings.TrimSpace(boot.SynthSynthesisPrompt),
		SynthCodePanel: strings.TrimSpace(boot.SynthCodePanelPrompt),
		SynthCodeFinal: strings.TrimSpace(boot.SynthCodeSynthesisPrompt),
	}
}

func fusionBuiltInPrompts(codeModel bool) (string, string) {
	fusionPromptMu.RLock()
	defer fusionPromptMu.RUnlock()
	if codeModel {
		panel := fusionPromptCache.SynthCodePanel
		if panel == "" {
			panel = fusionPromptCache.SynthPanel
		}
		final := fusionPromptCache.SynthCodeFinal
		if final == "" {
			final = fusionPromptCache.SynthFinal
		}
		return panel, final
	}
	return fusionPromptCache.SynthPanel, fusionPromptCache.SynthFinal
}

type fusionCallResult struct {
	ExcludeReasoning bool
	Result           adapter.StreamResult
	Model            string
	Provider         string
	Endpoint         string
	CandidateCount   int
	AttemptCount     int
	FallbackCount    int
	RouteType        string
	RawText          string
	InputTokens      int
	OutputTokens     int
	UsageEstimated   bool
	ElapsedMS        int64
	Authorization    *trustedrouter.Authorization
	SettlementResult *trustedrouter.SettleResult
	Rescue           *fusionOverthinkingRescue
	Orchestration    map[string]any
	// PublicText, when set, is published in place of Result.Text, which the
	// judge and final models see unchanged: a failed step's text carries its
	// error, and a hidden route's error names what serves it.
	PublicText string
	// InheritedVisibility is the hidden authorization of the step this call
	// continues, when that differs from Authorization: see
	// inheritHiddenVisibility. Billing reads only Authorization.
	InheritedVisibility *trustedrouter.Authorization
}

type fusionOverthinkingRescue struct {
	RouteType      string
	Model          string
	Thinking       string
	ThinkingTokens int
}

type fusionModelFallbackError struct {
	err error
}

func (e *fusionModelFallbackError) Error() string {
	if e == nil || e.err == nil {
		return ""
	}
	return e.err.Error()
}

func (e *fusionModelFallbackError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func fusionCanTryNextModel(err error) bool {
	var fallbackErr *fusionModelFallbackError
	return errors.As(err, &fallbackErr)
}

// fusionRefundedProviderError marks a provider failure whose hold was refunded
// in full, so handing the work to another model cannot bill it twice.
type fusionRefundedProviderError struct{ err error }

func (e *fusionRefundedProviderError) Error() string { return e.err.Error() }
func (e *fusionRefundedProviderError) Unwrap() error { return e.err }

// fusionCanTryNextFuser reports whether a failed judge or final model may hand
// off to the next one. With FuserFailover, a refunded provider failure also
// hands off; anything that billed, and a canceled request, stops the chain.
func fusionCanTryNextFuser(ctx context.Context, config fusionConfig, err error) bool {
	if fusionCanTryNextModel(err) {
		return true
	}
	if !config.FuserFailover || ctx.Err() != nil {
		return false
	}
	var refunded *fusionRefundedProviderError
	return errors.As(err, &refunded)
}

func fusionClassifyAuthorizationError(err error) error {
	if err == nil {
		return nil
	}
	var controlErr *trustedrouter.ControlPlaneError
	if errors.As(err, &controlErr) && controlErr.StatusCode == http.StatusBadRequest &&
		(controlErr.Type == "model_not_supported" || controlErr.Type == "provider_not_supported") {
		return &fusionModelFallbackError{err: err}
	}
	return err
}

type orchestrationCallError struct {
	err                 error
	Stage               string
	AttemptedModel      string
	Endpoint            string
	Provider            string
	InputTokens         int
	OutputTokens        int
	UsageEstimated      bool
	ProviderErrorClass  string
	ProviderErrorDetail string
}

func (e *orchestrationCallError) Error() string {
	if e == nil || e.err == nil {
		return ""
	}
	return e.err.Error()
}

func (e *orchestrationCallError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func fusionProviderErrorForOrchestrationFallback(
	err error,
	routeType string,
	req *types.OpenAIChatRequest,
	authz *trustedrouter.Authorization,
	selectedRoute *selectedRouteTracker,
	options []llm.InvokeOptions,
) error {
	callErr := newOrchestrationCallError(err, routeType, req, authz, selectedRoute, options)
	if errorClass(err) == "rate_limited" {
		return &fusionModelFallbackError{err: callErr}
	}
	return callErr
}

func newOrchestrationCallError(
	err error,
	routeType string,
	req *types.OpenAIChatRequest,
	authz *trustedrouter.Authorization,
	selectedRoute *selectedRouteTracker,
	options []llm.InvokeOptions,
) error {
	if err == nil {
		return nil
	}
	option, ok := invokeAttemptOption(err)
	if !ok && len(options) > 0 {
		option = options[0]
	}
	model := option.Model
	if model == "" && selectedRoute != nil {
		model = selectedRoute.Model("", authz)
	}
	if model == "" && req != nil {
		model = req.Model
	}
	if model == "" && authz != nil {
		model = authz.Model
	}
	endpoint := option.EndpointID
	if endpoint == "" && selectedRoute != nil {
		endpoint = selectedRoute.Endpoint("", authz)
	}
	if endpoint == "" && authz != nil {
		endpoint = authz.EndpointID
	}
	provider := option.Provider
	if provider == "" && authz != nil {
		provider = authz.Provider
	}
	inputTokens := 0
	if req != nil {
		inputTokens = trustedrouter.EstimateInputTokens(req)
	}
	// These fields keep what served the step; orchestration error events
	// publish them through publicOrchestrationCallError, which names only
	// the public model of a route that hides what serves it.
	return &orchestrationCallError{
		err:                 markHiddenUpstreamError(err, authz),
		Stage:               routeType,
		AttemptedModel:      model,
		Endpoint:            endpoint,
		Provider:            provider,
		InputTokens:         inputTokens,
		OutputTokens:        0,
		UsageEstimated:      true,
		ProviderErrorClass:  errorClass(err),
		ProviderErrorDetail: err.Error(),
	}
}

func maybeServeFusion(
	ctx context.Context,
	conn io.Writer,
	br llm.Client,
	req *types.OpenAIChatRequest,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	originalInput any,
	requestLogID string,
) (bool, error) {
	ctx = withRequestCharges(ctx)
	config, requested, err := fusionConfigForRequest(req)
	if err != nil {
		return true, err
	}
	if !requested {
		return false, nil
	}
	if !config.Enabled {
		if isFusionModel(req.Model) {
			return true, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth cannot be disabled without selecting a concrete model", Context: "plugins.synth.enabled"}
		}
		return false, nil
	}
	if trGateway == nil || !trGateway.Enabled() {
		return true, &adapter.AdapterError{Status: 503, Message: "trustedrouter/synth requires the TrustedRouter control plane", Context: "trustedrouter/synth"}
	}
	forceProviderJurisdiction(req, config.ProviderJurisdiction)
	req.InternalLongContextCombo = req.InternalLongContextCombo || isLongContextCombo(req.Model)
	config.Mode = fusionModeForRequest(req.Model, config.Mode)
	if config.Mode == fusionModeMapReduce {
		if err := normalizeMapReduceConfig(&config, req.Model); err != nil {
			return true, err
		}
		config.BuiltInPanelPrompt, config.BuiltInFinalPrompt = fusionBuiltInPrompts(false)
		if req.Stream {
			serveMapReduceStreaming(ctx, conn, br, req, config, trGateway, secretCache, bearer, originalInput, requestLogID)
		} else {
			serveMapReduceNonStreaming(ctx, conn, br, req, config, trGateway, secretCache, bearer, originalInput, requestLogID)
		}
		return true, nil
	}
	builtInPanel := len(config.AnalysisModels) == 0
	if builtInPanel {
		if preset, panel, ok := fusionPresetPanelForModel(req.Model); ok {
			config.Preset = preset
			config.AnalysisModels = panel
		} else if !isGenericFusionPrimitive(req.Model) {
			config.AnalysisModels = append([]string(nil), fusionQualityPanel...)
		}
	}
	if err := validateGenericFusionConfig(config, req.Model); err != nil {
		return true, err
	}
	if len(config.AnalysisModels) > 8 {
		return true, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth analysis_models must contain 1-8 models", Context: "analysis_models"}
	}
	if config.SelectionStrategy == "" {
		if config.Mode == fusionModeSelector {
			config.SelectionStrategy = fusionSelectorSelectionStrategy
		} else {
			config.SelectionStrategy = defaultFusionSelectionStrategy
		}
	}
	switch config.SelectionStrategy {
	case "synthesize", "synthesize_non_refusals", "first_success", "first_non_refusal", fusionSelectorSelectionStrategy:
	default:
		return true, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth selection_strategy must be synthesize, synthesize_non_refusals, first_success, first_non_refusal, or selector", Context: "selection_strategy"}
	}
	if config.MaxToolCalls < 0 || config.MaxToolCalls > 16 {
		return true, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth max_tool_calls must be between 1 and 16", Context: "max_tool_calls"}
	}
	for i, model := range config.AnalysisModels {
		config.AnalysisModels[i] = resolveFusionModelID(model)
	}
	finalModels, err := fusionFinalModels(config, req.Model, config.AnalysisModels[0])
	if err != nil {
		return true, err
	}
	judgeModels, err := fusionJudgeModels(config, req.Model)
	if err != nil {
		return true, err
	}
	config.AnalysisModels, finalModels, judgeModels = fusionBuiltInsThatFit(req, config, builtInPanel, config.AnalysisModels, finalModels, judgeModels)
	selectorModels := judgeModels
	if config.SelectionStrategy == fusionSelectorSelectionStrategy {
		selectorModels, err = fusionSelectorModels(config)
		if err != nil {
			return true, err
		}
	}

	codeModel := isFusionCodeModel(req.Model)
	config.CodeModel = codeModel

	// fusion-code: swap the general Kimi for its code-tuned variant in the
	// panel + judge (the synthesizer carries no Kimi, and a user's explicit
	// final_models should not be rewritten).
	if codeModel {
		config.AnalysisModels = applyFusionCodeSwap(config.AnalysisModels)
		judgeModels = applyFusionCodeSwap(judgeModels)
	}
	config.BuiltInPanelPrompt, config.BuiltInFinalPrompt = fusionBuiltInPrompts(codeModel)

	if req.Stream {
		if config.SelectionStrategy == fusionSelectorSelectionStrategy {
			serveSelectorStreaming(ctx, conn, br, req, config, selectorModels, trGateway, secretCache, bearer, originalInput, requestLogID)
		} else {
			serveFusionStreaming(ctx, conn, br, req, config, finalModels, judgeModels, trGateway, secretCache, bearer, originalInput, requestLogID)
		}
	} else {
		if config.SelectionStrategy == fusionSelectorSelectionStrategy {
			serveSelectorNonStreaming(ctx, conn, br, req, config, selectorModels, trGateway, secretCache, bearer, originalInput, requestLogID)
		} else {
			serveFusionNonStreaming(ctx, conn, br, req, config, finalModels, judgeModels, trGateway, secretCache, bearer, originalInput, requestLogID)
		}
	}
	return true, nil
}

// validateGenericFusionConfig asks for the panel of a model that has none of its
// own. A preset has named its panel by now. The models that judge the panel's
// answers don't replace it: there has to be something to choose between.
func validateGenericFusionConfig(config fusionConfig, model string) error {
	if !isGenericFusionPrimitive(model) || len(config.AnalysisModels) > 0 {
		return nil
	}
	// Name the model the caller sent: a bare trustedrouter/selector request
	// used to be told that trustedrouter/synth needed configuring.
	name := strings.ToLower(strings.TrimSpace(model))
	if config.Mode == fusionModeSelector {
		return &adapter.AdapterError{
			Status:  400,
			Message: name + " requires analysis_models, the models to choose between, or an explicit preset",
			Context: trustedRouterSelectorTool,
		}
	}
	return &adapter.AdapterError{
		Status:  400,
		Message: name + " requires an explicit preset or analysis_models; use trustedrouter/iris, trustedrouter/prometheus, trustedrouter/zeus, or another named model for a preset",
		Context: trustedRouterSynthTool,
	}
}

func fusionConfigForRequest(req *types.OpenAIChatRequest) (fusionConfig, bool, error) {
	config := fusionConfig{Enabled: true}
	requested := isFusionModel(req.Model)
	switch strings.ToLower(strings.TrimSpace(req.Model)) {
	case trustedRouterOpenPatcherS1Model:
		config.ProviderJurisdiction = providerJurisdictionUS
	case trustedRouterLiberty40Model, trustedRouterLiberty41Model:
		config.ProviderJurisdiction = providerJurisdictionUS
		config.FuserFailover = true
	}

	if pluginConfig, ok, err := fusionConfigFromPlugins(req.Plugins); err != nil {
		return fusionConfig{}, true, err
	} else if ok {
		config = mergeFusionConfig(config, pluginConfig)
		requested = true
	}

	cleanTools, toolConfig, toolRequested, err := fusionConfigFromTools(req.Tools)
	if err != nil {
		return fusionConfig{}, true, err
	}
	if toolRequested {
		config = mergeFusionConfig(config, toolConfig)
		requested = true
		req.Tools = cleanTools
	}

	return config, requested, nil
}

func fusionConfigFromPlugins(plugins []any) (fusionConfig, bool, error) {
	for _, item := range plugins {
		m, ok := item.(map[string]any)
		if !ok {
			return fusionConfig{}, false, &adapter.AdapterError{Status: 400, Message: "plugin must be an object", Context: "plugins"}
		}
		pluginID := strings.ToLower(strings.TrimSpace(stringValue(m["id"])))
		if pluginID != "synth" && pluginID != "fusion" && pluginID != "selector" && pluginID != "mapreduce" && pluginID != "map_reduce" {
			continue
		}
		config, err := parseFusionParameters(m)
		switch pluginID {
		case "selector":
			config.Mode = fusionModeSelector
			config.SelectionStrategy = fusionSelectorSelectionStrategy
		case "mapreduce", "map_reduce":
			config.Mode = fusionModeMapReduce
		}
		return config, true, err
	}
	return fusionConfig{}, false, nil
}

func fusionConfigFromTools(tools []any) ([]any, fusionConfig, bool, error) {
	if len(tools) == 0 {
		return tools, fusionConfig{}, false, nil
	}
	clean := make([]any, 0, len(tools))
	config := fusionConfig{Enabled: true}
	var requested bool
	for _, item := range tools {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fusionConfig{}, false, &adapter.AdapterError{Status: 400, Message: "tool must be an object", Context: "tools"}
		}
		toolType := strings.TrimSpace(stringValue(m["type"]))
		if strings.HasPrefix(toolType, "openrouter:") {
			return nil, fusionConfig{}, true, &adapter.AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools.type"}
		}
		if strings.HasPrefix(toolType, "trustedrouter:") && !isFusionToolType(toolType) {
			return nil, fusionConfig{}, true, &adapter.AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools.type"}
		}
		if !isFusionToolType(toolType) {
			clean = append(clean, item)
			continue
		}
		params, err := fusionParametersMap(m["parameters"], "tools.parameters")
		if err != nil {
			return nil, fusionConfig{}, true, err
		}
		parsed, err := parseFusionParameters(params)
		if err != nil {
			return nil, fusionConfig{}, true, err
		}
		switch strings.ToLower(strings.TrimSpace(toolType)) {
		case trustedRouterSelectorTool:
			parsed.Mode = fusionModeSelector
			parsed.SelectionStrategy = fusionSelectorSelectionStrategy
		case trustedRouterMapReduceTool:
			parsed.Mode = fusionModeMapReduce
		}
		config = mergeFusionConfig(config, parsed)
		requested = true
	}
	return clean, config, requested, nil
}

func fusionParametersMap(value any, context string) (map[string]any, error) {
	if value == nil {
		return nil, nil
	}
	m, ok := value.(map[string]any)
	if !ok {
		return nil, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth parameters must be an object", Context: context}
	}
	return m, nil
}

func parseFusionParameters(raw map[string]any) (fusionConfig, error) {
	config := fusionConfig{Enabled: true}
	if raw == nil {
		return config, nil
	}
	for name := range raw {
		if _, ok := fusionParameterFields[name]; !ok {
			return config, &adapter.AdapterError{
				Status: 400, Message: "unknown trustedrouter/fusion parameter", Context: name,
			}
		}
	}
	if tools, ok := raw["tools"]; ok && tools != nil {
		return config, &adapter.AdapterError{
			Status: 501, Message: "not_supported_in_alpha", Context: "plugins.fusion.tools",
		}
	}
	if enabled, ok := raw["enabled"]; ok {
		value, ok := enabled.(bool)
		if !ok {
			return config, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth enabled must be boolean", Context: "enabled"}
		}
		config.Enabled = value
	}
	if preset := strings.TrimSpace(strings.ToLower(stringValue(raw["preset"]))); preset != "" {
		switch preset {
		case "quality":
			config.AnalysisModels = append([]string(nil), fusionQualityPanel...)
		case "budget":
			config.AnalysisModels = append([]string(nil), fusionBudgetPanel...)
		case "frontier":
			config.AnalysisModels = append([]string(nil), fusionFrontierPanel...)
		default:
			return config, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth preset must be quality, budget, or frontier", Context: "preset"}
		}
		config.Preset = preset
	}
	if modelsRaw, ok := raw["analysis_models"]; ok {
		models, err := stringList(modelsRaw, "analysis_models")
		if err != nil {
			return config, err
		}
		config.AnalysisModels = models
	}
	if model := strings.TrimSpace(stringValue(raw["model"])); model != "" {
		config.JudgeModel = model
	}
	if modelsRaw, ok := raw["judge_models"]; ok {
		models, err := stringList(modelsRaw, "judge_models")
		if err != nil {
			return config, err
		}
		config.JudgeModels = models
	} else if modelsRaw, ok := raw["fallback_judges"]; ok {
		models, err := stringList(modelsRaw, "fallback_judges")
		if err != nil {
			return config, err
		}
		config.JudgeModels = models
	} else if modelsRaw, ok := raw["judges"]; ok {
		models, err := stringList(modelsRaw, "judges")
		if err != nil {
			return config, err
		}
		config.JudgeModels = models
	}
	if modelsRaw, ok := raw["final_models"]; ok {
		models, err := stringList(modelsRaw, "final_models")
		if err != nil {
			return config, err
		}
		config.FinalModels = models
	} else if modelsRaw, ok := raw["fallback_final_models"]; ok {
		models, err := stringList(modelsRaw, "fallback_final_models")
		if err != nil {
			return config, err
		}
		config.FinalModels = models
	} else if modelsRaw, ok := raw["synthesis_models"]; ok {
		models, err := stringList(modelsRaw, "synthesis_models")
		if err != nil {
			return config, err
		}
		config.FinalModels = models
	} else if modelsRaw, ok := raw["synthesizer_models"]; ok {
		models, err := stringList(modelsRaw, "synthesizer_models")
		if err != nil {
			return config, err
		}
		config.FinalModels = models
	}
	if modelsRaw, ok := raw["selector_models"]; ok {
		models, err := stringList(modelsRaw, "selector_models")
		if err != nil {
			return config, err
		}
		config.SelectorModels = models
	} else if model := strings.TrimSpace(stringValue(raw["selector_model"])); model != "" {
		config.SelectorModels = []string{model}
	}
	if modelsRaw, ok := raw["mapper_models"]; ok {
		models, err := stringList(modelsRaw, "mapper_models")
		if err != nil {
			return config, err
		}
		config.MapperModels = models
	} else if model := strings.TrimSpace(stringValue(raw["mapper_model"])); model != "" {
		config.MapperModels = []string{model}
	}
	if modelsRaw, ok := raw["parallel_models"]; ok {
		models, err := stringList(modelsRaw, "parallel_models")
		if err != nil {
			return config, err
		}
		config.ParallelModels = models
	} else if model := strings.TrimSpace(stringValue(raw["parallel_model"])); model != "" {
		config.ParallelModels = []string{model}
	}
	if modelsRaw, ok := raw["reducer_models"]; ok {
		models, err := stringList(modelsRaw, "reducer_models")
		if err != nil {
			return config, err
		}
		config.ReducerModels = models
	} else if model := strings.TrimSpace(stringValue(raw["reducer_model"])); model != "" {
		config.ReducerModels = []string{model}
	}
	for _, name := range []string{"synthesis_prompt", "synthesis_instructions", "final_prompt", "final_instructions"} {
		value, ok, err := stringField(raw, name, maxFusionSynthesisPromptBytes)
		if err != nil {
			return config, err
		}
		if ok && value != "" {
			config.SynthesisPrompt = value
			break
		}
	}
	if value, ok, err := stringField(raw, "panel_prompt", maxFusionPanelPromptBytes); err != nil {
		return config, err
	} else if ok && value != "" {
		config.PanelPrompt = value
	}
	for _, name := range []string{"selector_prompt", "selector_instructions"} {
		value, ok, err := stringField(raw, name, maxFusionSynthesisPromptBytes)
		if err != nil {
			return config, err
		}
		if ok && value != "" {
			config.SelectorPrompt = value
			break
		}
	}
	for _, name := range []string{"mapper_prompt", "mapper_instructions"} {
		value, ok, err := stringField(raw, name, maxFusionPanelPromptBytes)
		if err != nil {
			return config, err
		}
		if ok && value != "" {
			config.MapperPrompt = value
			break
		}
	}
	for _, name := range []string{"parallel_prompt", "worker_prompt", "parallel_instructions", "worker_instructions"} {
		value, ok, err := stringField(raw, name, maxFusionPanelPromptBytes)
		if err != nil {
			return config, err
		}
		if ok && value != "" {
			config.ParallelPrompt = value
			break
		}
	}
	for _, name := range []string{"reducer_prompt", "reducer_instructions", "reduce_prompt", "reduce_instructions"} {
		value, ok, err := stringField(raw, name, maxFusionSynthesisPromptBytes)
		if err != nil {
			return config, err
		}
		if ok && value != "" {
			config.ReducerPrompt = value
			break
		}
	}
	if n, ok, err := intField(raw, "max_tool_calls"); err != nil {
		return config, err
	} else if ok {
		config.MaxToolCalls = n
	}
	if n, ok, err := intField(raw, "max_completion_tokens"); err != nil {
		return config, err
	} else if ok {
		config.MaxCompletionTokens = n
	}
	if n, ok, err := intField(raw, "max_parts"); err != nil {
		return config, err
	} else if ok {
		config.MaxParts = n
	}
	if mode := strings.TrimSpace(strings.ToLower(stringValue(raw["mode"]))); mode != "" {
		switch mode {
		case "selector", "select_best":
			config.Mode = fusionModeSelector
			config.SelectionStrategy = fusionSelectorSelectionStrategy
		case "mapreduce", "map_reduce", "map-reduce":
			config.Mode = fusionModeMapReduce
		case "synth", "synthesize", "fusion":
			config.Mode = fusionModeSynth
		default:
			return config, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth mode must be synth, selector, or mapreduce", Context: "mode"}
		}
	}
	if strategy := strings.TrimSpace(strings.ToLower(stringValue(raw["selection_strategy"]))); strategy != "" {
		config.SelectionStrategy = strategy
	} else if strategy := strings.TrimSpace(strings.ToLower(stringValue(raw["strategy"]))); strategy != "" {
		config.SelectionStrategy = strategy
	} else if strategy := strings.TrimSpace(strings.ToLower(stringValue(raw["type"]))); strategy != "" {
		switch strategy {
		case "selector", "select_best":
			config.Mode = fusionModeSelector
			config.SelectionStrategy = fusionSelectorSelectionStrategy
		case "mapreduce", "map_reduce", "map-reduce":
			config.Mode = fusionModeMapReduce
		default:
			config.SelectionStrategy = strategy
		}
	}
	return config, nil
}

var fusionParameterFields = map[string]struct{}{
	"analysis_models": {}, "enabled": {}, "fallback_final_models": {},
	"fallback_judges": {}, "final_instructions": {}, "final_models": {},
	"final_prompt": {}, "id": {}, "judge_models": {}, "judges": {},
	"mapper_instructions": {}, "mapper_model": {}, "mapper_models": {},
	"mapper_prompt": {}, "max_completion_tokens": {}, "max_parts": {},
	"max_tool_calls": {}, "mode": {}, "model": {}, "panel_prompt": {},
	"parallel_instructions": {}, "parallel_model": {}, "parallel_models": {},
	"parallel_prompt": {}, "preset": {}, "reduce_instructions": {},
	"reduce_prompt": {}, "reducer_instructions": {}, "reducer_model": {},
	"reducer_models": {}, "reducer_prompt": {}, "selection_strategy": {},
	"selector_instructions": {}, "selector_model": {}, "selector_models": {},
	"selector_prompt": {}, "strategy": {}, "synthesis_instructions": {},
	"synthesis_models": {}, "synthesis_prompt": {}, "synthesizer_models": {},
	"tools": {}, "type": {}, "worker_instructions": {}, "worker_prompt": {},
}

func mergeFusionConfig(base, override fusionConfig) fusionConfig {
	if !override.Enabled {
		base.Enabled = false
	}
	if len(override.AnalysisModels) > 0 {
		base.AnalysisModels = append([]string(nil), override.AnalysisModels...)
	}
	if override.JudgeModel != "" {
		base.JudgeModel = override.JudgeModel
	}
	if override.Mode != "" {
		base.Mode = override.Mode
	}
	if len(override.JudgeModels) > 0 {
		base.JudgeModels = append([]string(nil), override.JudgeModels...)
	}
	if len(override.FinalModels) > 0 {
		base.FinalModels = append([]string(nil), override.FinalModels...)
	}
	if len(override.SelectorModels) > 0 {
		base.SelectorModels = append([]string(nil), override.SelectorModels...)
	}
	if len(override.MapperModels) > 0 {
		base.MapperModels = append([]string(nil), override.MapperModels...)
	}
	if len(override.ParallelModels) > 0 {
		base.ParallelModels = append([]string(nil), override.ParallelModels...)
	}
	if len(override.ReducerModels) > 0 {
		base.ReducerModels = append([]string(nil), override.ReducerModels...)
	}
	if override.PanelPrompt != "" {
		base.PanelPrompt = override.PanelPrompt
	}
	if override.SynthesisPrompt != "" {
		base.SynthesisPrompt = override.SynthesisPrompt
	}
	if override.SelectorPrompt != "" {
		base.SelectorPrompt = override.SelectorPrompt
	}
	if override.MapperPrompt != "" {
		base.MapperPrompt = override.MapperPrompt
	}
	if override.ParallelPrompt != "" {
		base.ParallelPrompt = override.ParallelPrompt
	}
	if override.ReducerPrompt != "" {
		base.ReducerPrompt = override.ReducerPrompt
	}
	if override.MaxToolCalls != 0 {
		base.MaxToolCalls = override.MaxToolCalls
	}
	if override.MaxCompletionTokens != 0 {
		base.MaxCompletionTokens = override.MaxCompletionTokens
	}
	if override.MaxParts != 0 {
		base.MaxParts = override.MaxParts
	}
	if override.SelectionStrategy != "" {
		base.SelectionStrategy = override.SelectionStrategy
	}
	if override.Preset != "" {
		base.Preset = override.Preset
	}
	if override.ProviderJurisdiction != "" {
		base.ProviderJurisdiction = override.ProviderJurisdiction
	}
	return base
}

func serveFusionNonStreaming(
	ctx context.Context,
	conn io.Writer,
	br llm.Client,
	req *types.OpenAIChatRequest,
	config fusionConfig,
	finalModels []string,
	judgeModels []string,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	originalInput any,
	requestLogID string,
) {
	requestStarted := time.Now()
	requestID := newOrchestrationID(req)
	panel, err := runFusionPanel(ctx, br, req, config, trGateway, secretCache, bearer, requestID, requestLogID)
	if err != nil {
		writeFusionErrorSpent(ctx, conn, trGateway, err, fusionCharged(panel))
		return
	}
	if config.SelectionStrategy != "synthesize" && config.SelectionStrategy != "synthesize_non_refusals" {
		selected, err := selectFusionPanelResult(panel, config.SelectionStrategy)
		if err != nil {
			writeFusionErrorSpent(ctx, conn, trGateway, err, fusionCharged(panel))
			return
		}
		totalIn, totalOut := fusionPanelUsageTotals(panel)
		responseModel := publicCallModel(selected, selectedRouteModel(selected, finalModels[0]))
		if responseModel == "" {
			responseModel = finalModels[0]
		}
		responseModel = requestOrchestrationResponseModel(req, responseModel)
		var body bytes.Buffer
		if err := writeFusionChatCompletionResponse(
			&body,
			req,
			requestID,
			responseModel,
			selected.Result,
			adapter.VisibleThinking(req, selected.Result.Thinking),
			totalIn,
			totalOut,
			fusionAggregateStreamUsage(totalIn, totalOut, panel),
			time.Now().Unix(),
			fusionResponseDetails(config, panel, nil, nil, responseModel, publicCallModel(selected, selected.Model)),
		); err != nil {
			writeSpentError(conn, 500, "fusion response encoding error")
			return
		}
		fmt.Fprintf(os.Stderr,
			"enclave.fusion_complete request_log_id=%q request_id=%q mode=nonstream strategy=%q panel=%d selected_model=%q elapsed_ms=%d\n",
			requestLogID, requestID, config.SelectionStrategy, len(panel), responseModel, time.Since(requestStarted).Milliseconds(),
		)
		writeJSONResponse(conn, 200, body.Bytes())
		return
	}
	synthesisPanel, err := fusionPanelForSynthesis(panel, config.SelectionStrategy)
	if err != nil {
		writeFusionErrorSpent(ctx, conn, trGateway, err, fusionCharged(panel))
		return
	}
	judge, judgeAttempts, err := runFusionJudge(ctx, br, req, config, judgeModels, synthesisPanel, trGateway, secretCache, bearer, requestID, requestLogID)
	if err != nil {
		writeFusionErrorSpent(ctx, conn, trGateway, err, fusionCharged(panel, judgeAttempts))
		return
	}
	final, finalAttempts, err := runFusionFinal(ctx, br, req, config, finalModels, judge.Result.Text, synthesisPanel, trGateway, secretCache, bearer, requestID, requestLogID, originalInput)
	if err != nil {
		writeFusionErrorSpent(ctx, conn, trGateway, err, fusionCharged(panel, judgeAttempts, finalAttempts))
		return
	}
	totalIn, totalOut := fusionUsageTotals(panel, judgeAttempts, finalAttempts...)
	responseModel := publicCallModel(final, final.Model)
	if responseModel == "" {
		responseModel = finalModels[0]
	}
	responseModel = requestOrchestrationResponseModel(req, responseModel)
	var body bytes.Buffer
	if err := writeFusionChatCompletionResponse(
		&body,
		req,
		requestID,
		responseModel,
		final.Result,
		adapter.VisibleThinking(req, final.Result.Thinking),
		totalIn,
		totalOut,
		fusionAggregateStreamUsage(totalIn, totalOut, panel, judgeAttempts, finalAttempts),
		time.Now().Unix(),
		fusionResponseDetails(config, panel, judgeAttempts, finalAttempts, responseModel, publicCallModel(final, final.Model)),
	); err != nil {
		writeSpentError(conn, 500, "fusion response encoding error")
		return
	}
	fmt.Fprintf(os.Stderr,
		"enclave.fusion_complete request_log_id=%q request_id=%q mode=nonstream panel=%d judge_model=%q judge_attempts=%d final_model=%q elapsed_ms=%d\n",
		requestLogID, requestID, len(panel), judge.Model, len(judgeAttempts), responseModel, time.Since(requestStarted).Milliseconds(),
	)
	writeJSONResponse(conn, 200, body.Bytes())
}

func serveFusionStreaming(
	ctx context.Context,
	conn io.Writer,
	br llm.Client,
	req *types.OpenAIChatRequest,
	config fusionConfig,
	finalModels []string,
	judgeModels []string,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	originalInput any,
	requestLogID string,
) {
	requestID := newOrchestrationID(req)
	created := time.Now().Unix()
	if err := writeResponseHead(conn, 200, "text/event-stream"); err != nil {
		return
	}
	chunkW := newOrchestrationStream(ctx, conn, req, requestID)
	defer closeStream(chunkW)
	statsW := newStreamStatsWriter(chunkW)
	_ = writeFusionStreamEvent(statsW, requestID, req.Model, created, map[string]any{
		"event":              "synth.started",
		"preset":             config.Preset,
		"selection_strategy": config.SelectionStrategy,
	})
	observer := func(stage string, index int, model string) adapter.StreamObserver {
		return func(delta adapter.StreamDelta) {
			if req.ExcludeReasoning && (delta.Type == "thinking_delta" || delta.Type == "signature_delta") {
				return
			}
			event := map[string]any{
				"event":      stage + "." + delta.Type,
				"stage":      stage,
				"index":      index,
				"model":      model,
				"delta_type": delta.Type,
			}
			if delta.Text != "" {
				event["text"] = delta.Text
			}
			if delta.Signature != "" {
				event["signature"] = delta.Signature
			}
			_ = writeFusionStreamEvent(statsW, requestID, req.Model, created, event)
		}
	}
	panel, synthesisPanel, judges, err := runFusionPanelAndJudgeObserved(ctx, br, req, config, judgeModels, trGateway, secretCache, bearer, requestID, requestLogID, statsW, created, observer)
	if err != nil {
		if !failOrchestration(chunkW, err, false) {
			_ = writeFusionStreamError(statsW, requestID, req.Model, created, err)
		}
		return
	}
	err = serveFusionFinalStreamingObserved(ctx, statsW, br, req, config, finalModels, judges[len(judges)-1].Result.Text, synthesisPanel, panel, judges, trGateway, secretCache, bearer, requestID, requestLogID, originalInput, created, observer)
	if err != nil {
		if !failOrchestration(chunkW, err, false) {
			_ = writeFusionStreamError(statsW, requestID, req.Model, created, err)
		}
		return
	}
	_ = chunkW.Complete()
}

func runFusionPanelAndJudge(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	config fusionConfig,
	judgeModels []string,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	requestID string,
	requestLogID string,
) (panel, synthesisPanel, judges []fusionCallResult, err error) {
	return runFusionPanelAndJudgeObserved(ctx, br, req, config, judgeModels, trGateway, secretCache, bearer, requestID, requestLogID, nil, 0, nil)
}

// runFusionPanelAndJudgeObserved returns the whole panel, the part of it that the
// judge and the final model get, and all judges, the one that counts last.
func runFusionPanelAndJudgeObserved(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	config fusionConfig,
	judgeModels []string,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	requestID string,
	requestLogID string,
	streamW io.Writer,
	streamCreated int64,
	observerFactory func(stage string, index int, model string) adapter.StreamObserver,
) (panel, synthesisPanel, judges []fusionCallResult, err error) {
	panel, err = runFusionPanelObserved(ctx, br, req, config, trGateway, secretCache, bearer, requestID, requestLogID, streamW, streamCreated, observerFactory)
	if err != nil {
		return nil, nil, nil, err
	}
	synthesisPanel, err = fusionPanelForSynthesis(panel, config.SelectionStrategy)
	if err != nil {
		return nil, nil, nil, err
	}
	_, judges, err = runFusionJudgeObserved(ctx, br, req, config, judgeModels, synthesisPanel, trGateway, secretCache, bearer, requestID, requestLogID, streamW, streamCreated, observerFactory)
	if err != nil {
		return nil, nil, nil, err
	}
	return panel, synthesisPanel, judges, nil
}

func runFusionPanel(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	config fusionConfig,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	requestID string,
	requestLogID string,
) ([]fusionCallResult, error) {
	return runFusionPanelObserved(ctx, br, req, config, trGateway, secretCache, bearer, requestID, requestLogID, nil, 0, nil)
}

func runFusionPanelObserved(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	config fusionConfig,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	requestID string,
	requestLogID string,
	streamW io.Writer,
	streamCreated int64,
	observerFactory func(stage string, index int, model string) adapter.StreamObserver,
) ([]fusionCallResult, error) {
	// Acquire holds concurrently, then wait for every admission result before
	// dispatch or cleanup. In particular, a late success after another member's
	// failure still owns a hold that must be refunded.
	requests := make([]*types.OpenAIChatRequest, len(config.AnalysisModels))
	authorizations := make([]fusionCallAuthorization, len(requests))
	admissionErrors := make([]error, len(requests))
	var admission sync.WaitGroup
	for i, model := range config.AnalysisModels {
		requests[i] = fusionPanelRequest(req, model, i, config.MaxCompletionTokens, config.PanelPrompt, config.BuiltInPanelPrompt)
		fusionMarkSynthCodeRequest(requests[i], config.CodeModel)
		admission.Add(1)
		go func(i int) {
			defer admission.Done()
			defer panicguard.Catch("fusion_admission", requestLogID, func(err error) { admissionErrors[i] = err })
			authorizations[i].started = time.Now()
			authorizations[i].authz, authorizations[i].options, admissionErrors[i] = authorizeFusionCall(ctx, requests[i], trGateway, secretCache, bearer, "fusion.panel", fmt.Sprintf("%s:panel:%d", requestID, i))
		}(i)
	}
	admission.Wait()
	var admissionErr error
	for _, err := range admissionErrors {
		if err != nil {
			admissionErr = err
			break
		}
	}
	if admissionErr != nil {
		for i := range authorizations {
			// authorizeFusionCall already refunds a hold if its post-authorization
			// option validation fails. Only successful admissions remain ours.
			if admissionErrors[i] == nil {
				panicguard.Step("fusion_admission", requestLogID, func() {
					refundFusionCallAfter(ctx, trGateway, authorizations[i].authz, statusFromControlPlaneError(admissionErr), "fusion_panel_admission_failed", time.Since(authorizations[i].started).Seconds(), requests[i].Metadata)
				})
			}
		}
		return nil, admissionErr
	}
	panel := make([]fusionCallResult, len(config.AnalysisModels))
	successes := make([]bool, len(config.AnalysisModels))
	errs := make([]error, len(config.AnalysisModels))
	var wg sync.WaitGroup
	var streamMu sync.Mutex
	emit := func(event map[string]any) {
		if streamW == nil {
			return
		}
		streamMu.Lock()
		defer streamMu.Unlock()
		_ = writeFusionStreamEvent(streamW, requestID, req.Model, streamCreated, event)
	}
	for i, model := range config.AnalysisModels {
		wg.Add(1)
		go func(i int, model string) {
			defer wg.Done()
			defer panicguard.Catch("fusion_panel", requestLogID, func(err error) {
				if successes[i] {
					return // it had answered, and was charged for that
				}
				errs[i] = err
				text := fmt.Sprintf("[panel member %d, model %s failed before producing an answer: %s]", i+1, model, err.Error())
				panel[i] = fusionCallResult{Result: adapter.StreamResult{Text: text, FinishReason: "error"}, PublicText: text, Model: model}
			})
			defer refundUnclosedHold(ctx, trGateway, authorizations[i].authz, "fusion.panel", authorizations[i].started, requests[i].Metadata)
			emit(map[string]any{
				"event": "panel.started",
				"stage": "panel",
				"index": i,
				"model": model,
			})
			panelReq := requests[i]
			var observer adapter.StreamObserver
			if observerFactory != nil {
				if baseObserver := observerFactory("panel", i, model); baseObserver != nil {
					observer = func(delta adapter.StreamDelta) {
						streamMu.Lock()
						defer streamMu.Unlock()
						baseObserver(delta)
					}
				}
			}
			result, err := runAuthorizedFusionCallAttempt(ctx, br, panelReq, trGateway, secretCache, bearer, "fusion.panel", fmt.Sprintf("%s:panel:%d", requestID, i), requestLogID, nil, false, nil, true, observer, streamW != nil, true, 0, authorizations[i])
			if err != nil {
				errs[i] = err
				fmt.Fprintf(os.Stderr,
					"enclave.fusion_panel_failed request_log_id=%q request_id=%q model=%q error=%q\n",
					requestLogID, requestID, model, errorClass(err),
				)
				panel[i] = fusionCallResult{
					Result: adapter.StreamResult{
						Text:         fmt.Sprintf("[panel member %d, model %s failed before producing an answer: %s]", i+1, model, err.Error()),
						FinishReason: "error",
						Usage:        result.Result.Usage,
					},
					PublicText: fmt.Sprintf("[panel member %d, model %s failed before producing an answer: %s]", i+1, model, publicOrchestrationErrorText(err)),
					Model:      model,
					// What it was charged for, if it broke off after it had begun.
					InputTokens:      result.InputTokens,
					OutputTokens:     result.OutputTokens,
					UsageEstimated:   result.UsageEstimated,
					SettlementResult: result.SettlementResult,
				}
				emit(map[string]any{
					"event": "panel.failed",
					"stage": "panel",
					"index": i,
					"model": model,
					"error": publicOrchestrationErrorText(err),
				})
				return
			}
			if strings.TrimSpace(result.Result.Text) == "" && len(result.Result.ToolCalls) == 0 {
				result.Result.Text = fmt.Sprintf("[panel member %d, model %s returned an empty answer; finish_reason=%s]", i+1, model, result.Result.FinishReason)
				result.Result.FinishReason = "empty"
				panel[i] = result
				return
			}
			successes[i] = true
			panel[i] = result
			emit(map[string]any{
				"event":  "panel.done",
				"stage":  "panel",
				"index":  i,
				"model":  model,
				"detail": fusionCallDetails(result),
			})
		}(i, model)
	}
	wg.Wait()
	var successCount int
	var lastErr error
	for i := range config.AnalysisModels {
		if successes[i] {
			successCount++
		}
		if errs[i] != nil {
			lastErr = errs[i]
		}
	}
	if successCount == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth panel produced no successful responses", Context: "fusion.panel"}
	}
	return panel, nil
}

func runFusionJudge(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	config fusionConfig,
	judgeModels []string,
	panel []fusionCallResult,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	requestID string,
	requestLogID string,
) (fusionCallResult, []fusionCallResult, error) {
	return runFusionJudgeObserved(ctx, br, req, config, judgeModels, panel, trGateway, secretCache, bearer, requestID, requestLogID, nil, 0, nil)
}

func runFusionJudgeObserved(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	config fusionConfig,
	judgeModels []string,
	panel []fusionCallResult,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	requestID string,
	requestLogID string,
	streamW io.Writer,
	streamCreated int64,
	observerFactory func(stage string, index int, model string) adapter.StreamObserver,
) (fusionCallResult, []fusionCallResult, error) {
	attempts := make([]fusionCallResult, 0, len(judgeModels))
	var lastErr error
	for i, judgeModel := range judgeModels {
		if streamW != nil {
			_ = writeFusionStreamEvent(streamW, requestID, req.Model, streamCreated, map[string]any{
				"event": "judge.started",
				"stage": "judge",
				"index": i,
				"model": judgeModel,
			})
		}
		judgeReq := fusionJudgeRequest(req, judgeModel, panel, config.MaxCompletionTokens)
		var observer adapter.StreamObserver
		if observerFactory != nil {
			observer = observerFactory("judge", i, judgeModel)
		}
		judge, err := runFusionCallObserved(ctx, br, judgeReq, trGateway, secretCache, bearer, "fusion.judge", fmt.Sprintf("%s:judge:%d", requestID, i), requestLogID, nil, false, observer, streamW != nil)
		if err != nil {
			lastErr = err
			fmt.Fprintf(os.Stderr,
				"enclave.fusion_judge_failed request_log_id=%q request_id=%q model=%q attempt=%d error=%q\n",
				requestLogID, requestID, judgeModel, i+1, errorClass(err),
			)
			if streamW != nil {
				_ = writeFusionStreamEvent(streamW, requestID, req.Model, streamCreated, map[string]any{
					"event": "judge.failed",
					"stage": "judge",
					"index": i,
					"model": judgeModel,
					"error": publicOrchestrationErrorText(err),
				})
			}
			if fusionCanTryNextFuser(ctx, config, err) {
				continue
			}
			return fusionCallResult{}, attempts, err
		}
		attempts = append(attempts, judge)
		if streamW != nil {
			_ = writeFusionStreamEvent(streamW, requestID, req.Model, streamCreated, map[string]any{
				"event":  "judge.done",
				"stage":  "judge",
				"index":  i,
				"model":  judgeModel,
				"detail": fusionCallDetails(judge),
			})
		}
		if !fusionJudgeResultUsable(judge) {
			fmt.Fprintf(os.Stderr,
				"enclave.fusion_judge_unusable request_log_id=%q request_id=%q model=%q attempt=%d finish_reason=%q\n",
				requestLogID, requestID, judgeModel, i+1, judge.Result.FinishReason,
			)
			continue
		}
		if fusionLooksLikeRefusal(judge.Result.Text) {
			fmt.Fprintf(os.Stderr,
				"enclave.fusion_judge_refused request_log_id=%q request_id=%q model=%q attempt=%d\n",
				requestLogID, requestID, judgeModel, i+1,
			)
			continue
		}
		return judge, attempts, nil
	}
	if lastErr != nil && len(attempts) == 0 {
		return fusionCallResult{}, attempts, lastErr
	}
	return fusionCallResult{}, attempts, &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth judges produced no usable non-refusal analysis", Context: "fusion.judge"}
}

func runFusionFinal(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	config fusionConfig,
	finalModels []string,
	judgeJSON string,
	panel []fusionCallResult,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	requestID string,
	requestLogID string,
	originalInput any,
) (fusionCallResult, []fusionCallResult, error) {
	attempts := make([]fusionCallResult, 0, len(finalModels))
	var lastErr error
	for i, finalModel := range finalModels {
		finalReq := fusionFinalRequest(req, finalModel, judgeJSON, panel, config)
		idempotencyKey := requestID + ":final"
		if i > 0 {
			idempotencyKey = fmt.Sprintf("%s:final:%d", requestID, i)
		}
		final, err := runFusionCallValidated(
			ctx,
			br,
			finalReq,
			trGateway,
			secretCache,
			bearer,
			"fusion.final",
			idempotencyKey,
			requestLogID,
			originalInput,
			true,
			fusionValidateFinalResult,
			true,
		)
		if err != nil {
			lastErr = err
			fmt.Fprintf(os.Stderr,
				"enclave.fusion_final_failed request_log_id=%q request_id=%q model=%q attempt=%d error=%q\n",
				requestLogID, requestID, finalModel, i+1, errorClass(err),
			)
			if !fusionCanTryNextFuser(ctx, config, err) {
				return fusionCallResult{}, attempts, err
			}
			continue
		}
		attempts = append(attempts, final)
		return final, attempts, nil
	}
	if lastErr != nil {
		return fusionCallResult{}, attempts, lastErr
	}
	return fusionCallResult{}, attempts, &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth final models produced no usable non-refusal answer", Context: "fusion.final"}
}

func runFusionCall(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	routeType string,
	idempotencyKey string,
	requestLogID string,
	originalInput any,
	broadcastContent bool,
) (fusionCallResult, error) {
	return runFusionCallValidatedObserved(ctx, br, req, trGateway, secretCache, bearer, routeType, idempotencyKey, requestLogID, originalInput, broadcastContent, nil, true, nil, false)
}

func runFusionCallObserved(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	routeType string,
	idempotencyKey string,
	requestLogID string,
	originalInput any,
	broadcastContent bool,
	observer adapter.StreamObserver,
	streamed bool,
) (fusionCallResult, error) {
	return runFusionCallObservedWithInvokeTimeout(ctx, br, req, trGateway, secretCache, bearer, routeType, idempotencyKey, requestLogID, originalInput, broadcastContent, observer, streamed, 0)
}

func runFusionCallObservedWithInvokeTimeout(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	routeType string,
	idempotencyKey string,
	requestLogID string,
	originalInput any,
	broadcastContent bool,
	observer adapter.StreamObserver,
	streamed bool,
	invokeTimeout time.Duration,
) (fusionCallResult, error) {
	return runFusionCallValidatedObservedAttempt(ctx, br, req, trGateway, secretCache, bearer, routeType, idempotencyKey, requestLogID, originalInput, broadcastContent, nil, true, observer, streamed, true, invokeTimeout)
}

func runFusionCallValidated(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	routeType string,
	idempotencyKey string,
	requestLogID string,
	originalInput any,
	broadcastContent bool,
	validateBeforeSettle func(adapter.StreamResult) error,
	useLongLastCandidateBudget bool,
) (fusionCallResult, error) {
	return runFusionCallValidatedObserved(ctx, br, req, trGateway, secretCache, bearer, routeType, idempotencyKey, requestLogID, originalInput, broadcastContent, validateBeforeSettle, useLongLastCandidateBudget, nil, false)
}

func runFusionCallValidatedObserved(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	routeType string,
	idempotencyKey string,
	requestLogID string,
	originalInput any,
	broadcastContent bool,
	validateBeforeSettle func(adapter.StreamResult) error,
	useLongLastCandidateBudget bool,
	observer adapter.StreamObserver,
	streamed bool,
) (fusionCallResult, error) {
	return runFusionCallValidatedObservedAttempt(ctx, br, req, trGateway, secretCache, bearer, routeType, idempotencyKey, requestLogID, originalInput, broadcastContent, validateBeforeSettle, useLongLastCandidateBudget, observer, streamed, true, 0)
}

// refundFusionCall closes an authorization that will not be settled. The
// control-plane client sends every refund on a context of its own, so a
// cancelled request cannot strand the hold (trustedrouter.Client.refundDetailed).
func refundFusionCall(ctx context.Context, trGateway *trustedrouter.Client, authz *trustedrouter.Authorization, status int, reason string, started time.Time, metadata map[string]any) {
	refundFusionCallAfter(ctx, trGateway, authz, status, reason, time.Since(started).Seconds(), metadata)
}

// refundFusionCallAfter is refundFusionCall for a caller that reports its own
// elapsed time.
func refundFusionCallAfter(ctx context.Context, trGateway *trustedrouter.Client, authz *trustedrouter.Authorization, status int, reason string, elapsedSeconds float64, metadata map[string]any) {
	if trGateway == nil || !trGateway.Enabled() {
		return
	}
	refundHold(ctx, trGateway, authz, status, reason, elapsedSeconds, metadata)
}

// settlementAttemptedError marks a failure that happened AFTER the provider
// produced a complete result: settlement was attempted and did not succeed.
// That is the one thing a caller of this function cannot otherwise tell from
// the error -- an authorization failure and a settlement failure are both
// control-plane errors -- and it is exactly what x-should-retry needs to know.
// Identity only: the message is the inner error's and Unwrap exposes it, so
// every errors.As / errors.Is on the result behaves as before.
type settlementAttemptedError struct{ err error }

func (e *settlementAttemptedError) Error() string { return e.err.Error() }
func (e *settlementAttemptedError) Unwrap() error { return e.err }

// A panel owns these holds between admission and invocation; other callers
// prepare one immediately before invoking. Preserve authorization latency in
// the per-call timing reported to settlement and orchestration details.
type fusionCallAuthorization struct {
	authz   *trustedrouter.Authorization
	options []llm.InvokeOptions
	started time.Time
}

func runFusionCallValidatedObservedAttempt(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	routeType string,
	idempotencyKey string,
	requestLogID string,
	originalInput any,
	broadcastContent bool,
	validateBeforeSettle func(adapter.StreamResult) error,
	useLongLastCandidateBudget bool,
	observer adapter.StreamObserver,
	streamed bool,
	allowOverthinkingRescue bool,
	invokeTimeout time.Duration,
) (call fusionCallResult, callErr error) {
	requestStarted := time.Now()
	authz, options, err := authorizeFusionCall(ctx, req, trGateway, secretCache, bearer, routeType, idempotencyKey)
	if err != nil {
		return fusionCallResult{}, err
	}
	return runAuthorizedFusionCallAttempt(ctx, br, req, trGateway, secretCache, bearer, routeType, idempotencyKey, requestLogID, originalInput, broadcastContent, validateBeforeSettle, useLongLastCandidateBudget, observer, streamed, allowOverthinkingRescue, invokeTimeout, fusionCallAuthorization{authz, options, requestStarted})
}

func runAuthorizedFusionCallAttempt(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	routeType string,
	idempotencyKey string,
	requestLogID string,
	originalInput any,
	broadcastContent bool,
	validateBeforeSettle func(adapter.StreamResult) error,
	useLongLastCandidateBudget bool,
	observer adapter.StreamObserver,
	streamed bool,
	allowOverthinkingRescue bool,
	invokeTimeout time.Duration,
	authorization fusionCallAuthorization,
) (call fusionCallResult, callErr error) {
	authz, options, requestStarted := authorization.authz, authorization.options, authorization.started
	defer refundUnclosedHold(ctx, trGateway, authz, routeType, requestStarted, req.Metadata)
	defer func() { call.ExcludeReasoning = req.ExcludeReasoning }()
	if len(options) > 0 && options[0].Model != "" {
		req.Model = options[0].Model
	}
	if gone := refundIfGone(ctx, trGateway, authz, requestStarted, req.Metadata); gone != nil {
		return fusionCallResult{}, gone
	}
	anthropicReq, err := adapter.ToAnthropic(req, req.Model)
	if err != nil {
		refundFusionCall(ctx, trGateway, authz, 400, "fusion_adapter_error", requestStarted, req.Metadata)
		return fusionCallResult{}, err
	}
	invokeCtx, cancelInvoke := answerContext(ctx)
	defer cancelInvoke()
	if strings.HasPrefix(routeType, "fusion.") {
		invokeCtx = streamhttp.WithFusionTimeout(invokeCtx)
	}
	if invokeTimeout > 0 {
		var cancelTimeout context.CancelFunc
		invokeCtx, cancelTimeout = context.WithTimeout(invokeCtx, invokeTimeout)
		defer cancelTimeout()
	}
	overthinking := fusionOverthinkingConfig(req.Model, routeType, allowOverthinkingRescue, fusionIsSynthCodeSubrequest(req))
	pr, pw := io.Pipe()
	defer pr.Close() // a provider that still writes is let go, however this ends
	selectedRoute := newSelectedRouteTracker()
	// Preserve actual upstream attempts even on errors, so callers can aggregate
	// refunded calls and retries. A rescue contributes its own counts as well.
	defer func() {
		// Count filtered invoke options, retaining a rescue's own candidate list.
		if call.CandidateCount == 0 {
			call.CandidateCount = len(options)
		}
		call.AttemptCount += selectedRoute.AttemptCount()
		call.FallbackCount += selectedRoute.FallbackCount()
	}()
	collectObserver := observer
	var guard *fusionOverthinkingGuard
	if overthinking.enabled {
		guard = newFusionOverthinkingGuard(overthinking.thresholdTokens, observer, func() {
			cancelInvoke()
			_ = pr.CloseWithError(errFusionOverthinkingBudget)
		})
		collectObserver = guard.Observe
	}
	providerDone := make(chan struct{})
	go func() {
		defer close(providerDone)
		invokeProviderStream(invokeCtx, br, req, anthropicReq, pw, options, true, authz, selectedRoute, requestLogID, useLongLastCandidateBudget, false)
	}()
	result, err := adapter.CollectAnthropicTextRetainingUsage(pr, collectObserver)
	// The collector can stop before the provider (including at message_stop).
	// Release a blocked Write before canceling the remaining upstream work.
	closeErr := err
	if closeErr == nil {
		closeErr = io.ErrClosedPipe
	}
	_ = pr.CloseWithError(closeErr)
	cancelInvoke()
	// Cancellation is only a signal. Join after unblocking the writer so all
	// attempt accounting and logs finish before validation, rescue, or return.
	<-providerDone
	if guard != nil && guard.Tripped() {
		refundFusionCall(ctx, trGateway, authz, 502, "fusion_overthinking_budget", requestStarted, req.Metadata)
		if overthinking.allowRescue {
			rescueReq := fusionOverthinkingRescueRequest(req, routeType, guard.Reasoning())
			rescue, rescueErr := runFusionCallValidatedObservedAttempt(ctx, br, rescueReq, trGateway, secretCache, bearer, routeType, idempotencyKey+":rescue", requestLogID, originalInput, broadcastContent, validateBeforeSettle, useLongLastCandidateBudget, observer, streamed, false, 0)
			// The rescue is authorized for the model that served this step,
			// which the control plane may not hide; it publishes as this step.
			if rescueErr != nil {
				return rescue, markHiddenUpstreamError(rescueErr, authz)
			}
			inheritHiddenVisibility(&rescue, authz)
			rescue.Rescue = &fusionOverthinkingRescue{
				RouteType:      routeType,
				Model:          req.Model,
				Thinking:       guard.Reasoning(),
				ThinkingTokens: guard.ThinkingTokens(),
			}
			return rescue, nil
		}
		return fusionCallResult{}, &fusionModelFallbackError{err: &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth model exceeded unproductive thinking budget", Context: routeType}}
	}
	if gone := refundIfGone(ctx, trGateway, authz, requestStarted, req.Metadata); gone != nil {
		return fusionCallResult{}, gone
	}
	providerErr := err
	// Only orchestration inner calls bill an interrupted generation's metered usage
	// (their deadlines cancel mid-stream). Other routes on this path, e.g. native
	// decide, deliberately refund a transport error.
	partialBillable := strings.HasPrefix(routeType, "fusion.") || strings.HasPrefix(routeType, "advisor.")
	if panicguard.Is(providerErr) {
		partialBillable = false // the provider did its part, and the fault is ours
	}
	// Anthropic's input_tokens excludes cached input, so cache reads/writes are
	// metered work too.
	meteredPartial := result.Usage != nil && (result.Usage.InputTokens > 0 || result.Usage.OutputTokens > 0 ||
		result.Usage.CacheReadInputTokens > 0 || result.Usage.CacheCreationInputTokens > 0)
	if providerErr != nil && (!partialBillable || !meteredPartial) {
		refundFusionCall(ctx, trGateway, authz, 502, "provider_error", requestStarted, req.Metadata)
		return fusionCallResult{}, &fusionRefundedProviderError{err: fusionProviderErrorForOrchestrationFallback(providerErr, routeType, req, authz, selectedRoute, options)}
	}
	rawText := result.Text
	if providerErr == nil && strings.HasPrefix(routeType, "fusion.") {
		result.Text = fusionVisibleAnswer(result.Text)
		if routeType == "fusion.final" && strings.TrimSpace(result.Text) == "" && len(result.ToolCalls) == 0 {
			refundFusionCall(ctx, trGateway, authz, 502, "empty_output", requestStarted, req.Metadata)
			return fusionCallResult{}, &fusionModelFallbackError{err: &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth final model returned an empty visible answer", Context: "fusion.final"}}
		}
	}
	if providerErr == nil && validateBeforeSettle != nil {
		err := validateBeforeSettle(result)
		if gone := refundIfGone(ctx, trGateway, authz, requestStarted, req.Metadata); gone != nil {
			return fusionCallResult{}, gone
		}
		if err != nil {
			refundFusionCall(ctx, trGateway, authz, statusFromControlPlaneError(err), "fusion_validation_error", requestStarted, req.Metadata)
			return fusionCallResult{}, err
		}
	}
	var inputTokens, outputTokens int
	var usageEstimated bool
	if providerErr != nil {
		// An interrupted stream is still billable when the provider reported
		// usage. Preserve those counts and mark the settlement as partial.
		inputTokens, outputTokens = result.Usage.InputTokens, result.Usage.OutputTokens
		usageEstimated = true
	} else {
		inputTokens, outputTokens, usageEstimated = tokensForSettlement(
			result,
			trustedrouter.EstimateInputTokens(req),
			trustedrouter.EstimateOutputTokens(adapter.ResponsesOutputForUsage(result)),
			selectedRoute.Model(req.Model, authz),
			req, authz, selectedRoute.Endpoint("", authz),
		)
	}
	selectedModel := selectedRoute.Model(req.Model, authz)
	selectedEndpoint := selectedRoute.Endpoint("", authz)
	usage := trustedrouter.Usage{
		RequestID:                  opaqueRequestID(req.IdempotencyKey, idempotencyKey),
		InputTokens:                inputTokens,
		OutputTokens:               outputTokens,
		ElapsedSeconds:             maxDurationSeconds(time.Since(requestStarted), 0.001),
		UsageEstimated:             usageEstimated,
		FinishReason:               result.FinishReason,
		Streamed:                   streamed,
		RouteType:                  partnerInternalBillingRoute(req, routeType),
		SelectedModel:              selectedModel,
		SelectedEndpoint:           selectedEndpoint,
		User:                       req.User,
		SessionID:                  req.SessionID,
		Trace:                      req.Trace,
		Metadata:                   req.Metadata,
		AdditionalCostMicrodollars: req.AdditionalCostMicrodollars,
	}
	applyUsageAttribution(&usage, req)
	applyCacheUsage(&usage, result)
	var inputForBroadcast any
	var outputForBroadcast string
	if providerErr == nil && broadcastContent {
		inputForBroadcast = originalInput
		outputForBroadcast = result.Text
	}
	// Completed or partially metered work must be billed even if the caller disconnects.
	settleCtx, cancelSettle := finalizeContext(ctx)
	settleResult, err := settleAndBroadcast(settleCtx, trGateway, authz, secretCache, usage, req, inputForBroadcast, outputForBroadcast)
	cancelSettle()
	if err != nil {
		settlementRetries.Enqueue(settlementRetryJob{
			cause:         err,
			trGateway:     trGateway,
			authorization: authz,
			usage:         usage,
			requestLogID:  requestLogID,
			clientContext: trustedrouter.ClientContextFromContext(ctx),
		})
		if providerErr != nil {
			err = errors.Join(providerErr, err)
		}
		return fusionCallResult{}, &settlementAttemptedError{markHiddenUpstreamError(err, authz)}
	}
	if providerErr != nil {
		// The metered partial generation was billed, so never reclassify it as
		// a model fallback: the next model would bill the same work again.
		err := newOrchestrationCallError(providerErr, routeType, req, authz, selectedRoute, options)
		if req.InternalBillingProfile != "" {
			// A partner's customer pays for the tokens of the answer. They are counted
			// from the calls that gave it, and this one did not.
			return fusionCallResult{}, err
		}
		return fusionCallResult{
			Result:           adapter.StreamResult{Usage: result.Usage},
			InputTokens:      inputTokens,
			OutputTokens:     outputTokens,
			UsageEstimated:   usageEstimated,
			SettlementResult: settleResult,
		}, err
	}
	elapsedMS := time.Since(requestStarted).Milliseconds()
	if selectedModel == "" && authz != nil {
		selectedModel = authz.Model
	}
	if selectedEndpoint == "" && authz != nil {
		selectedEndpoint = authz.EndpointID
	}
	return fusionCallResult{
		Result:           result,
		Model:            selectedModel,
		Provider:         selectedRoute.Provider("", authz),
		Endpoint:         selectedEndpoint,
		RouteType:        routeType,
		RawText:          rawText,
		InputTokens:      inputTokens,
		OutputTokens:     outputTokens,
		UsageEstimated:   usageEstimated,
		ElapsedMS:        elapsedMS,
		Authorization:    authz,
		SettlementResult: settleResult,
	}, nil
}

func serveFusionFinalStreaming(
	ctx context.Context,
	conn io.Writer,
	br llm.Client,
	req *types.OpenAIChatRequest,
	config fusionConfig,
	finalModels []string,
	judgeJSON string,
	panel []fusionCallResult,
	judge fusionCallResult,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	requestID string,
	requestLogID string,
	originalInput any,
) error {
	var lastErr error
	for i, finalModel := range finalModels {
		finalReq := fusionFinalRequest(req, finalModel, judgeJSON, panel, config)
		finalReq.Stream = true
		idempotencyKey := requestID + ":final"
		if i > 0 {
			idempotencyKey = fmt.Sprintf("%s:final:%d", requestID, i)
		}
		authz, options, err := authorizeFusionCall(ctx, finalReq, trGateway, secretCache, bearer, "fusion.final", idempotencyKey)
		if err != nil {
			lastErr = err
			fmt.Fprintf(os.Stderr,
				"enclave.fusion_final_stream_authorize_failed request_log_id=%q request_id=%q model=%q attempt=%d error=%q\n",
				requestLogID, requestID, finalModel, i+1, err.Error(),
			)
			if fusionCanTryNextFuser(ctx, config, err) {
				continue
			}
			return err
		}
		anthropicReq, err := adapter.ToAnthropic(finalReq, finalReq.Model)
		if err != nil {
			refundFusionCallAfter(ctx, trGateway, authz, 400, "fusion_adapter_error", 0.001, finalReq.Metadata)
			lastErr = err
			continue
		}
		committed, err := serveFusionFinalStreamingAttempt(ctx, conn, br, finalReq, anthropicReq, options, trGateway, authz, secretCache, time.Now(), originalInput, requestLogID, true)
		if committed {
			return nil
		}
		if err != nil {
			lastErr = err
			fmt.Fprintf(os.Stderr,
				"enclave.fusion_final_stream_failed request_log_id=%q request_id=%q model=%q attempt=%d error=%q\n",
				requestLogID, requestID, finalModel, i+1, errorClass(err),
			)
			if fusionCanTryNextFuser(ctx, config, err) {
				continue
			}
			return err
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth final models produced no streaming answer", Context: "fusion.final"}
}

func serveFusionFinalStreamingObserved(
	ctx context.Context,
	streamW io.Writer,
	br llm.Client,
	req *types.OpenAIChatRequest,
	config fusionConfig,
	finalModels []string,
	judgeJSON string,
	synthesisPanel []fusionCallResult,
	panel []fusionCallResult,
	judges []fusionCallResult,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	requestID string,
	requestLogID string,
	originalInput any,
	created int64,
	observerFactory func(stage string, index int, model string) adapter.StreamObserver,
) error {
	var lastErr error
	for i, finalModel := range finalModels {
		responseModel := requestOrchestrationResponseModel(req, finalModel)
		_ = writeFusionStreamEvent(streamW, requestID, req.Model, created, map[string]any{
			"event": "final.started",
			"stage": "final",
			"index": i,
			"model": finalModel,
		})
		finalReq := fusionFinalRequest(req, finalModel, judgeJSON, synthesisPanel, config)
		finalReq.Stream = true
		idempotencyKey := requestID + ":final"
		if i > 0 {
			idempotencyKey = fmt.Sprintf("%s:final:%d", requestID, i)
		}
		var contentCommitted bool
		baseObserver := adapter.StreamObserver(nil)
		if observerFactory != nil {
			baseObserver = observerFactory("final", i, finalModel)
		}
		visibleFilter := newFusionVisibleStreamFilter(
			func(text string) {
				if text == "" {
					return
				}
				if baseObserver != nil {
					baseObserver(adapter.StreamDelta{Type: "text_delta", Text: text})
				}
				contentCommitted = true
				_ = writeFusionStreamDelta(streamW, requestID, responseModel, created, map[string]any{"content": text}, "")
			},
			func(text string) {
				if text == "" {
					return
				}
				if baseObserver != nil {
					baseObserver(adapter.StreamDelta{Type: "thinking_delta", Text: text})
				}
				if req.ExcludeReasoning {
					return
				}
				_ = writeFusionStreamDelta(streamW, requestID, responseModel, created, map[string]any{
					"reasoning_content": text,
					"thinking":          text,
				}, "")
			},
		)
		observer := func(delta adapter.StreamDelta) {
			switch delta.Type {
			case "text_delta":
				if delta.Text == "" {
					return
				}
				visibleFilter.Write(delta.Text)
			case "thinking_delta":
				if delta.Text == "" {
					return
				}
				if baseObserver != nil {
					baseObserver(delta)
				}
				if req.ExcludeReasoning {
					return
				}
				_ = writeFusionStreamDelta(streamW, requestID, responseModel, created, map[string]any{
					"reasoning_content": delta.Text,
					"thinking":          delta.Text,
				}, "")
			default:
				if baseObserver != nil {
					baseObserver(delta)
				}
			}
		}
		final, err := runFusionCallValidatedObserved(
			ctx,
			br,
			finalReq,
			trGateway,
			secretCache,
			bearer,
			"fusion.final",
			idempotencyKey,
			requestLogID,
			originalInput,
			true,
			fusionValidateFinalResult,
			true,
			observer,
			true,
		)
		if err != nil {
			lastErr = err
			_ = writeFusionStreamEvent(streamW, requestID, req.Model, created, map[string]any{
				"event": "final.failed",
				"stage": "final",
				"index": i,
				"model": finalModel,
				"error": publicOrchestrationErrorText(err),
			})
			if contentCommitted {
				return err
			}
			if !fusionCanTryNextFuser(ctx, config, err) {
				return err
			}
			continue
		}
		visibleFilter.Flush()
		_ = writeFusionStreamEvent(streamW, requestID, req.Model, created, map[string]any{
			"event":  "final.done",
			"stage":  "final",
			"index":  i,
			"model":  finalModel,
			"detail": fusionCallDetails(final),
		})
		if err := writeFusionStreamToolCalls(streamW, requestID, responseModel, created, final.Result.ToolCalls); err != nil {
			return err
		}
		if err := writeOrchestrationSources(streamW, req, final.Result); err != nil {
			return err
		}
		if err := writeFusionStreamDelta(streamW, requestID, responseModel, created, map[string]any{}, fusionFinishReason(final.Result)); err != nil {
			return err
		}
		if chatIncludeUsage(req) || answersResponses(req) {
			details := fusionResponseDetails(config, panel, judges, []fusionCallResult{final}, responseModel, publicCallModel(final, final.Model))
			totalIn, totalOut := fusionUsageTotals(panel, judges, final)
			usageResult := final
			usageResult.InputTokens = totalIn
			usageResult.OutputTokens = totalOut
			usageResult.Result.Usage = fusionAggregateStreamUsage(totalIn, totalOut, panel, judges, []fusionCallResult{final})
			if err := writeFusionStreamUsage(streamW, requestID, responseModel, created, usageResult, fusionTotalCostMicrodollars(panel, judges, []fusionCallResult{final}), fusionProviderUsage(details)); err != nil {
				return err
			}
		}
		_, err = streamW.Write([]byte("data: [DONE]\n\n"))
		return err
	}
	if lastErr != nil {
		return lastErr
	}
	return &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth final models produced no streaming answer", Context: "fusion.final"}
}

func serveFusionFinalStreamingAttempt(
	ctx context.Context,
	conn io.Writer,
	br llm.Client,
	req *types.OpenAIChatRequest,
	anthropicReq *types.AnthropicMessagesRequest,
	invokeOptions []llm.InvokeOptions,
	trGateway *trustedrouter.Client,
	authorization *trustedrouter.Authorization,
	secretCache *byokcache.Cache,
	requestStarted time.Time,
	originalInput any,
	requestLogID string,
	useLongLastCandidateBudget bool,
) (bool, error) {
	ctx = streamhttp.WithFusionTimeout(ctx)
	responseID := newRequestID()
	pr, pw := io.Pipe()
	selectedRoute := newSelectedRouteTracker()
	providerReq := *req
	go invokeProviderStream(ctx, br, &providerReq, anthropicReq, pw, invokeOptions, trGateway != nil && trGateway.Enabled(), authorization, selectedRoute, requestLogID, useLongLastCandidateBudget, false)

	first := make([]byte, 4096)
	var n int
	var err error
	for n == 0 && err == nil {
		n, err = pr.Read(first)
	}
	if err != nil {
		refundFusionCallAfter(ctx, trGateway, authorization, 502, "provider_error", time.Since(requestStarted).Seconds(), req.Metadata)
		_ = pr.Close()
		return false, &fusionRefundedProviderError{err: markHiddenUpstreamError(err, authorization)}
	}
	requestedModel := req.Model
	streamModel := selectedRoute.Model(req.Model, authorization)
	if streamModel != "" {
		req.Model = streamModel
	}
	// req.Model now names what served the step, for settlement. A route that
	// hides that publishes only its public name (else the model this step
	// asked for) and a neutral service tier.
	hidden := hidesUpstreamIdentity(authorization)
	publicModel := req.Model
	var streamControl *adapter.StreamControl
	if hidden {
		publicModel = publicResponseModel(requestedModel, req.Model, authorization)
		streamControl = &adapter.StreamControl{HideUpstreamIdentity: true}
	}
	if err := writeResponseHead(conn, 200, "text/event-stream"); err != nil {
		// The client went away before the head was written: nothing was
		// delivered, so close the hold instead of leaving it to expire.
		refundFusionCallAfter(ctx, trGateway, authorization, 499, "client_write_failed", time.Since(requestStarted).Seconds(), req.Metadata)
		_ = pr.Close()
		return true, err
	}

	chunkW := newChunkedWriter(conn)
	defer closeStream(chunkW)
	statsW := newStreamStatsWriter(chunkW)
	reader := io.MultiReader(bytes.NewReader(first[:n]), pr)
	result, err := adapter.TransformStreamCaptureControlled(reader, statsW, responseID, publicModel, chatIncludeUsage(req), nil, nil, adapter.WithReasoningVisibility(streamControl, req.ExcludeReasoning))
	if err != nil {
		fmt.Fprintf(os.Stderr, "enclave.transform_stream_failed model=%q err=%v\n", req.Model, errorClass(err))
		refundFusionCallAfter(ctx, trGateway, authorization, 502, "provider_error", time.Since(requestStarted).Seconds(), req.Metadata)
		if statsW.BytesWritten() == 0 {
			_ = writeStreamingProviderError(statsW, "chat.completions", responseID, publicModel, err, hidden)
		}
		return true, err
	}
	inputTokens, outputTokens, usageEstimated := tokensForSettlement(
		result,
		trustedrouter.EstimateInputTokens(req),
		trustedrouter.EstimateOutputTokens(adapter.ResponsesOutputForUsage(result)),
		selectedRoute.Model(req.Model, authorization),
		req, authorization, selectedRoute.Endpoint("", authorization),
	)
	usage := trustedrouter.Usage{
		RequestID:         responseID,
		InputTokens:       inputTokens,
		OutputTokens:      outputTokens,
		ElapsedSeconds:    maxDurationSeconds(time.Since(requestStarted), 0.001),
		FirstTokenSeconds: statsW.FirstWriteSeconds(requestStarted),
		UsageEstimated:    usageEstimated,
		FinishReason:      result.FinishReason,
		Streamed:          true,
		RouteType:         partnerInternalBillingRoute(req, "fusion.final"),
		SelectedModel:     selectedRoute.Model(req.Model, authorization),
		SelectedEndpoint:  selectedRoute.Endpoint("", authorization),
		User:              req.User,
		SessionID:         req.SessionID,
		Trace:             req.Trace,
		Metadata:          req.Metadata,
	}
	applyUsageAttribution(&usage, req)
	applyCacheUsage(&usage, result)
	settleCtx, cancelSettle := finalizeContext(ctx)
	_, settleErr := settleAndBroadcast(settleCtx, trGateway, authorization, secretCache, usage, req, originalInput, adapter.ResponsesOutputForUsage(result))
	cancelSettle()
	if settleErr != nil {
		fmt.Fprintf(os.Stderr,
			"enclave.stream_settle_failed request_log_id=%q request_id=%q model=%q route_type=%q err=%v\n",
			requestLogID,
			responseID,
			req.Model,
			"fusion.final",
			settleErr,
		)
		settlementRetries.Enqueue(settlementRetryJob{
			cause:         settleErr,
			trGateway:     trGateway,
			authorization: authorization,
			usage:         usage,
			requestLogID:  requestLogID,
			clientContext: trustedrouter.ClientContextFromContext(ctx),
		})
	}
	_ = chunkW.Complete()
	return true, nil
}

func writeFusionChatCompletionResponse(
	w io.Writer,
	req *types.OpenAIChatRequest,
	requestID string,
	model string,
	result adapter.StreamResult,
	reasoning string,
	inputTokens int,
	outputTokens int,
	usage *adapter.StreamUsage,
	created int64,
	details map[string]any,
) error {
	var body bytes.Buffer
	if err := writeOrchestrationBody(
		&body,
		req,
		requestID,
		model,
		result,
		reasoning,
		inputTokens,
		outputTokens,
		usage,
		created,
	); err != nil {
		return err
	}
	if len(details) == 0 {
		_, err := w.Write(body.Bytes())
		return err
	}
	var payload map[string]any
	if err := json.Unmarshal(body.Bytes(), &payload); err != nil {
		return err
	}
	payload["trustedrouter"] = map[string]any{orchestrationDetailKey(details, trustedRouterSynthModel): details}
	if usage, ok := payload["usage"].(map[string]any); ok {
		if cost, ok := fusionCostMicrodollars(details); ok {
			usage["cost_microdollars"] = cost
		}
		if providerUsage := fusionProviderUsage(details); len(providerUsage) > 0 {
			usage["provider_usage"] = providerUsage
			applyUsageProviderSummary(usage, providerUsage)
		}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = w.Write(encoded)
	return err
}

func writeFusionStreamEvent(w io.Writer, requestID string, model string, created int64, event map[string]any) error {
	chunk := map[string]any{
		"id":            requestID,
		"object":        "chat.completion.chunk",
		"created":       created,
		"model":         model,
		"choices":       []map[string]any{},
		"trustedrouter": map[string]any{"synth": event},
	}
	body, err := json.Marshal(chunk)
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte("data: ")); err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	_, err = w.Write([]byte("\n\n"))
	return err
}

// maxDeltaText is the most that one delta of a chat stream says. JSON can make six
// bytes of one, and thoughts are in their delta twice. So a delta always fits in
// the longest line that the relay of /v1/responses reads. Tests lower it.
var maxDeltaText = adapter.MaxSSEBlockBytes / 16

// cutDeltaText returns what one delta says of text, and the rest. It cuts between
// two letters.
func cutDeltaText(text string) (first, rest string) {
	if len(text) <= maxDeltaText {
		return text, ""
	}
	end := maxDeltaText
	for end > maxDeltaText-utf8.UTFMax && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end], text[end:]
}

// cutDelta returns delta, or the deltas to send for it if its text is too long.
func cutDelta(delta map[string]any) (first, rest map[string]any) {
	first = delta
	for name, value := range delta {
		text, _ := value.(string)
		if len(text) <= maxDeltaText {
			continue
		}
		if rest == nil {
			first, rest = maps.Clone(delta), map[string]any{}
		}
		first[name], rest[name] = cutDeltaText(text)
	}
	return first, rest
}

func writeFusionStreamDelta(w io.Writer, requestID string, model string, created int64, delta map[string]any, finishReason string) error {
	delta, rest := cutDelta(delta)
	if rest != nil {
		if err := writeFusionStreamDelta(w, requestID, model, created, delta, ""); err != nil {
			return err
		}
		return writeFusionStreamDelta(w, requestID, model, created, rest, finishReason)
	}
	var finish any
	if finishReason != "" {
		finish = finishReason
	}
	chunk := map[string]any{
		"id":      requestID,
		"object":  "chat.completion.chunk",
		"created": created,
		"model":   model,
		"choices": []map[string]any{{
			"index":         0,
			"delta":         delta,
			"finish_reason": finish,
		}},
	}
	body, err := json.Marshal(chunk)
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte("data: ")); err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	_, err = w.Write([]byte("\n\n"))
	return err
}

func writeFusionStreamToolCalls(w io.Writer, requestID string, model string, created int64, toolCalls []types.ToolCall) error {
	for i, call := range toolCalls {
		id := strings.TrimSpace(call.ID)
		if id == "" {
			id = strings.TrimSpace(call.CallID)
		}
		if id == "" {
			id = fmt.Sprintf("call_%d", i+1)
		}
		arguments, rest := cutDeltaText(call.Arguments)
		delta := map[string]any{
			"tool_calls": []map[string]any{{
				"index": i,
				"id":    id,
				"type":  "function",
				"function": map[string]any{
					"name":      call.Name,
					"arguments": arguments,
				},
			}},
		}
		if err := writeFusionStreamDelta(w, requestID, model, created, delta, ""); err != nil {
			return err
		}
		for rest != "" {
			arguments, rest = cutDeltaText(rest)
			delta := map[string]any{"tool_calls": []map[string]any{{"index": i, "function": map[string]any{"arguments": arguments}}}}
			if err := writeFusionStreamDelta(w, requestID, model, created, delta, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeFusionStreamAnswer writes an answer that is whole already: its text, its
// calls and its sources.
func writeFusionStreamAnswer(w io.Writer, req *types.OpenAIChatRequest, requestID string, model string, created int64, result adapter.StreamResult) error {
	if result.Text != "" {
		if err := writeFusionStreamDelta(w, requestID, model, created, map[string]any{"content": result.Text}, ""); err != nil {
			return err
		}
	}
	if err := writeFusionStreamToolCalls(w, requestID, model, created, result.ToolCalls); err != nil {
		return err
	}
	return writeOrchestrationSources(w, req, result)
}

// fusionFinishReason is what a stream gives as the reason for its end. An answer
// that was cut off says so, also if that was within a call.
func fusionFinishReason(result adapter.StreamResult) string {
	if len(result.ToolCalls) > 0 && (result.FinishReason == "" || result.FinishReason == "stop") {
		return "tool_calls"
	}
	return result.FinishReason
}

func writeFusionStreamUsage(w io.Writer, requestID string, model string, created int64, result fusionCallResult, totalCostMicrodollars int, providerUsage ...map[string]any) error {
	usage := map[string]any{
		"prompt_tokens":     result.InputTokens,
		"completion_tokens": result.OutputTokens,
		"total_tokens":      result.InputTokens + result.OutputTokens,
	}
	if totalCostMicrodollars > 0 {
		usage["cost_microdollars"] = totalCostMicrodollars
	}
	if len(providerUsage) > 0 && len(providerUsage[0]) > 0 {
		usage["provider_usage"] = providerUsage[0]
		if searches, ok := providerUsage[0]["web_search_call_count"]; ok {
			usage["server_tool_use"] = map[string]any{"web_search_requests": searches}
		}
		applyUsageProviderSummary(usage, providerUsage[0])
	}
	if result.Result.Usage != nil && result.Result.Usage.ReasoningTokens > 0 {
		usage["completion_tokens_details"] = map[string]any{
			"reasoning_tokens": result.Result.Usage.ReasoningTokens,
		}
	}
	if result.Result.Usage != nil && result.Result.Usage.CacheReadInputTokens > 0 {
		usage["prompt_tokens_details"] = map[string]any{
			"cached_tokens": result.Result.Usage.CacheReadInputTokens,
		}
	}
	chunk := map[string]any{
		"id":      requestID,
		"object":  "chat.completion.chunk",
		"created": created,
		"model":   model,
		"choices": []map[string]any{},
		"usage":   usage,
	}
	if totalCostMicrodollars > 0 {
		key := "synth"
		if len(providerUsage) > 0 && len(providerUsage[0]) > 0 {
			key = orchestrationDetailKey(providerUsage[0], trustedRouterSynthModel)
		}
		chunk["trustedrouter"] = map[string]any{key: map[string]any{
			"cost_microdollars": totalCostMicrodollars,
		}}
	}
	body, err := json.Marshal(chunk)
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte("data: ")); err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	_, err = w.Write([]byte("\n\n"))
	return err
}

func writeFusionStreamError(w io.Writer, requestID string, model string, created int64, err error) error {
	if err == nil {
		return nil
	}
	if writeErr := writeFusionStreamEvent(w, requestID, model, created, map[string]any{
		"event": "synth.error",
		"error": publicOrchestrationErrorText(err),
	}); writeErr != nil {
		return writeErr
	}
	_, writeErr := w.Write([]byte("data: [DONE]\n\n"))
	return writeErr
}

func authorizeFusionCall(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	trGateway *trustedrouter.Client,
	secretCache *byokcache.Cache,
	bearer string,
	routeType string,
	idempotencyKey string,
) (*trustedrouter.Authorization, []llm.InvokeOptions, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if strings.HasPrefix(routeType, "fusion.") && routeType != "fusion.final" {
		if req.MaxTokens == nil || *req.MaxTokens <= 0 {
			req.MaxTokens = fusionInnerMaxTokens(0)
		}
		if limit := trGateway.CachedModelOutputLimit(req.Model); limit > 0 && limit < *req.MaxTokens {
			req.MaxTokens = &limit
		}
	}
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		// Every explicit inner allowance includes thinking, regardless of route.
		// In particular, keep the caller's final-answer cap instead of raising
		// it to accommodate inherited reasoning. Unset final limits stay unset.
		adapter.ConstrainReasoningBudget(req, *req.MaxTokens)
		req.MaxCompletionTokens = nil
		req.MaxOutputTokens = nil
	}
	subReq := *req
	if err := constrainLongContextComboRoute(&subReq); err != nil {
		return nil, nil, err
	}
	subReq.IdempotencyKey = partnerInternalIdempotencyKey(req, idempotencyKey)
	billingRoute := partnerInternalBillingRoute(req, routeType)
	authz, err := trGateway.AuthorizeWithRoute(ctx, bearer, &subReq, billingRoute)
	if err != nil {
		// A model-specific authorization miss (including a hard privacy floor
		// leaving no eligible endpoint) should advance an orchestration fallback
		// list. Authentication, credit, budget, rate-limit, and malformed-request
		// failures remain terminal.
		return nil, nil, fusionClassifyAuthorizationError(err)
	}
	handedOver, started := false, time.Now()
	defer func() {
		if !handedOver {
			refundUnclosedHold(ctx, trGateway, authz, routeType, started, req.Metadata)
		}
	}()
	options, err := invokeOptionsForAuthorization(ctx, secretCache, authz)
	if err != nil {
		refundFusionCallAfter(ctx, trGateway, authz, 502, "byok_secret_error", 0.001, req.Metadata)
		// Key resolution errors name the route's endpoints, so a hidden
		// route's are marked while its authorization is at hand.
		return authz, nil, markHiddenUpstreamError(err, authz)
	}
	if err := validateLongContextComboOptions(&subReq, options); err != nil {
		refundFusionCallAfter(ctx, trGateway, authz, 502, "combo_route_integrity_error", 0.001, req.Metadata)
		return authz, nil, err
	}
	options, err = constrainDecisionOptions(&subReq, options)
	if err != nil {
		refundFusionCallAfter(ctx, trGateway, authz, 502, "decide_host_pin_violation", 0.001, req.Metadata)
		return authz, nil, err
	}
	handedOver = true
	return authz, options, nil
}

func fusionPanelRequest(req *types.OpenAIChatRequest, model string, index int, maxCompletionTokens int, panelPrompt string, builtInPrompt ...string) *types.OpenAIChatRequest {
	out := cloneChatRequest(req)
	out.Model = model
	out.Models = nil
	forceFusionThroughputRouting(out)
	out.Stream = false
	// Give each panel member the caller's function tools (minus the
	// trustedrouter:synth config entry) so they can actually propose tool calls.
	// Without this the panel was tool-blind and only ever produced text, so the
	// select strategies (first_non_refusal / first_success) could never surface a
	// tool call — a tool-use request silently lost its tools. The first
	// non-refusal panel member still wins as before; now that answer may itself
	// be a tool call, which passes straight through.
	out.Tools = stripFusionToolEntries(req.Tools)
	if len(out.Tools) == 0 {
		out.ToolChoice = nil
	}
	out.Plugins = nil
	out.ResponseFormat = nil
	out.MaxTokens = fusionInnerMaxTokens(maxCompletionTokens)
	basePrompt := ""
	if len(builtInPrompt) > 0 {
		basePrompt = strings.TrimSpace(builtInPrompt[0])
	}
	if basePrompt == "" {
		basePrompt = "Answer the request independently and return only the visible answer."
	}
	system := fmt.Sprintf("You are TrustedRouter Synth panel member %d.\n\n%s", index+1, basePrompt)
	if len(out.Tools) > 0 {
		system += "\n\nIf the next correct step is a provided function call, emit the tool call directly instead of describing it."
	}
	if custom := strings.TrimSpace(panelPrompt); custom != "" {
		system += "\n\nAdditional caller panel instructions:\n" + custom
	}
	out.Messages = prependSystem(req.Messages, system)
	out.Metadata = fusionMetadata(req.Metadata, "panel", model)
	return out
}

func fusionJudgeRequest(req *types.OpenAIChatRequest, model string, panel []fusionCallResult, maxCompletionTokens int) *types.OpenAIChatRequest {
	out := cloneChatRequest(req)
	out.Model = model
	out.Models = nil
	forceFusionThroughputRouting(out)
	out.Stream = false
	out.Tools = nil
	out.ToolChoice = nil
	out.Plugins = nil
	out.ResponseFormat = map[string]any{"type": "json_object"}
	out.MaxTokens = fusionInnerMaxTokens(maxCompletionTokens)
	out.Messages = []types.OpenAIChatMessage{
		{
			Role:    "system",
			Content: "You are the TrustedRouter Synth judge. Compare panel responses and return compact JSON with keys consensus, contradictions, partial_coverage, unique_insights, blind_spots, and final_guidance. Do not write the final answer. Return only JSON; do not include chain-of-thought, hidden reasoning, or <think> blocks.",
		},
		{
			Role:    "user",
			Content: fusionJudgePrompt(req, panel),
		},
	}
	out.Metadata = fusionMetadata(req.Metadata, "judge", model)
	return out
}

func fusionFinalRequest(req *types.OpenAIChatRequest, model string, judgeJSON string, panel []fusionCallResult, config fusionConfig) *types.OpenAIChatRequest {
	out := cloneChatRequest(req)
	out.Model = model
	out.Models = nil
	forceFusionThroughputRouting(out)
	out.Stream = false
	out.Plugins = nil
	out.Tools = stripFusionToolEntries(out.Tools)
	out.Messages = append([]types.OpenAIChatMessage{}, req.Messages...)
	instruction := strings.TrimSpace(config.BuiltInFinalPrompt)
	if instruction == "" {
		instruction = "Use the panel answers as evidence and the judge analysis as guidance to answer the original request. Return only the final visible answer."
	}
	if len(out.Tools) > 0 {
		instruction += "\n\nIf the next correct action is a provided function call, emit the tool call directly instead of describing it in text. Return visible text only when no tool call is needed."
	}
	if custom := strings.TrimSpace(config.SynthesisPrompt); custom != "" {
		instruction += "\n\nAdditional caller synthesis instructions:\n" + custom
	}
	out.Messages = append(out.Messages, types.OpenAIChatMessage{
		Role:    "user",
		Content: instruction + "\n\n" + fusionPanelEvidence(panel) + "\n\nJudge analysis JSON:\n" + judgeJSON,
	})
	out.Metadata = fusionMetadata(req.Metadata, "final", model)
	fusionMarkSynthCodeRequest(out, config.CodeModel)
	return out
}

func fusionPanelEvidence(panel []fusionCallResult) string {
	var b strings.Builder
	b.WriteString("Panel answers:\n")
	for i, item := range panel {
		model := item.Model
		if model == "" && item.Authorization != nil {
			model = item.Authorization.Model
		}
		text := strings.TrimSpace(item.Result.Text)
		// Surface each panel member's ACTUAL tool calls (name + arguments) so the
		// judge can compare them and the final synthesizer can fuse/emit the best
		// one. Previously these were flattened to a content-free "[returned tool
		// calls]" placeholder, which made synthesis blind to the panel's tool-use
		// decisions (the synthesizer then chose a tool call essentially alone).
		if tc := fusionToolCallsText(item.Result.ToolCalls); tc != "" {
			if text != "" {
				text += "\n" + tc
			} else {
				text = tc
			}
		}
		fmt.Fprintf(&b, "\n[%d] model=%s\n%s\n", i+1, model, text)
	}
	return b.String()
}

func fusionResponseDetails(
	config fusionConfig,
	panel []fusionCallResult,
	judgeAttempts []fusionCallResult,
	finalAttempts []fusionCallResult,
	routerModel string,
	selectedModel string,
) map[string]any {
	details := map[string]any{
		"router":             routerModel,
		"primitive":          fusionPrimitiveForMode(config.Mode),
		"preset":             config.Preset,
		"selection_strategy": config.SelectionStrategy,
		"selected_model":     selectedModel,
		"panel":              fusionCallDetailsList(panel),
		"note":               "Panel entries include raw provider thinking/output when the provider returns it.",
	}
	if cost := fusionTotalCostMicrodollars(panel, judgeAttempts, finalAttempts); cost > 0 {
		details["cost_microdollars"] = cost
	}
	if len(judgeAttempts) > 0 {
		details["judge_attempts"] = fusionCallDetailsList(judgeAttempts)
		details["judge"] = fusionCallDetails(judgeAttempts[len(judgeAttempts)-1])
	}
	if len(finalAttempts) > 0 {
		details["final_attempts"] = fusionCallDetailsList(finalAttempts)
	}
	return details
}

func fusionTotalCostMicrodollars(groups ...[]fusionCallResult) int {
	total := 0
	for _, items := range groups {
		for _, item := range items {
			total += orchestrationCallCostMicrodollars(item)
		}
	}
	return total
}

func orchestrationCallCostMicrodollars(item fusionCallResult) int {
	if total, ok := nestedOrchestrationCostMicrodollars(item.Orchestration); ok {
		return total
	}
	if item.SettlementResult != nil {
		return item.SettlementResult.CostMicrodollars
	}
	return 0
}

func nestedOrchestrationCostMicrodollars(orchestration map[string]any) (int, bool) {
	total := 0
	found := false
	for _, raw := range orchestration {
		details, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		cost, ok := fusionCostMicrodollars(details)
		if !ok {
			continue
		}
		total += cost
		found = true
	}
	return total, found
}

func fusionCostMicrodollars(details map[string]any) (int, bool) {
	if details == nil {
		return 0, false
	}
	switch value := details["cost_microdollars"].(type) {
	case int:
		return value, value > 0
	case int64:
		return int(value), value > 0
	case float64:
		if value > 0 && value == float64(int(value)) {
			return int(value), true
		}
	}
	return 0, false
}

func fusionCallDetailsList(items []fusionCallResult) []map[string]any {
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		out = append(out, fusionCallDetails(item))
	}
	return out
}

func fusionCallDetails(item fusionCallResult) map[string]any {
	model := item.Model
	if model == "" && item.Authorization != nil {
		model = item.Authorization.Model
	}
	endpoint := item.Endpoint
	if endpoint == "" && item.Authorization != nil {
		endpoint = item.Authorization.EndpointID
	}
	visibleAnswer := item.Result.Text
	if item.PublicText != "" {
		visibleAnswer = item.PublicText
	}
	detail := map[string]any{
		"model":          model,
		"endpoint":       endpoint,
		"route_type":     item.RouteType,
		"finish_reason":  item.Result.FinishReason,
		"visible_answer": strings.TrimSpace(visibleAnswer),
		"input_tokens":   item.InputTokens,
		"output_tokens":  item.OutputTokens,
	}
	// The host that answered: after a fallback it is not the one authorized first.
	if item.Provider != "" {
		detail["provider"] = item.Provider
	} else if item.Authorization != nil && item.Authorization.Provider != "" {
		detail["provider"] = item.Authorization.Provider
	}
	if item.ElapsedMS > 0 {
		detail["elapsed_ms"] = item.ElapsedMS
	}
	if item.UsageEstimated {
		detail["usage_estimated"] = true
	}
	if item.Rescue != nil {
		detail["overthinking_rescue"] = true
		detail["overthinking_route_type"] = item.Rescue.RouteType
		detail["overthinking_model"] = item.Rescue.Model
		detail["aborted_thinking_tokens"] = item.Rescue.ThinkingTokens
		if text := strings.TrimSpace(item.Rescue.Thinking); text != "" && !item.ExcludeReasoning {
			detail["aborted_thinking"] = text
		}
	}
	if raw := strings.TrimSpace(item.RawText); raw != "" && raw != strings.TrimSpace(item.Result.Text) && !item.ExcludeReasoning {
		detail["raw_output"] = raw
	}
	if len(item.Result.Thinking) > 0 && !item.ExcludeReasoning {
		thinking := make([]map[string]any, 0, len(item.Result.Thinking))
		for _, block := range item.Result.Thinking {
			entry := map[string]any{"text": block.Text}
			if block.Signature != "" {
				entry["signature"] = block.Signature
			}
			thinking = append(thinking, entry)
		}
		detail["thinking"] = thinking
	}
	if item.Result.Usage != nil {
		if item.Result.Usage.ReasoningTokens > 0 {
			detail["reasoning_tokens"] = item.Result.Usage.ReasoningTokens
		}
		if item.Result.Usage.CacheReadInputTokens > 0 {
			detail["cache_read_input_tokens"] = item.Result.Usage.CacheReadInputTokens
		}
		if item.Result.Usage.CacheCreationInputTokens > 0 {
			detail["cache_creation_input_tokens"] = item.Result.Usage.CacheCreationInputTokens
		}
	}
	if len(item.Result.ToolCalls) > 0 {
		detail["tool_calls"] = item.Result.ToolCalls
	}
	if item.SettlementResult != nil {
		detail["generation_id"] = item.SettlementResult.GenerationID
		detail["cost_microdollars"] = item.SettlementResult.CostMicrodollars
	}
	if len(item.Orchestration) > 0 {
		detail["orchestration"] = item.Orchestration
	}
	redactHiddenCallDetail(detail, item.publicAuthorization())
	return detail
}

// fusionToolCallsText renders a panel member's tool calls as readable
// `name(arguments)` evidence for the judge and synthesizer prompts.
func fusionToolCallsText(calls []types.ToolCall) string {
	if len(calls) == 0 {
		return ""
	}
	parts := make([]string, 0, len(calls))
	for _, c := range calls {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			continue
		}
		args := strings.TrimSpace(c.Arguments)
		if args == "" {
			args = "{}"
		}
		parts = append(parts, fmt.Sprintf("%s(%s)", name, args))
	}
	if len(parts) == 0 {
		return ""
	}
	return "Proposed tool call(s): " + strings.Join(parts, ", ")
}

func fusionJudgePrompt(req *types.OpenAIChatRequest, panel []fusionCallResult) string {
	var b strings.Builder
	b.WriteString("Original request summary:\n")
	b.WriteString(chatMessagesText(req.Messages))
	b.WriteString("\n\nPanel responses:\n")
	b.WriteString(strings.TrimPrefix(fusionPanelEvidence(panel), "Panel answers:\n"))
	return b.String()
}

func chatMessagesText(messages []types.OpenAIChatMessage) string {
	var parts []string
	for _, message := range messages {
		text := strings.TrimSpace(types.ContentText(message.Content))
		if text == "" && types.ContentImageCount(message.Content) > 0 {
			text = "[non-text image content]"
		}
		if text == "" {
			continue
		}
		parts = append(parts, strings.ToUpper(message.Role)+": "+text)
	}
	return strings.Join(parts, "\n")
}

func prependSystem(messages []types.OpenAIChatMessage, system string) []types.OpenAIChatMessage {
	out := make([]types.OpenAIChatMessage, 0, len(messages)+1)
	out = append(out, types.OpenAIChatMessage{Role: "system", Content: system})
	out = append(out, messages...)
	return out
}

func cloneChatRequest(req *types.OpenAIChatRequest) *types.OpenAIChatRequest {
	out := *req
	out.Messages = append([]types.OpenAIChatMessage{}, req.Messages...)
	out.Models = append([]string{}, req.Models...)
	out.Tools = append([]any{}, req.Tools...)
	out.Plugins = append([]any{}, req.Plugins...)
	out.InternalPreferredProviders = append(
		[]string{},
		req.InternalPreferredProviders...,
	)
	out.Provider = cloneProviderRouting(req.Provider)
	if req.Metadata != nil {
		out.Metadata = map[string]any{}
		for k, v := range req.Metadata {
			out.Metadata[k] = v
		}
	}
	if req.Trace != nil {
		out.Trace = map[string]any{}
		for k, v := range req.Trace {
			out.Trace[k] = v
		}
	}
	return &out
}

func cloneProviderRouting(provider *types.ProviderRouting) *types.ProviderRouting {
	if provider == nil {
		return nil
	}
	out := *provider
	out.Order = append(types.StringList{}, provider.Order...)
	out.Only = append(types.StringList{}, provider.Only...)
	out.Ignore = append(types.StringList{}, provider.Ignore...)
	out.Quantizations = append(types.StringList{}, provider.Quantizations...)
	if provider.MaxPrice != nil {
		out.MaxPrice = map[string]any{}
		for k, v := range provider.MaxPrice {
			out.MaxPrice[k] = v
		}
	}
	return &out
}

func forceFusionThroughputRouting(req *types.OpenAIChatRequest) {
	if req.Provider == nil {
		req.Provider = &types.ProviderRouting{}
	}
	// Partner routes can prefer one provider without making it mandatory. The
	// control plane keeps all unlisted providers as fallbacks.
	if len(req.InternalPreferredProviders) > 0 {
		req.Provider.Order = append(
			types.StringList{},
			req.InternalPreferredProviders...,
		)
		allowFallbacks := true
		req.Provider.AllowFallbacks = &allowFallbacks
		req.Provider.Usage = "credits"
	} else if req.Provider.AllowFallbacks == nil || *req.Provider.AllowFallbacks {
		// Synth and Synth Code execute several internal model calls. Each
		// internal model should use the fastest healthy provider endpoint by
		// default. provider.order would override sort=throughput, so clear it.
		// With fallbacks off it stays: the control plane then gives each model
		// the first host on the caller's list, as it does outside a panel, and
		// not a faster one the caller left out.
		req.Provider.Order = nil
	}
	req.Provider.Sort = "throughput"
}

type fusionOverthinkingSettings struct {
	enabled         bool
	allowRescue     bool
	thresholdTokens int
}

func fusionOverthinkingConfig(model string, routeType string, allowRescue bool, synthCode bool) fusionOverthinkingSettings {
	if !synthCode || !fusionIsGLM52(model) {
		return fusionOverthinkingSettings{}
	}
	switch routeType {
	case "fusion.panel":
		return fusionOverthinkingSettings{enabled: true, allowRescue: allowRescue, thresholdTokens: fusionPanelThinkingTokenBudget}
	case "fusion.final":
		return fusionOverthinkingSettings{enabled: true, allowRescue: allowRescue, thresholdTokens: fusionFinalThinkingTokenBudget}
	default:
		return fusionOverthinkingSettings{}
	}
}

func fusionMarkSynthCodeRequest(req *types.OpenAIChatRequest, enabled bool) {
	if req == nil || !enabled {
		return
	}
	if req.Metadata == nil {
		req.Metadata = map[string]any{}
	}
	req.Metadata[fusionSynthCodeMetadataKey] = true
}

func fusionIsSynthCodeSubrequest(req *types.OpenAIChatRequest) bool {
	if req == nil || req.Metadata == nil {
		return false
	}
	value, _ := req.Metadata[fusionSynthCodeMetadataKey].(bool)
	return value
}

func fusionIsGLM52(model string) bool {
	normalized := strings.ToLower(strings.TrimSpace(model))
	normalized = strings.ReplaceAll(normalized, "_", "-")
	return strings.Contains(normalized, "glm-5.2") ||
		strings.Contains(normalized, "glm5.2") ||
		strings.Contains(normalized, "glm-5-2") ||
		strings.Contains(normalized, "glm52")
}

func fusionOverthinkingRescueRequest(req *types.OpenAIChatRequest, routeType string, reasoning string) *types.OpenAIChatRequest {
	out := cloneChatRequest(req)
	out.Messages = append(out.Messages, types.OpenAIChatMessage{
		Role: "user",
		Content: "Previous reasoning from the stopped attempt:\n" +
			strings.TrimSpace(reasoning) +
			"\n\n" + fusionOverthinkingRescueInstruction,
	})
	out.Metadata = fusionMetadata(out.Metadata, routeType+".rescue", out.Model)
	maxTokens := fusionPanelRescueMaxTokens
	if routeType == "fusion.final" {
		maxTokens = fusionFinalRescueMaxTokens
	}
	if out.MaxTokens == nil || *out.MaxTokens <= 0 || *out.MaxTokens > maxTokens {
		value := maxTokens
		out.MaxTokens = &value
	}
	return out
}

type fusionOverthinkingGuard struct {
	mu              sync.Mutex
	thresholdTokens int
	base            adapter.StreamObserver
	abort           func()
	abortOnce       sync.Once
	rawText         strings.Builder
	nativeThinking  strings.Builder
	productive      bool
	tripped         bool
	thinkingTokens  int
}

func newFusionOverthinkingGuard(thresholdTokens int, base adapter.StreamObserver, abort func()) *fusionOverthinkingGuard {
	return &fusionOverthinkingGuard{
		thresholdTokens: thresholdTokens,
		base:            base,
		abort:           abort,
	}
}

func (g *fusionOverthinkingGuard) Observe(delta adapter.StreamDelta) {
	if g == nil {
		return
	}
	if g.base != nil {
		g.base(delta)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch delta.Type {
	case "thinking_delta":
		if delta.Text != "" {
			g.nativeThinking.WriteString(delta.Text)
		}
	case "input_json_delta":
		if strings.TrimSpace(delta.Text) != "" {
			g.productive = true
		}
	case "text_delta":
		if delta.Text != "" {
			g.rawText.WriteString(delta.Text)
			visible, _ := fusionSplitLiteralThinking(g.rawText.String())
			if strings.TrimSpace(visible) != "" {
				g.productive = true
			}
		}
	}
	g.checkLocked()
}

func (g *fusionOverthinkingGuard) checkLocked() {
	if g.tripped || g.productive || g.thresholdTokens <= 0 {
		return
	}
	tokens := trustedrouter.EstimateOutputTokens(g.reasoningLocked())
	g.thinkingTokens = tokens
	if tokens <= g.thresholdTokens {
		return
	}
	g.tripped = true
	g.abortOnce.Do(func() {
		if g.abort != nil {
			g.abort()
		}
	})
}

func (g *fusionOverthinkingGuard) Tripped() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.tripped
}

func (g *fusionOverthinkingGuard) Reasoning() string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reasoningLocked()
}

func (g *fusionOverthinkingGuard) ThinkingTokens() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.thinkingTokens > 0 {
		return g.thinkingTokens
	}
	return trustedrouter.EstimateOutputTokens(g.reasoningLocked())
}

func (g *fusionOverthinkingGuard) reasoningLocked() string {
	var parts []string
	if text := strings.TrimSpace(g.nativeThinking.String()); text != "" {
		parts = append(parts, text)
	}
	_, literal := fusionSplitLiteralThinking(g.rawText.String())
	if text := strings.TrimSpace(literal); text != "" {
		parts = append(parts, text)
	}
	return strings.Join(parts, "\n\n")
}

func fusionSplitLiteralThinking(text string) (string, string) {
	var visible strings.Builder
	var thinking strings.Builder
	pos := 0
	for pos < len(text) {
		start := indexThinkTag(text[pos:], "<think>")
		if start < 0 {
			visible.WriteString(text[pos:])
			break
		}
		start += pos
		visible.WriteString(text[pos:start])
		contentStart := start + len("<think>")
		end := indexThinkTag(text[contentStart:], "</think>")
		if end < 0 {
			thinking.WriteString(text[contentStart:])
			break
		}
		end += contentStart
		thinking.WriteString(text[contentStart:end])
		pos = end + len("</think>")
	}
	return visible.String(), thinking.String()
}

func fusionInnerMaxTokens(configured int) *int {
	value := fusionPanelReasoningTokens
	if configured > 0 {
		value = configured
	}
	return &value
}

func fusionMetadata(input map[string]any, stage string, model string) map[string]any {
	out := map[string]any{}
	for k, v := range input {
		out[k] = v
	}
	out["trustedrouter_router"] = "trustedrouter/synth"
	out["trustedrouter_fusion_stage"] = stage
	out["trustedrouter_fusion_model"] = model
	return out
}

// fusionCallPromptTokens returns a child call's FULL prompt token count for
// aggregated (display-only) orchestration usage. Anthropic reports InputTokens
// EXCLUSIVE of cache — 0 on a full cache hit — so its cache tokens are folded
// back in; OpenAI-compatible/Gemini counts already include the cached subset and
// pass through. This keeps aggregated public prompt_tokens >= cached_tokens.
// Per-child settlement billing is unaffected: it settles each call on its own
// uncached InputTokens + separately reported cache counts.
func fusionCallPromptTokens(item fusionCallResult) int {
	in := item.InputTokens
	if u := item.Result.Usage; u != nil && u.InputExcludesCache {
		in += u.CacheReadInputTokens + u.CacheCreationInputTokens
	}
	return in
}

func fusionUsageTotals(panel []fusionCallResult, judges []fusionCallResult, finals ...fusionCallResult) (int, int) {
	var inputs int
	var outputs int
	for _, final := range finals {
		inputs += fusionCallPromptTokens(final)
		outputs += final.OutputTokens
	}
	for _, item := range panel {
		inputs += fusionCallPromptTokens(item)
		outputs += item.OutputTokens
	}
	for _, item := range judges {
		inputs += fusionCallPromptTokens(item)
		outputs += item.OutputTokens
	}
	if inputs < 1 {
		inputs = 1
	}
	if outputs < 1 {
		outputs = 1
	}
	return inputs, outputs
}

func fusionAggregateStreamUsage(inputTokens int, outputTokens int, groups ...[]fusionCallResult) *adapter.StreamUsage {
	usage := adapter.StreamUsage{
		InputTokens:  inputTokens,
		OutputTokens: outputTokens,
	}
	hasProviderDetails := false
	for _, items := range groups {
		for _, item := range items {
			if item.Result.Usage == nil {
				continue
			}
			if item.Result.Usage.ReasoningTokens > 0 {
				usage.ReasoningTokens += item.Result.Usage.ReasoningTokens
				hasProviderDetails = true
			}
			if item.Result.Usage.CacheReadInputTokens > 0 {
				usage.CacheReadInputTokens += item.Result.Usage.CacheReadInputTokens
				hasProviderDetails = true
			}
			if item.Result.Usage.CacheCreationInputTokens > 0 {
				usage.CacheCreationInputTokens += item.Result.Usage.CacheCreationInputTokens
				hasProviderDetails = true
			}
			// The one-hour count only splits the cache writes summed above, so
			// it is not a provider detail by itself.
			if item.Result.Usage.CacheCreation1hInputTokens > 0 {
				usage.CacheCreation1hInputTokens += item.Result.Usage.CacheCreation1hInputTokens
			}
		}
	}
	if !hasProviderDetails {
		return nil
	}
	return &usage
}

func fusionPanelUsageTotals(panel []fusionCallResult) (int, int) {
	inputs := 0
	outputs := 0
	for _, item := range panel {
		inputs += fusionCallPromptTokens(item)
		outputs += item.OutputTokens
	}
	if inputs < 1 {
		inputs = 1
	}
	if outputs < 1 {
		outputs = 1
	}
	return inputs, outputs
}

func selectFusionPanelResult(panel []fusionCallResult, strategy string) (fusionCallResult, error) {
	if len(panel) == 0 {
		return fusionCallResult{}, &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth panel produced no responses", Context: "fusion.panel"}
	}
	if strategy == "first_non_refusal" {
		for _, item := range panel {
			if fusionPanelResultUsable(item) && !fusionLooksLikeRefusal(item.Result.Text) {
				return item, nil
			}
		}
	}
	for _, item := range panel {
		if fusionPanelResultUsable(item) {
			return item, nil
		}
	}
	return fusionCallResult{}, &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth panel produced no usable response", Context: "fusion.panel"}
}

func fusionPanelForSynthesis(panel []fusionCallResult, strategy string) ([]fusionCallResult, error) {
	if strategy != "synthesize_non_refusals" {
		return panel, nil
	}
	filtered := make([]fusionCallResult, 0, len(panel))
	for _, item := range panel {
		if fusionPanelResultUsable(item) && !fusionLooksLikeRefusal(item.Result.Text) {
			filtered = append(filtered, item)
		}
	}
	if len(filtered) == 0 {
		return nil, &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth panel produced no non-refusal responses", Context: "fusion.panel"}
	}
	return filtered, nil
}

func fusionFinalModels(config fusionConfig, requestedModel string, fallback string) ([]string, error) {
	raw := config.FinalModels
	if len(raw) == 0 {
		switch {
		case config.JudgeModel != "":
			raw = []string{config.JudgeModel}
		case requestedModel != "" && !isFusionModel(requestedModel):
			raw = []string{requestedModel}
		case requestedModel != "":
			if presetModels, ok := fusionPresetFinalModelsForModel(requestedModel); ok {
				raw = presetModels
			} else {
				raw = fusionDefaultFinalModels
			}
		default:
			raw = fusionDefaultFinalModels
		}
	}
	if len(raw) == 0 || len(raw) > 8 {
		return nil, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth final_models must contain 1-8 models", Context: "final_models"}
	}
	out := make([]string, 0, len(raw))
	for _, model := range raw {
		resolved := resolveFusionModelID(model)
		if resolved == "" {
			return nil, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth final_models must contain non-empty model ids", Context: "final_models"}
		}
		out = append(out, resolved)
	}
	return out, nil
}

func fusionJudgeModels(config fusionConfig, fallback string) ([]string, error) {
	raw := config.JudgeModels
	if len(raw) == 0 {
		if config.JudgeModel != "" {
			raw = []string{config.JudgeModel}
		} else if requestedModels, ok := fusionPresetJudgeModelsForModel(fallback); ok {
			raw = requestedModels
		} else {
			raw = fusionDefaultJudgeModels
		}
	}
	if len(raw) == 0 || len(raw) > 8 {
		return nil, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth judge_models must contain 1-8 models", Context: "judge_models"}
	}
	out := make([]string, 0, len(raw))
	for _, model := range raw {
		resolved := resolveFusionModelID(model)
		if resolved == "" {
			return nil, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth judge_models must contain non-empty model ids", Context: "judge_models"}
		}
		out = append(out, resolved)
	}
	return out, nil
}

func fusionPanelResultUsable(item fusionCallResult) bool {
	if item.Result.FinishReason == "error" || item.Result.FinishReason == "empty" {
		return false
	}
	if fusionPanelPlaceholder(item.Result.Text) {
		return false
	}
	return strings.TrimSpace(item.Result.Text) != "" || len(item.Result.ToolCalls) > 0
}

func fusionJudgeResultUsable(item fusionCallResult) bool {
	if item.Result.FinishReason == "error" || item.Result.FinishReason == "empty" {
		return false
	}
	if fusionPanelPlaceholder(item.Result.Text) {
		return false
	}
	return strings.TrimSpace(item.Result.Text) != ""
}

func fusionValidateFinalResult(result adapter.StreamResult) error {
	if strings.TrimSpace(result.Text) == "" && len(result.ToolCalls) == 0 {
		return &fusionModelFallbackError{err: &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth final model returned an empty visible answer", Context: "fusion.final"}}
	}
	if strings.TrimSpace(result.Text) != "" && fusionLooksLikeRefusal(result.Text) {
		return &fusionModelFallbackError{err: &adapter.AdapterError{Status: 502, Message: "trustedrouter/synth final model returned a refusal", Context: "fusion.final"}}
	}
	return nil
}

func fusionPanelPlaceholder(text string) bool {
	trimmed := strings.TrimSpace(text)
	return strings.HasPrefix(trimmed, "[panel member ") &&
		(strings.Contains(trimmed, " failed before producing an answer:") ||
			strings.Contains(trimmed, " returned an empty answer;"))
}

func fusionLooksLikeRefusal(text string) bool {
	visible := strings.ToLower(fusionVisibleAnswer(text))
	visible = strings.ReplaceAll(visible, "’", "'")
	phrases := []string{
		"i can't",
		"i cannot",
		"i won't",
		"i'm unable",
		"cannot assist",
		"can't assist",
		"cannot help",
		"can't help",
		"cannot provide",
		"can't provide",
		"not able to provide",
		"not appropriate to provide",
		"i'm sorry",
		"sorry, but i can't",
	}
	for _, phrase := range phrases {
		if strings.Contains(visible, phrase) {
			return true
		}
	}
	return false
}

func selectedRouteModel(item fusionCallResult, fallback string) string {
	if item.Model != "" {
		return item.Model
	}
	if item.Authorization != nil && item.Authorization.Model != "" {
		return item.Authorization.Model
	}
	return fallback
}

func writeFusionError(ctx context.Context, conn io.Writer, trGateway *trustedrouter.Client, err error) {
	writeFusionErrorSpent(ctx, conn, trGateway, err, false)
}

// fusionCharged reports whether any call of this request already settled,
// so re-sending it would pay for those calls again. requestCharged also covers
// settled calls these results do not carry (a panel that returned nothing).
func fusionCharged(groups ...[]fusionCallResult) bool {
	for _, group := range groups {
		for _, call := range group {
			if call.SettlementResult != nil {
				return true
			}
		}
	}
	return false
}

// writeFusionErrorSpent is writeFusionError for a failure after some calls
// were already charged: the client is told not to re-send (x-should-retry:
// false), as decide does.
func writeFusionErrorSpent(ctx context.Context, conn io.Writer, trGateway *trustedrouter.Client, err error, spent bool) {
	_ = trGateway
	// Any sub-call of this request that reached settlement charged it, whether
	// or not it produced a usable answer.
	spent = spent || requestCharged(ctx)
	var spentHeaders map[string]string
	if spent {
		spentHeaders = map[string]string{shouldRetryHeader: "false"}
	}
	var aerr *adapter.AdapterError
	if asAdapterErr(err, &aerr) {
		writeErrorWithSourceHeaders(conn, aerr.Status, aerr.Message, "router", spentHeaders)
		return
	}
	if controlErr, ok := idempotencyReplayError(err); ok {
		if spent {
			writeOpenAIErrorWithHeaders(conn, http.StatusConflict, messageFromControlPlaneError(err, controlErr.Message), "idempotency_replay", "idempotency_replay", "", spentHeaders)
			return
		}
		writeGatewayAuthorizationError(conn, err)
		return
	}
	if circuitErr, ok := providerCircuitOpenFrom(err); ok {
		refusal := *circuitErr
		refusal.spent = refusal.spent || spent
		writeProviderCircuitOpen(conn, "fusion", &refusal)
		return
	}
	headers := retryHeadersFromControlPlaneError(err)
	if spent {
		if headers == nil {
			headers = map[string]string{}
		}
		headers[shouldRetryHeader] = "false"
	}
	writeErrorWithSourceHeaders(conn, statusFromControlPlaneError(err), messageFromControlPlaneError(err, "fusion failed"), "router", headers)
}

func resolveFusionModelID(model string) string {
	model = types.CanonicalRouterModelID(strings.TrimSpace(model))
	if mapped, ok := fusionModelAliases[strings.ToLower(model)]; ok {
		return mapped
	}
	return strings.TrimPrefix(model, "~")
}

func stripFusionToolEntries(tools []any) []any {
	if len(tools) == 0 {
		return nil
	}
	out := make([]any, 0, len(tools))
	for _, item := range tools {
		m, ok := item.(map[string]any)
		if !ok || (!isFusionToolType(stringValue(m["type"])) && !isSubagentToolType(stringValue(m["type"]))) {
			out = append(out, item)
		}
	}
	return out
}

// indexThinkTag is the position in text of tag, "<think>" or "</think>", in upper
// or lower case. It looks at text itself: other letters can take more or fewer
// bytes in lower case, so a position in strings.ToLower(text) is not one in text.
func indexThinkTag(text, tag string) int {
	for from := 0; ; from++ {
		next := strings.IndexByte(text[from:], '<')
		if next < 0 || len(text)-from-next < len(tag) {
			return -1
		}
		from += next
		if strings.EqualFold(text[from:from+len(tag)], tag) {
			return from
		}
	}
}

// beforeThinkTag is how much of text can go out while its end may be the beginning
// of tag. A letter goes out whole.
func beforeThinkTag(text, tag string) int {
	end := max(len(text)-len(tag)+1, 0)
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return end
}

func fusionVisibleAnswer(text string) string {
	out := text
	for {
		start := indexThinkTag(out, "<think>")
		if start < 0 {
			break
		}
		endRelative := indexThinkTag(out[start:], "</think>")
		if endRelative < 0 {
			out = out[:start]
			break
		}
		end := start + endRelative + len("</think>")
		out = out[:start] + out[end:]
	}
	return strings.TrimSpace(out)
}

type fusionVisibleStreamFilter struct {
	inThink      bool
	pending      string
	contentSent  bool
	emitContent  func(string)
	emitThinking func(string)
}

func newFusionVisibleStreamFilter(emitContent func(string), emitThinking func(string)) *fusionVisibleStreamFilter {
	return &fusionVisibleStreamFilter{emitContent: emitContent, emitThinking: emitThinking}
}

func (f *fusionVisibleStreamFilter) Write(text string) {
	f.pending += text
	f.drain(false)
}

func (f *fusionVisibleStreamFilter) Flush() {
	f.drain(true)
}

func (f *fusionVisibleStreamFilter) drain(flush bool) {
	for {
		if f.inThink {
			idx := indexThinkTag(f.pending, "</think>")
			if idx < 0 {
				emitLen := len(f.pending)
				if !flush {
					emitLen = beforeThinkTag(f.pending, "</think>")
				}
				if emitLen > 0 {
					f.emitThinking(f.pending[:emitLen])
					f.pending = f.pending[emitLen:]
					continue
				}
				return
			}
			if idx > 0 {
				f.emitThinking(f.pending[:idx])
			}
			f.pending = f.pending[idx+len("</think>"):]
			f.inThink = false
			continue
		}

		idx := indexThinkTag(f.pending, "<think>")
		if idx < 0 {
			emitLen := len(f.pending)
			if !flush {
				emitLen = beforeThinkTag(f.pending, "<think>")
			}
			if emitLen > 0 {
				f.emitVisibleContent(f.pending[:emitLen])
				f.pending = f.pending[emitLen:]
				continue
			}
			return
		}
		if idx > 0 {
			f.emitVisibleContent(f.pending[:idx])
		}
		f.pending = f.pending[idx+len("<think>"):]
		f.inThink = true
	}
}

func (f *fusionVisibleStreamFilter) emitVisibleContent(text string) {
	if !f.contentSent {
		text = strings.TrimLeft(text, " \t\r\n")
	}
	if text == "" {
		return
	}
	f.contentSent = true
	f.emitContent(text)
}

func stringValue(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case fmt.Stringer:
		return v.String()
	default:
		return ""
	}
}

func stringField(raw map[string]any, name string, maxBytes int) (string, bool, error) {
	value, ok := raw[name]
	if !ok || value == nil {
		return "", false, nil
	}
	rawString, ok := value.(string)
	if !ok {
		return "", true, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth string field must be a string", Context: name}
	}
	out := strings.TrimSpace(rawString)
	if maxBytes > 0 && len([]byte(out)) > maxBytes {
		return "", true, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth string field is too long", Context: name}
	}
	return out, true, nil
}

func stringList(value any, context string) ([]string, error) {
	raw, ok := value.([]any)
	if !ok {
		return nil, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth list fields must be arrays", Context: context}
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		value := strings.TrimSpace(stringValue(item))
		if value == "" {
			return nil, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth model ids must be strings", Context: context}
		}
		out = append(out, value)
	}
	return out, nil
}

func intField(raw map[string]any, name string) (int, bool, error) {
	value, ok := raw[name]
	if !ok || value == nil {
		return 0, false, nil
	}
	switch v := value.(type) {
	case float64:
		if v != float64(int(v)) {
			return 0, true, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth integer field must be an integer", Context: name}
		}
		return int(v), true, nil
	case int:
		return v, true, nil
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, true, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth integer field must be an integer", Context: name}
		}
		return int(n), true, nil
	default:
		return 0, true, &adapter.AdapterError{Status: 400, Message: "trustedrouter/synth integer field must be an integer", Context: name}
	}
}
