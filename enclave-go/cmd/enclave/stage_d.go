package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	defaultHeartbeatBudget          = 5 * time.Second
	defaultSettleBeforeTerminal     = 2 * time.Second
	stageDHeartbeatInterval         = 10 * time.Second
	stageDHeartbeatOutputTokenDelta = 256
)

type stageDConfig struct {
	usageHeartbeat       bool
	terminateAtCap       bool
	heartbeatBudget      time.Duration
	settleBeforeTerminal time.Duration
}

func stageDConfigFromEnv() stageDConfig {
	return stageDConfig{
		usageHeartbeat:       stageDFlagEnabled("QUILL_USAGE_HEARTBEAT"),
		terminateAtCap:       stageDFlagEnabled("QUILL_TERMINATE_AT_CAP"),
		heartbeatBudget:      envDurationMS("QUILL_HEARTBEAT_BUDGET_MS", defaultHeartbeatBudget),
		settleBeforeTerminal: envDurationMS("QUILL_SETTLE_BEFORE_TERMINAL_MS", defaultSettleBeforeTerminal),
	}
}

// declareStageDBootCapabilities makes every boot registration declare usage
// heartbeats exactly when this boot sends them (stageDStreamEligible gates
// the heartbeats on the same flag), the settle outbox exactly when this
// boot parks terminals (settleOutboxPlan.Configured), and the idempotency
// key-source mark always: this build marks every authorize whose key it
// minted, with no knob. The control plane's Stage D rule reads the first
// once stage_d_require_heartbeat_declaration is on; it stores the others as
// declares_settle_outbox and declares_idempotency_key_source (E4 R2).
func declareStageDBootCapabilities(gateway *trustedrouter.Client, config stageDConfig, settleOutbox bool) {
	gateway.DeclareBootCapabilities(trustedrouter.BootCapabilities{
		UsageHeartbeat: config.usageHeartbeat, IdempotencyKeySource: true, SettleOutbox: settleOutbox,
	})
}

func stageDFlagEnabled(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "on", "yes":
		return true
	default:
		return false
	}
}

func stageDStreamEligible(config stageDConfig, auth *trustedrouter.Authorization, req *types.OpenAIChatRequest, routeType string) bool {
	if !config.usageHeartbeat || auth == nil || req == nil || !auth.StageD.Eligible || !req.Stream {
		return false
	}
	return routeType == "chat.completions" || routeType == "responses"
}

// Never trust an upstream field to switch the billing meter. Only these
// authorized in-enclave workers produce counted text on translated streams.
func stageDLocalMeter(a *trustedrouter.Authorization, endpoint string) bool {
	return a != nil && a.StageD.Eligible && (a.RouteType == "chat.completions" || a.RouteType == "responses") &&
		endpoint == a.EndpointID && trustedrouter.LocalIdentity(a.Provider, a.Model, a.UpstreamModel, endpoint, a.UsageType)
}

type stageDMeter struct {
	promptTokens         int
	localWorker          bool
	localOutputTokens    int
	semanticBytes        int
	reasoningBytes       int
	toolArgBytes         int
	cacheReadTokens      int
	cacheCreationTokens  int
	priceTierInputTokens int
}

func (m *stageDMeter) admit(delta adapter.StreamDelta) {
	if m == nil {
		return
	}
	if m.localWorker {
		// Semantic slicing can split one worker delta. Its cumulative count
		// remains the same across slices, so never add it twice.
		m.localOutputTokens = delta.LocalOutputTokens
		return
	}
	size := len([]byte(delta.Text))
	m.semanticBytes += size
	switch delta.Type {
	case "thinking_delta":
		m.reasoningBytes += size
	case "input_json_delta":
		m.toolArgBytes += size
	}
}

func (m *stageDMeter) outputTokens() int {
	if m == nil {
		return 0
	}
	if m.localWorker {
		return m.localOutputTokens
	}
	return m.semanticBytes / 4
}

func (m *stageDMeter) reasoningTokens() int {
	if m == nil {
		return 0
	}
	return m.reasoningBytes / 4
}

func (m *stageDMeter) heartbeatUsage() trustedrouter.HeartbeatUsage {
	return trustedrouter.HeartbeatUsage{
		InputTokens: m.promptTokens, OutputTokens: m.outputTokens(),
		CacheReadInputTokens: m.cacheReadTokens, CacheCreationInputTokens: m.cacheCreationTokens,
		PriceTierInputTokens: m.priceTierInputTokens, ReasoningTokens: m.reasoningTokens(),
	}
}

type stageDController struct {
	mu sync.Mutex

	ctx           context.Context
	gateway       *trustedrouter.Client
	auth          *trustedrouter.Authorization
	cancel        context.CancelFunc
	closeProvider func(error)
	config        stageDConfig
	started       time.Time
	now           func() time.Time
	endpointID    string
	meter         stageDMeter
	// authorizedPromptTokens is the prompt estimate the authorization priced
	// (EstimateInputTokens, the control plane's stage_d_prompt_tokens). The
	// meter's promptTokens starts there and rises to the provider's count.
	authorizedPromptTokens int
	seq                    int64
	lastAccepted           time.Time
	lastOutput             int
	capMicro               int64
	price                  trustedrouter.CandidatePrice
	hasPrice               bool
	heartbeatLostReason    trustedrouter.HeartbeatRejectionReason
	heartbeatLost          bool
	sliceInFlight          bool
	stopOnce               sync.Once
	stopCh                 chan struct{}
	background             sync.WaitGroup
}

func newStageDController(
	ctx context.Context,
	gateway *trustedrouter.Client,
	auth *trustedrouter.Authorization,
	cancel context.CancelFunc,
	closeProvider func(error),
	config stageDConfig,
	started time.Time,
	endpointID string,
	promptTokens int,
) *stageDController {
	price, ok := auth.CandidatePrice(endpointID)
	return &stageDController{
		ctx: ctx, gateway: gateway, auth: auth, cancel: cancel, closeProvider: closeProvider, config: config,
		started: started, now: time.Now, endpointID: endpointID,
		meter:                  stageDMeter{promptTokens: promptTokens, localWorker: stageDLocalMeter(auth, endpointID)},
		authorizedPromptTokens: promptTokens,
		capMicro:               auth.CapMicro, price: price, hasPrice: ok,
		stopCh: make(chan struct{}),
	}
}

func (c *stageDController) currentTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *stageDController) preHeader() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.sendHeartbeatLocked(1); err != nil {
		return err
	}
	if c.config.terminateAtCap && (!c.hasPrice || c.capMicro <= 0 || c.price.Rounding != "half_up_per_million") {
		return fmt.Errorf("stage_d: cap enforcement pricing unavailable for endpoint %q", c.endpointID)
	}
	c.startCadenceLocked()
	return nil
}

func (c *stageDController) startCadenceLocked() {
	c.background.Add(1)
	go func() {
		defer c.background.Done()
		ticker := time.NewTicker(stageDHeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-c.stopCh:
				return
			case <-ticker.C:
				c.heartbeatIfIdle()
			}
		}
	}()
}

func (c *stageDController) heartbeatIfIdle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer panicguard.Catch("heartbeat", "", c.markHeartbeatLostLocked)
	if !c.heartbeatLost && !c.sliceInFlight && time.Since(c.lastAccepted) >= stageDHeartbeatInterval {
		if err := c.sendHeartbeatLocked(c.seq + 1); err != nil {
			c.markHeartbeatLostLocked(err)
		}
	}
}

func (c *stageDController) stopCadence() {
	c.stopOnce.Do(func() { close(c.stopCh) })
	c.background.Wait()
}

func (c *stageDController) beforeSlice(delta adapter.StreamDelta) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.heartbeatLost {
		return c.heartbeatTerminationLocked()
	}
	if now.Sub(c.lastAccepted) >= stageDHeartbeatInterval || c.meter.outputTokens()-c.lastOutput >= stageDHeartbeatOutputTokenDelta {
		if err := c.sendHeartbeatLocked(c.seq + 1); err != nil {
			c.markHeartbeatLostLocked(err)
			return c.heartbeatTerminationLocked()
		}
	}
	if c.meter.localWorker && (delta.Type != "text_delta" || delta.LocalOutputTokens <= 0 ||
		delta.LocalOutputTokens < c.meter.localOutputTokens || delta.LocalOutputTokens > trustedrouter.LocalMaxOutputTokens) {
		return errors.New("stage_d: invalid local worker progress")
	}
	if c.config.terminateAtCap && c.wouldExceedCapLocked(delta) {
		termination := &adapter.ControlledTermination{FinishReason: "length", TRFinishReason: "cap_reached"}
		if c.cancel != nil {
			c.cancel()
		}
		if c.closeProvider != nil {
			c.closeProvider(termination)
		}
		fmt.Fprintf(os.Stderr, "enclave.stage_d_cap_reached auth_id=%q output_tokens=%d cap_micro=%d prompt_tokens=%d authorized_prompt_tokens=%d prompt_overrun_micro=%d\n", c.auth.AuthorizationID, c.meter.outputTokens(), c.capMicro, c.meter.promptTokens, c.authorizedPromptTokens, c.promptOverrunMicroLocked())
		return termination
	}
	// Keep the cadence goroutine from beginning a heartbeat between this
	// admission decision and the corresponding client write/flush.
	c.sliceInFlight = true
	return nil
}

func (c *stageDController) markHeartbeatLostLocked(err error) {
	if c.heartbeatLost {
		return
	}
	c.heartbeatLost = true
	if c.cancel != nil {
		c.cancel()
	}
	if c.closeProvider != nil {
		c.closeProvider(err)
	}
	fmt.Fprintf(os.Stderr, "enclave.stage_d_heartbeat_lost auth_id=%q err=%q\n", c.auth.AuthorizationID, errorClass(err))
}

// heartbeatTerminationLocked is how a stream ends after the heartbeat that ended it.
// The control plane refuses a heartbeat with more usage than was authorized, so that
// stream has reached its limit, and says so as one that this meter stops there
// (beforeSlice): its text is cut off, and not finished as "stop" would tell the client.
func (c *stageDController) heartbeatTerminationLocked() *adapter.ControlledTermination {
	if c.heartbeatLostReason == trustedrouter.HeartbeatUsageExceedsCap {
		return &adapter.ControlledTermination{FinishReason: "length", TRFinishReason: "cap_reached"}
	}
	return &adapter.ControlledTermination{FinishReason: "stop", TRFinishReason: "heartbeat_lost"}
}

func (c *stageDController) termination() *adapter.ControlledTermination {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.heartbeatLost {
		return nil
	}
	return c.heartbeatTerminationLocked()
}

func (c *stageDController) afterSlice(delta adapter.StreamDelta) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sliceInFlight = false
	c.meter.admit(delta)
	// Complete any cadence that became due while this slice was being written
	// synchronously here, so the next visible slice cannot overtake the durable
	// snapshot.
	if !c.heartbeatLost && (time.Since(c.lastAccepted) >= stageDHeartbeatInterval || c.meter.outputTokens()-c.lastOutput >= stageDHeartbeatOutputTokenDelta) {
		if err := c.sendHeartbeatLocked(c.seq + 1); err != nil {
			c.markHeartbeatLostLocked(err)
			return c.heartbeatTerminationLocked()
		}
	}
	return nil
}

func (c *stageDController) observeUsage(usage *adapter.StreamUsage) {
	if usage == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if usage.InputTokens > 0 || usage.CacheReadInputTokens > 0 || usage.CacheCreationInputTokens > 0 {
		providerPromptTokens := usage.InputTokens
		if usage.InputExcludesCache {
			providerPromptTokens += usage.CacheReadInputTokens + usage.CacheCreationInputTokens
		}
		c.meter.promptTokens = max(c.meter.promptTokens, providerPromptTokens)
		c.meter.cacheReadTokens = max(c.meter.cacheReadTokens, usage.CacheReadInputTokens)
		c.meter.cacheCreationTokens = max(c.meter.cacheCreationTokens, usage.CacheCreationInputTokens)
	}
	if usage.PriceTierInputTokens > 0 {
		c.meter.priceTierInputTokens = max(c.meter.priceTierInputTokens, usage.PriceTierInputTokens)
	}
}

func (c *stageDController) sendHeartbeatLocked(seq int64) error {
	request := trustedrouter.HeartbeatRequest{
		AuthorizationID:    c.auth.AuthorizationID,
		Seq:                seq,
		StartedAtMS:        c.started.UnixMilli(),
		SelectedEndpointID: c.endpointID,
		Usage:              c.meter.heartbeatUsage(),
		ElapsedMS:          max(c.currentTime().Sub(c.started).Milliseconds(), int64(0)),
		Stream:             true,
	}
	heartbeatCtx, cancel := context.WithTimeout(c.ctx, c.config.heartbeatBudget)
	defer cancel()
	fmt.Fprintf(os.Stderr, "enclave.stage_d_heartbeat_sent auth_id=%q seq=%d output_tokens=%d\n", c.auth.AuthorizationID, seq, request.Usage.OutputTokens)
	response, err := c.gateway.Heartbeat(heartbeatCtx, c.auth, request)
	if err != nil {
		if reason, ok := trustedrouter.HeartbeatRejection(err); ok {
			c.heartbeatLostReason = reason
			fmt.Fprintf(os.Stderr, "enclave.stage_d_heartbeat_rejected auth_id=%q seq=%d reason=%q\n", c.auth.AuthorizationID, seq, reason)
		} else {
			fmt.Fprintf(os.Stderr, "enclave.stage_d_heartbeat_lost auth_id=%q seq=%d err=%q\n", c.auth.AuthorizationID, seq, errorClass(err))
		}
		return err
	}
	if response == nil || !response.Accepted || response.Seq != seq {
		return fmt.Errorf("stage_d: invalid heartbeat acknowledgement")
	}
	c.seq = seq
	c.lastAccepted = c.currentTime()
	c.lastOutput = c.meter.outputTokens()
	if response.CapMicro > 0 && c.capMicro <= 0 {
		c.capMicro = response.CapMicro
	} else if c.capMicro > 0 && response.CapMicro != c.capMicro {
		fmt.Fprintf(os.Stderr, "enclave.stage_d_cap_reply_mismatch auth_id=%q seq=%d cap_micro=%d reply_cap_micro=%d\n", c.auth.AuthorizationID, seq, c.capMicro, response.CapMicro)
	}
	fmt.Fprintf(os.Stderr, "enclave.stage_d_heartbeat_accepted auth_id=%q seq=%d cap_micro=%d running_micro=%d\n", c.auth.AuthorizationID, seq, c.capMicro, response.RunningMicro)
	return nil
}

func (c *stageDController) wouldExceedCapLocked(delta adapter.StreamDelta) bool {
	if c.capMicro <= 0 || !c.hasPrice {
		return false
	}
	prospective := c.meter
	prospective.admit(delta)
	tierPrompt := c.meter.promptTokens
	if c.meter.priceTierInputTokens > 0 {
		tierPrompt = c.meter.priceTierInputTokens
	}
	rates := c.price.RatesForPrompt(tierPrompt)
	running := stageDUsageMicro(c.price, rates, prospective.promptTokens, prospective.outputTokens(), prospective.cacheReadTokens, prospective.cacheCreationTokens)
	return running > c.capMicro+c.promptOverrunMicroLocked()
}

// promptOverrunMicroLocked is what the delivered prompt costs above the
// authorized prompt estimate on the selected endpoint:
// max(0, price(delivered prompt) - price(estimate)). The cap prices the
// estimate plus the output budget, and the estimate is chars/4 over the
// messages: it misses tool definitions, the provider's tool-use system
// prompt and tokenizers finer than four characters a token. Without this
// allowance a prompt above its estimate spent the output budget before the
// first token, and the stream was cut empty with finish_reason "length"
// (2026-11-19 report: a 9 KB tool on Anthropic). The provider has already
// taken the prompt; cutting the stream recovers none of it, so the cap bounds
// the output. The control plane's heartbeat applies the same allowance
// (quill-router storage_gcp_stage_d.stage_d_ceiling_microdollars).
func (c *stageDController) promptOverrunMicroLocked() int64 {
	if !c.hasPrice || c.authorizedPromptTokens <= 0 {
		return 0
	}
	tierPrompt := c.meter.promptTokens
	if c.meter.priceTierInputTokens > 0 {
		tierPrompt = c.meter.priceTierInputTokens
	}
	delivered := stageDUsageMicro(c.price, c.price.RatesForPrompt(tierPrompt), c.meter.promptTokens, 0, c.meter.cacheReadTokens, c.meter.cacheCreationTokens)
	authorized := stageDUsageMicro(c.price, c.price.RatesForPrompt(c.authorizedPromptTokens), c.authorizedPromptTokens, 0, 0, 0)
	return max(delivered-authorized, 0)
}

// feeRoundingMicro is more than the rounding of fees can add up to. A receipt
// rounds a charge up, twice if there is another fee beside it, and an app's
// markup rounds down, so each of the four charges that the ceiling compares
// (the cap, the stream, its prompt and the prompt estimate) is off by less than
// two micro-dollars before the markup. A price below one is charged as one.
const feeRoundingMicro = 7

// reservedOutputTokensLocked is how much output is within the reserved amount
// whatever the prompt turned out to be and whatever is charged beside the
// prices that the meter knows. The cap has the prompt estimate and the whole
// output budget at the dearest candidate's prices, with the fees of a receipt or
// an app, and what the prompt cost above its estimate is allowed on top. The
// meter can let more pass: it knows no fees and no one-hour cache writes, and
// lends to the output what the prompt or the endpoint did not need. The output
// of a prompt that has reached a dearer tier than its estimate is less.
func (c *stageDController) reservedOutputTokensLocked(req *types.OpenAIChatRequest) int {
	budget := trustedrouter.OutputTokenEstimate(req)
	reserved := halfUpPerMillion(budget, c.price.RatesForPrompt(c.authorizedPromptTokens).OutputMicroPerMillion) - feeRoundingMicro
	rate := c.price.RatesForPrompt(c.meter.promptTokens).OutputMicroPerMillion
	if rate <= 0 {
		return budget
	}
	if reserved < 0 {
		return 0
	}
	return min(budget, int((reserved*1_000_000+499_999)/rate)) // the most that rounds to it
}

func stageDUsageMicro(price trustedrouter.CandidatePrice, rates trustedrouter.PriceRates, input, output, cached, cacheCreation int) int64 {
	uncached := max(input-cached-cacheCreation, 0)
	total := price.RequestFeeMicro +
		halfUpPerMillion(uncached, rates.InputMicroPerMillion) +
		halfUpPerMillion(output, rates.OutputMicroPerMillion) +
		halfUpPerMillion(cached, rates.CachedInputMicroPerMillion) +
		halfUpPerMillion(cacheCreation, rates.CacheCreationMicroPerMillion)
	positive := (uncached > 0 && rates.InputMicroPerMillion > 0) ||
		(output > 0 && rates.OutputMicroPerMillion > 0) ||
		(cached > 0 && rates.CachedInputMicroPerMillion > 0) ||
		(cacheCreation > 0 && rates.CacheCreationMicroPerMillion > 0)
	if total == 0 && positive {
		return 1
	}
	return total
}

func halfUpPerMillion(tokens int, rate int64) int64 {
	if tokens <= 0 || rate <= 0 {
		return 0
	}
	return (int64(tokens)*rate + 500_000) / 1_000_000
}

func (c *stageDController) metered(req *types.OpenAIChatRequest) (input, output, reasoning int, heartbeatLost bool, reservedOutput int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.meter.promptTokens, c.meter.outputTokens(), c.meter.reasoningTokens(), c.heartbeatLost, c.reservedOutputTokensLocked(req)
}

func (c *stageDController) terminalUsage(terminal adapter.StreamTerminal, requestID, routeType, selectedModel string, req *types.OpenAIChatRequest, firstTokenSeconds float64) trustedrouter.Usage {
	meteredInput, meteredOutput, meteredReasoning, heartbeatLost, reservedOutput := c.metered(req)
	input, output, estimated := meteredInput, meteredOutput, true
	providerExact := terminal.Result.Usage != nil && terminal.Result.Usage.OutputTokens > 0
	if terminal.Result.Usage != nil && terminal.Result.Usage.InputTokens > 0 && terminal.Result.Usage.OutputTokens == 0 && llm.InputOnlyModel(selectedModel) {
		providerExact = true
	}
	if providerExact {
		input, output, estimated = realOrEstimatedTokens(terminal.Result, meteredInput, meteredOutput, selectedModel)
	}
	inputReported := false
	if reported := terminal.Result.Usage; terminal.TRFinishReason != "" && reported != nil && reported.OutputUnfinished {
		// Claude counts its input when a stream starts and its output when it
		// ends. The gateway has cut this one before that, so the output is the
		// meter's. The input stays Claude's: the control plane adds the cached
		// tokens to it, and the meter's count has them already.
		providerExact, estimated = false, true
		input, inputReported = reportedInputTokens(reported, meteredInput)
		output = max(reported.OutputTokens, min(meteredOutput, reservedOutput))
		meteredReasoning = min(meteredReasoning, output)
	}
	finishReason := terminal.FinishReason
	if terminal.TRFinishReason != "" {
		finishReason = terminal.TRFinishReason
	}
	if terminal.TRFinishReason == "" && !heartbeatLost {
		input, output = bufferedMissingUsage(terminal.Result, input, output, selectedModel, req, c.auth, c.endpointID)
	}
	usage := trustedrouter.Usage{
		RequestID: requestID, InputTokens: input, OutputTokens: output,
		ElapsedSeconds:    maxDurationSeconds(time.Since(c.started), 0.001),
		FirstTokenSeconds: firstTokenSeconds, UsageEstimated: estimated, InputReported: inputReported,
		ReasoningTokens: meteredReasoning, FinishReason: finishReason, Streamed: true,
		RouteType: routeType, SelectedModel: selectedModel, SelectedEndpoint: c.endpointID,
		User: req.User, SessionID: req.SessionID, Trace: req.Trace, Metadata: req.Metadata,
		ServiceTier: requestedServiceTierForSettlement(req),
	}
	applyUsageAttribution(&usage, req)
	applyCacheUsage(&usage, terminal.Result)
	if providerExact {
		usage.ReasoningTokens = terminal.Result.Usage.ReasoningTokens
	} else {
		// A message_start usage object may exist even though cap/heartbeat
		// termination prevented terminal provider usage. In that case the
		// canonical semantic meter, including reasoning, remains authoritative.
		usage.ReasoningTokens = meteredReasoning
	}
	return usage
}

func stageDDispositionLost(result *trustedrouter.SettleResult) bool {
	return result != nil && (result.Disposition == trustedrouter.DispositionReapedSnapshot || (result.AlreadySettled && !result.Settled))
}

func logStageDSettleLost(auth *trustedrouter.Authorization, result *trustedrouter.SettleResult, source string) {
	disposition := ""
	if result != nil {
		disposition = result.Disposition
	}
	fmt.Fprintf(os.Stderr, "enclave.stage_d_settle_lost auth_id=%q disposition=%q source=%q\n", authorizationID(auth), disposition, source)
}

func stageDTimeout(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}
