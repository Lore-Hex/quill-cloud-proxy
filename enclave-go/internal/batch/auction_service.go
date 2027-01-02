package batch

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	auctionActivePrefix   = "trustedrouter-batches/v1/auction/active/"
	auctionTerminalPrefix = "trustedrouter-batches/v1/auction/jobs/"
	auctionArtifactPrefix = "trustedrouter-batches/v1/auction/artifacts/"

	auctionStateRegistering    = "registering"
	auctionStateRegisteredOld  = "registered"
	auctionStateRegistered     = "registered_2"
	auctionStateRegisteredOpen = "registered_open"

	auctionGrantStateOpen       = "open"
	auctionGrantStateClosing    = "closing"
	auctionGrantStateUnresolved = "unresolved"

	auctionPendingMaxPolls     = 5
	auctionPendingPollInterval = time.Second

	// A write that storage did not answer is made again this many times,
	// after this pause and with this time limit each.
	auctionWriteRepeats     = 3
	auctionWriteRepeatPause = 500 * time.Millisecond
	auctionWriteRepeatLimit = 5 * time.Second

	defaultAuctionLivePollInterval   = 15 * time.Second
	defaultAuctionQuietPollInterval  = 60 * time.Second
	defaultAuctionScanInterval       = 60 * time.Second
	defaultAuctionItemTimeout        = 9 * time.Minute
	defaultAuctionGrantLeaseSeconds  = 600
	defaultAuctionGrantRenewInterval = 200 * time.Second
	defaultAuctionSweepGrace         = 5 * time.Minute
	defaultAuctionRetryDelay         = 30 * time.Second
)

// AuctionOrderClient is the control-plane surface used to register, inspect,
// and cancel Pool batch orders. *trustedrouter.Client satisfies this interface.
type AuctionOrderClient interface {
	AuctionOrderRegister(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error)
	AuctionOrderStatus(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error)
	AuctionOrderCancel(context.Context, trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error)
}

// AuctionGrantClient is the control-plane surface used by the Pool batch worker
// to poll ready orders and claim, renew, settle, and report overload on grants.
// *trustedrouter.Client satisfies this interface.
type AuctionGrantClient interface {
	AuctionOrdersReady(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error)
	AuctionGrantsClaim(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error)
	AuctionGrantRenew(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error)
	AuctionGrantSettle(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error)
	AuctionGrantOverload(context.Context, trustedrouter.AuctionGrantOverloadRequest) (*trustedrouter.AuctionGrantOverloadResult, error)
}

// AuctionGrantExecutor runs one Pool batch item under a pre-matched grant with
// zero per-item control-plane calls.
type AuctionGrantExecutor interface {
	ExecuteGranted(
		ctx context.Context,
		apiKeyLookupHash string,
		endpoint string,
		body []byte,
		idempotencyKey string,
		grant trustedrouter.AuctionGrant,
	) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error)
}

// AuctionOptions enables Pool batches on a batch Service. A nil pointer on
// Options keeps Pool batches disabled.
type AuctionOptions struct {
	Orders             AuctionOrderClient
	Grants             AuctionGrantClient
	Executor           AuctionGrantExecutor
	Route              func(provider, model string) (upstreamModel string, ok bool)
	CanDispatchPrepaid func(provider string) bool

	// Timing overrides (zero selects the production default).
	LivePollInterval   time.Duration
	QuietPollInterval  time.Duration
	ScanInterval       time.Duration
	ItemTimeout        time.Duration
	GrantLeaseSeconds  int
	GrantRenewInterval time.Duration
	SweepGrace         time.Duration
	RetryDelay         time.Duration
}

func normalizeAuctionOptions(opts *AuctionOptions) (*AuctionOptions, error) {
	if opts.Orders == nil || opts.Grants == nil || opts.Executor == nil || opts.Route == nil {
		return nil, fmt.Errorf("batch service: auction orders, grants, executor, and route are required")
	}
	copied := *opts
	if copied.LivePollInterval <= 0 {
		copied.LivePollInterval = defaultAuctionLivePollInterval
	}
	if copied.QuietPollInterval <= 0 {
		copied.QuietPollInterval = defaultAuctionQuietPollInterval
	}
	if copied.ScanInterval <= 0 {
		copied.ScanInterval = defaultAuctionScanInterval
	}
	if copied.ItemTimeout <= 0 {
		copied.ItemTimeout = defaultAuctionItemTimeout
	}
	if copied.GrantLeaseSeconds <= 0 {
		copied.GrantLeaseSeconds = defaultAuctionGrantLeaseSeconds
	}
	if copied.GrantRenewInterval <= 0 {
		copied.GrantRenewInterval = defaultAuctionGrantRenewInterval
	}
	if copied.SweepGrace <= 0 {
		copied.SweepGrace = defaultAuctionSweepGrace
	}
	if copied.RetryDelay <= 0 {
		copied.RetryDelay = defaultAuctionRetryDelay
	}
	return &copied, nil
}

type auctionEncryptedPayload struct {
	APIKeyLookupHash string                              `json:"api_key_lookup_hash"`
	Requests         []Request                           `json:"requests"`
	Bounds           []trustedrouter.AuctionRequestBound `json:"bounds"`
}

// auctionKeptResults lists the finished requests whose result was stored by one run.
type auctionKeptResults struct {
	Run   string `json:"run"`
	Items string `json:"items"` // index ranges in rising order: "0-41,43,50-51"
}

// auctionJobGrant describes a grant of the batch that is not done.
type auctionJobGrant struct {
	ID     string                     `json:"id"`
	State  string                     `json:"state"` // open, closing, unresolved
	Settle *auctionGrantSettleNumbers `json:"settle,omitempty"`
}

type auctionJob struct {
	storage *storageOperation
	// side is a shadow job's side (nil for every other job), from its create
	// or from the record's load; it is never stored.
	side *shadowJob
	Batch
	OwnerLookupHash string `json:"owner_lookup_hash"`
	InputObject     string `json:"input_object"`
	ResultsObject   string `json:"results_object,omitempty"`
	LeaseOwner      string `json:"lease_owner,omitempty"`
	LeaseUntil      int64  `json:"lease_until,omitempty"`
	NextAttemptAt   int64  `json:"next_attempt_at,omitempty"`
	ExpiryAttempts  int    `json:"expiry_attempts,omitempty"`
	ExpiresAt       int64  `json:"expires_at"`
	OrderID         string `json:"order_id"`
	Grade           string `json:"grade"`
	LimitBPS        int    `json:"limit_bps"`
	LifetimeSeconds int    `json:"lifetime_seconds"`
	OnDeadline      string `json:"on_deadline"`
	MinPrivacy      string `json:"min_privacy"`
	MaxPrice        string `json:"max_price"`
	FinishWithin    string `json:"finish_within"`
	Instant         bool   `json:"instant,omitempty"`
	// InstantFallback is recorded when an instant batch's deadline pass finds
	// the order still open before ExpiresAt. Once set, the batch is handled as
	// an ordinary 60-second batch while GET continues to report "instant".
	InstantFallback bool   `json:"instant_fallback,omitempty"`
	WorkspaceID     string `json:"workspace_id,omitempty"`
	// CeilingPrice is informational only (orders/status does not carry it, so
	// it can be 0 after a pending_new registration): nothing may read it for
	// money or billing decisions.
	CeilingPrice          int64                `json:"ceiling_price,omitempty"`
	HoldMicrodollars      int64                `json:"hold_microdollars,omitempty"`
	State                 string               `json:"state"`
	KeptResults           []auctionKeptResults `json:"kept_results,omitempty"`
	Grants                []auctionJobGrant    `json:"grants,omitempty"`
	GrantCostMicrodollars int64                `json:"grant_cost_microdollars,omitempty"`
	GrantsSettled         bool                 `json:"grants_settled,omitempty"`
	// SpotStarted is written before the batch's first request at the spot
	// price. By then the batch's grants are settled, its order is ended and
	// no more of its work is under a grant.
	SpotStarted bool `json:"spot_started,omitempty"`
	// Schema 2 members, which check 4 compares with the manifest as it does
	// for a managed record (docs/design/sealed-batches-first-launch.md, "The
	// storage reader"). Under schema 1 neither is set, so every existing
	// record keeps its exact bytes. Only a sealed Pool job's record is of
	// schema 2 (docs/design/sealed-pool-orders.md). EndBound is a pointer for
	// the reason given at the managed record's.
	Sealed   bool   `json:"sealed,omitempty"`
	EndBound *int64 `json:"end_bound,omitempty"`
	// Ending is set in the active record of a sealed job alone, once it is
	// decided that the job ends.
	Ending *sealedPoolEnding `json:"ending,omitempty"`
}

func (j auctionJob) storedPoolInfo() *PoolInfo {
	return &PoolInfo{
		MaxPrice:     j.MaxPrice,
		FinishWithin: j.FinishWithin,
		OnDeadline:   j.OnDeadline,
		MinPrivacy:   j.MinPrivacy,
		OrderID:      j.OrderID,
	}
}

func (j auctionJob) publicBatch() Batch {
	b := j.Batch
	finishWithin := j.FinishWithin
	if j.Instant {
		finishWithin = auctionFinishWithinInstant
		b.CompletionWindow = auctionFinishWithinInstant
	}
	b.Pool = &PoolInfo{
		MaxPrice:     j.MaxPrice,
		FinishWithin: finishWithin,
		OnDeadline:   j.OnDeadline,
		MinPrivacy:   j.MinPrivacy,
		OrderID:      j.OrderID,
	}
	// A sealed job can end, and be finished, before its order was registered.
	if j.State == auctionStateRegistering && j.Ending == nil && !(j.Sealed && j.terminal()) {
		b.Status = StatusValidating
	}
	return b
}

func newAuctionJob(id, orderID, ownerHash string, req CreateRequest, now time.Time) auctionJob {
	cfg := req.pool
	grade := cfg.Grade
	if grade == "" {
		grade, _ = parseAuctionGrade(req.Model)
	}
	storedWindow := cfg.FinishWithin
	if cfg.Instant {
		storedWindow = auctionInstantFinishWithin
	}
	return auctionJob{
		Batch: Batch{
			ID:               id,
			Object:           ObjectType,
			Endpoint:         req.Endpoint,
			Model:            req.Model,
			CompletionWindow: storedWindow,
			Status:           StatusValidating,
			CreatedAt:        now.Unix(),
			RequestCounts:    RequestCounts{Total: len(req.Requests)},
			Pool: &PoolInfo{
				MaxPrice:     cfg.MaxPrice,
				FinishWithin: storedWindow,
				OnDeadline:   cfg.OnDeadline,
				MinPrivacy:   cfg.MinPrivacy,
				OrderID:      orderID,
			},
		},
		OwnerLookupHash: ownerHash,
		InputObject:     auctionInputObjectName(id),
		ExpiresAt:       now.Add(time.Duration(cfg.LifetimeSeconds) * time.Second).Unix(),
		OrderID:         orderID,
		Grade:           grade,
		LimitBPS:        cfg.LimitBPS,
		LifetimeSeconds: cfg.LifetimeSeconds,
		OnDeadline:      cfg.OnDeadline,
		MinPrivacy:      cfg.MinPrivacy,
		MaxPrice:        cfg.MaxPrice,
		FinishWithin:    storedWindow,
		Instant:         cfg.Instant,
		State:           auctionStateRegistering,
	}
}

func decodeAuctionJob(data []byte) (auctionJob, error) {
	var aj auctionJob
	if err := json.Unmarshal(data, &aj); err != nil {
		return aj, err
	}
	modelGrade, modelGradeOK := parseAuctionGrade(aj.Model)
	if !validAuctionBatchID(aj.ID) || !validLookupHash(aj.OwnerLookupHash) ||
		aj.Object != ObjectType || !validAuctionEndpoint(aj.Endpoint) ||
		!validAuctionGrade(aj.Grade) || !modelGradeOK || modelGrade != aj.Grade ||
		aj.OrderID != auctionOrderIDForBatch(aj.ID) ||
		aj.InputObject != auctionInputObjectName(aj.ID) ||
		(aj.ResultsObject != "" && aj.ResultsObject != auctionFinalResultsName(aj.ID)) ||
		aj.CreatedAt <= 0 || aj.ExpiresAt <= 0 ||
		aj.RequestCounts.Total <= 0 || aj.RequestCounts.Total > maxBatchRequests ||
		aj.RequestCounts.Completed < 0 || aj.RequestCounts.Failed < 0 ||
		aj.RequestCounts.Completed+aj.RequestCounts.Failed > aj.RequestCounts.Total ||
		!validBatchStatus(aj.Status) {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	if aj.LimitBPS < minAuctionLimitBPS || aj.LimitBPS > maxAuctionLimitBPS ||
		aj.LifetimeSeconds < minAuctionLifetimeSeconds || aj.LifetimeSeconds > maxAuctionLifetimeSeconds ||
		(aj.OnDeadline != auctionOnDeadlineSpot && aj.OnDeadline != auctionOnDeadlineCancel) ||
		(aj.MinPrivacy != auctionMinPrivacyConfidential && aj.MinPrivacy != auctionMinPrivacyOpen) {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	parsedBPS, bpsErr := parseAuctionMaxPrice(aj.MaxPrice)
	if bpsErr != nil || parsedBPS != aj.LimitBPS {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	parsedSecs, secsErr := parseAuctionFinishWithin(aj.FinishWithin)
	if secsErr != nil || parsedSecs != aj.LifetimeSeconds || aj.CompletionWindow != aj.FinishWithin {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	if aj.Instant && (aj.LifetimeSeconds != auctionInstantLifetimeSeconds || aj.FinishWithin != auctionInstantFinishWithin) {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	if aj.InstantFallback && !aj.Instant {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	if aj.CeilingPrice < 0 || aj.HoldMicrodollars < 0 || aj.GrantCostMicrodollars < 0 {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	switch {
	case aj.State == auctionStateRegistering:
	case auctionStateIsRegistered(aj.State) || aj.State == auctionStateRegisteredOld:
		if aj.WorkspaceID == "" {
			return aj, fmt.Errorf("invalid auction batch metadata")
		}
		if aj.State == auctionStateRegisteredOpen && aj.MinPrivacy != auctionMinPrivacyOpen {
			return aj, fmt.Errorf("invalid auction batch metadata")
		}
	default:
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	if _, err := decodeAuctionKeptResults(aj.KeptResults, aj.RequestCounts.Total); err != nil {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	if !validSealedPoolEnding(aj) {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	seenGrants := make(map[string]struct{}, len(aj.Grants))
	for _, g := range aj.Grants {
		if !validAuctionGrantID(g.ID) {
			return aj, fmt.Errorf("invalid auction batch metadata")
		}
		if _, dup := seenGrants[g.ID]; dup {
			return aj, fmt.Errorf("invalid auction batch metadata")
		}
		seenGrants[g.ID] = struct{}{}
		switch g.State {
		case auctionGrantStateOpen:
		case auctionGrantStateClosing, auctionGrantStateUnresolved:
			if g.Settle == nil ||
				g.Settle.DeliveredQuantity < 0 ||
				g.Settle.InputTokens < 0 ||
				g.Settle.CachedTokens < 0 ||
				g.Settle.OutputTokens < 0 {
				return aj, fmt.Errorf("invalid auction batch metadata")
			}
		default:
			return aj, fmt.Errorf("invalid auction batch metadata")
		}
	}
	if aj.Pool != nil {
		if aj.Pool.MaxPrice != aj.MaxPrice ||
			aj.Pool.FinishWithin != aj.FinishWithin ||
			aj.Pool.OnDeadline != aj.OnDeadline ||
			aj.Pool.MinPrivacy != aj.MinPrivacy ||
			aj.Pool.OrderID != aj.OrderID {
			return aj, fmt.Errorf("invalid auction batch metadata")
		}
	}
	return aj, nil
}

func isASCIIWholeNumber(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validAuctionRunName(run string) bool {
	left, right, ok := strings.Cut(run, "-")
	return ok && isASCIIWholeNumber(left) && isASCIIWholeNumber(right)
}

func parseAuctionIndex(s string) (int, bool) {
	if !isASCIIWholeNumber(s) {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// decodeAuctionKeptResults returns a slice of length total giving the run name
// of each kept request, or an empty string where a request has no kept result.
func decodeAuctionKeptResults(kept []auctionKeptResults, total int) ([]string, error) {
	runs := make([]string, total)
	for _, entry := range kept {
		if !validAuctionRunName(entry.Run) || entry.Items == "" {
			return nil, fmt.Errorf("invalid auction kept results")
		}
		rest := entry.Items
		for {
			part, after, hasComma := strings.Cut(rest, ",")
			if part == "" {
				return nil, fmt.Errorf("invalid auction kept results")
			}
			var lo, hi int
			var ok bool
			if loStr, hiStr, isRange := strings.Cut(part, "-"); isRange {
				lo, ok = parseAuctionIndex(loStr)
				if !ok {
					return nil, fmt.Errorf("invalid auction kept results")
				}
				hi, ok = parseAuctionIndex(hiStr)
				if !ok || hi < lo {
					return nil, fmt.Errorf("invalid auction kept results")
				}
			} else {
				lo, ok = parseAuctionIndex(part)
				if !ok {
					return nil, fmt.Errorf("invalid auction kept results")
				}
				hi = lo
			}
			if hi >= total {
				return nil, fmt.Errorf("invalid auction kept results")
			}
			for i := lo; i <= hi; i++ {
				if runs[i] != "" {
					return nil, fmt.Errorf("invalid auction kept results")
				}
				runs[i] = entry.Run
			}
			if !hasComma {
				break
			}
			rest = after
		}
	}
	return runs, nil
}

// encodeAuctionKeptResults groups finished requests by run name and formats
// each run's request indexes as rising ranges. A request whose kept result is
// gone stays named.
func encodeAuctionKeptResults(states []auctionItemState) []auctionKeptResults {
	var order []string
	byRun := make(map[string][]int)
	for index, st := range states {
		if !st.finished && !st.gone || st.run == "" {
			continue
		}
		if _, exists := byRun[st.run]; !exists {
			order = append(order, st.run)
		}
		byRun[st.run] = append(byRun[st.run], index)
	}
	if len(order) == 0 {
		return nil
	}
	out := make([]auctionKeptResults, 0, len(order))
	for _, run := range order {
		idxs := byRun[run]
		var b strings.Builder
		for i := 0; i < len(idxs); {
			lo := idxs[i]
			hi := lo
			for i+1 < len(idxs) && idxs[i+1] == hi+1 {
				i++
				hi = idxs[i]
			}
			if b.Len() > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Itoa(lo))
			if hi > lo {
				b.WriteByte('-')
				b.WriteString(strconv.Itoa(hi))
			}
			i++
		}
		out = append(out, auctionKeptResults{Run: run, Items: b.String()})
	}
	return out
}

func validAuctionBatchID(id string) bool {
	suffix, ok := strings.CutPrefix(id, "batch_pool_")
	if !ok || len(suffix) != 32 || suffix != strings.ToLower(suffix) {
		return false
	}
	_, err := hex.DecodeString(suffix)
	return err == nil
}

// auctionOrderIDForBatch derives the control-plane order id from the batch id.
// Each batch id carries 32 random hex digits generated once per batch via
// crypto/rand, so an order id is never reused across batches (including after
// a control-plane database restore) and stays identical when the stored job is
// read back.
func auctionOrderIDForBatch(id string) string {
	return "pool_" + strings.TrimPrefix(id, "batch_pool_")
}

func auctionActiveJobName(id string) string    { return auctionActivePrefix + id + ".json" }
func auctionTerminalJobName(id string) string  { return auctionTerminalPrefix + id + ".json" }
func auctionInputObjectName(id string) string  { return auctionArtifactPrefix + id + "/input.enc" }
func auctionFinalResultsName(id string) string { return auctionArtifactPrefix + id + "/results.enc" }
func auctionItemResultName(id string, index int, run string) string {
	return fmt.Sprintf("%s%s/items/%08d.%s.enc", auctionArtifactPrefix, id, index, run)
}
func auctionItemStateName(id string, index int, run string) string {
	return fmt.Sprintf("%s%s/states/%08d.%s.enc", auctionArtifactPrefix, id, index, run)
}
func auctionOldItemResultName(id string, index int) string {
	return fmt.Sprintf("%s%s/items/%08d.enc", auctionArtifactPrefix, id, index)
}
func auctionItemResultPrefix(id string) string { return auctionArtifactPrefix + id + "/items/" }
func auctionGrantRecordName(id, grantID string) string {
	return auctionArtifactPrefix + id + "/grants/" + grantID + ".enc"
}
func auctionGrantKind(grantID string) string { return "grant:" + grantID }
func auctionGatewayID(batchID string) string { return "pool:" + batchID }

// auctionStateIsRegistered reports whether state is a registered job format
// that this version runs.
func auctionStateIsRegistered(state string) bool {
	return state == auctionStateRegistered || state == auctionStateRegisteredOpen
}

func auctionRegisterGrade(grade, minPrivacy string) string {
	if minPrivacy == auctionMinPrivacyOpen {
		return grade + "-open"
	}
	return grade
}

func auctionSleepDefault(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func parseAuctionExpiresAt(raw string) (time.Time, bool) {
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil || parsed.Unix() <= 0 {
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

// auctionCleanupTimeout bounds the removal of a refused pool batch's stored
// objects. auctionAbandonTimeout and auctionAbandonMaxRounds bound ending an
// unanswered registered job or fencing a registering one.
const (
	auctionCleanupTimeout   = 10 * time.Second
	auctionAbandonTimeout   = 10 * time.Second
	auctionAbandonMaxRounds = 3
)

const auctionAbandonReasonCreateUnanswered = "create_unanswered"

// abandonUnansweredAuctionJob makes a bounded attempt (at most
// auctionAbandonMaxRounds read-and-write rounds within auctionAbandonTimeout),
// independent of the request's context, to prevent an unanswered create from
// running later. If the stored job still reads "registering" and is unleased,
// it writes the same bytes back conditional on the read generation so any
// in-flight registered write under the old generation is refused and the sweep
// removes the record; on ErrPrecondition it reads again and continues. If the
// job reads registered without a lease or worker progress, it ends it with
// status "expired" and error code "create_unanswered". A job that is absent,
// already terminal, held by a worker's lease, or already carrying worker
// progress is left untouched.
func (s *Service) abandonUnansweredAuctionJob(ctx context.Context, id, orderID string) {
	abandonCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auctionAbandonTimeout)
	defer cancel()

	name := auctionActiveJobName(id)
	for range auctionAbandonMaxRounds {
		stored, err := s.store.Get(abandonCtx, name)
		if errors.Is(err, ErrNotFound) {
			return
		}
		if err != nil {
			s.logf("batch.auction_abandon_failed id=%q order_id=%q reason=%q", id, orderID, "read_failed")
			return
		}
		decoded, err := s.loadAuctionJobAs(abandonCtx, stored, "", ShadowCreate)
		if op := storageFrom(ctx); op != nil && !sameHeldJob(op.job, decoded.storage) {
			return
		}
		abandonCtx = storageContext(abandonCtx, decoded.storage)
		abandonCtx = shadowContext(abandonCtx, decoded.side, ShadowCreate)
		if err != nil {
			s.logf("batch.auction_abandon_failed id=%q order_id=%q reason=%q", id, orderID, "decode_failed")
			return
		}
		now := s.now()
		if decoded.State == auctionStateRegistering {
			if decoded.LeaseOwner != "" || decoded.LeaseUntil > now.Unix() {
				return
			}
			_, err := s.putObject(abandonCtx, name, stored.Data, PutCondition{Generation: stored.Generation})
			if err == nil {
				return
			}
			if errors.Is(err, ErrPrecondition) {
				continue
			}
			s.logf("batch.auction_abandon_failed id=%q order_id=%q reason=%q", id, orderID, "write_failed")
			return
		}
		if !auctionStateIsRegistered(decoded.State) || decoded.terminal() {
			return
		}
		if decoded.LeaseOwner != "" || decoded.LeaseUntil > now.Unix() ||
			len(decoded.Grants) > 0 || len(decoded.KeptResults) > 0 ||
			decoded.SpotStarted || decoded.GrantsSettled || decoded.GrantCostMicrodollars > 0 {
			return
		}

		finalized := now.Unix()
		decoded.Status = StatusExpired
		decoded.FinalizedAt = &finalized
		decoded.RequestCounts = RequestCounts{Total: decoded.RequestCounts.Total}
		decoded.KeptResults = nil
		decoded.Usage = nil
		decoded.Error = map[string]any{
			"message": "pool batch registration could not be confirmed",
			"type":    "server_error",
			"code":    auctionAbandonReasonCreateUnanswered,
		}
		decoded.Pool = decoded.storedPoolInfo()
		decoded.LeaseOwner = ""
		decoded.LeaseUntil = 0
		decoded.NextAttemptAt = 0
		decoded.Results = nil

		encoded, err := json.Marshal(decoded)
		if err != nil {
			s.logf("batch.auction_abandon_failed id=%q order_id=%q reason=%q", id, orderID, "encode_failed")
			return
		}
		updated, err := s.putObject(abandonCtx, name, encoded, PutCondition{Generation: stored.Generation})
		if errors.Is(err, ErrPrecondition) {
			return
		}
		if err != nil {
			s.logf("batch.auction_abandon_failed id=%q order_id=%q reason=%q", id, orderID, "write_failed")
			return
		}
		_ = s.moveFinishedAuctionJob(shadowAs(abandonCtx, ShadowFinishing), decoded.ID, encoded, updated.Generation)
		s.logf(
			"batch.auction_abandoned id=%q order_id=%q reason=%q total=%d",
			decoded.ID,
			decoded.OrderID,
			auctionAbandonReasonCreateUnanswered,
			decoded.RequestCounts.Total,
		)
		return
	}
	s.logf("batch.auction_abandon_failed id=%q order_id=%q reason=%q", id, orderID, "rounds_exhausted")
}

// auctionOrderCancelEnded reports whether an orders/cancel answer confirms
// that orderID has ended in the control plane's book. A 404 order_not_found
// counts, as it does for the sweep: an order the book does not have is given
// no work. No other error does, and neither does an answer that names
// another order.
func auctionOrderCancelEnded(orderID string, res *trustedrouter.AuctionOrderCancelResult, err error) bool {
	if err != nil {
		return isAuctionOrderNotFound(err)
	}
	if res == nil || (res.OrderID != "" && res.OrderID != orderID) {
		return false
	}
	switch res.Status {
	case "canceled", "expired", "rejected":
		return true
	default:
		return false
	}
}

// removeAuctionObjects deletes the stored objects of a pool batch that was
// refused. It runs apart from the request's context and within its own time
// limit: a caller that has gone away, or whose time ran out, does not leave
// the objects behind.
func (s *Service) removeAuctionObjects(ctx context.Context, objects ...StoredObject) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auctionCleanupTimeout)
	defer cancel()
	for _, object := range objects {
		_ = s.deleteObject(cleanupCtx, object.Name, object.Generation)
	}
}

func (s *Service) createAuction(ctx context.Context, bearer string, req CreateRequest) (*Batch, *APIError) {
	id := randomID("batch_pool_", 16)
	orderID := auctionOrderIDForBatch(id)
	now := s.now()
	ownerLookupHash := trustedrouter.LookupHash(bearer)
	aj := newAuctionJob(id, orderID, ownerLookupHash, req, now)

	payload, err := json.Marshal(auctionEncryptedPayload{
		APIKeyLookupHash: ownerLookupHash,
		Requests:         req.Requests,
		Bounds:           req.auctionBounds,
	})
	if err != nil {
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, len(req.Requests), "encode_input")
		return nil, internalAPIError("could not encode batch")
	}
	if batchPlaintextTooLarge(len(payload)) {
		clear(payload)
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, len(req.Requests), "batch_too_large")
		return nil, &APIError{
			Status:  http.StatusRequestEntityTooLarge,
			Message: "batch input is too large",
			Type:    "invalid_request_error",
			Code:    "batch_too_large",
			Param:   "requests",
		}
	}
	var written createObjects
	var apiErr *APIError
	if s.createHeld {
		written, apiErr = s.writeHeldCreate(ctx, shadowPoolManifest(aj), payload, aj)
	} else {
		written, apiErr = s.writePoolFormat2(ctx, &aj, payload)
	}
	if apiErr != nil {
		return nil, apiErr
	}
	aj.storage = written.op
	if aj.storage != nil {
		// Registration is a send for the job. Require a fresh marker look
		// and carry the permission through every attempt and rewrite.
		if err := s.bindOperation(ctx, aj.storage, ""); err != nil {
			return nil, internalAPIError("cannot register batch " + id)
		}
		ctx = storageContext(ctx, aj.storage)
	}
	ctx = shadowContext(ctx, aj.side, ShadowCreate)
	activeObject := written.active
	cleanup := func() {
		if aj.storage != nil {
			s.removeHeldCreate(ctx, written)
		} else {
			s.removeAuctionObjects(ctx, activeObject, written.input)
		}
	}
	cancelOrder := func() (*trustedrouter.AuctionOrderCancelResult, error) {
		return s.auction.Orders.AuctionOrderCancel(context.WithoutCancel(ctx), trustedrouter.AuctionOrderCancelRequest{
			OrderID:          orderID,
			APIKeyLookupHash: ownerLookupHash,
		})
	}
	unknownOutcomeMessage := func(reason, message string) (*Batch, *APIError) {
		_, _ = cancelOrder()
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, len(req.Requests), reason)
		return nil, &APIError{
			Status:  http.StatusServiceUnavailable,
			Message: message,
			Type:    "server_error",
			Code:    "pool_unavailable",
		}
	}
	unknownOutcome := func(reason string) (*Batch, *APIError) {
		return unknownOutcomeMessage(reason, "pool batch registration could not be confirmed")
	}

	regRes, regErr := s.auction.Orders.AuctionOrderRegister(ctx, trustedrouter.AuctionOrderRegisterRequest{
		OrderID:          orderID,
		BatchID:          id,
		APIKeyLookupHash: ownerLookupHash,
		Grade:            auctionRegisterGrade(aj.Grade, aj.MinPrivacy),
		LimitBPS:         req.pool.LimitBPS,
		LifetimeSeconds:  req.pool.LifetimeSeconds,
		OnDeadline:       req.pool.OnDeadline,
		Instant:          req.pool.Instant,
		Requests:         req.auctionBounds,
	})
	if regErr != nil {
		if apiErr, definite := classifyAuctionRegisterError(regErr); definite {
			cleanup()
			s.logf("batch.auction_refused id=%q order_id=%q request_count=%d status=%d code=%q", id, orderID, len(req.Requests), apiErr.Status, apiErr.Code)
			return nil, apiErr
		}
		return unknownOutcome("register_unknown")
	}
	if regRes == nil || (regRes.OrderID != "" && regRes.OrderID != orderID) {
		return unknownOutcome("register_invalid_response")
	}

	outcome := *regRes
	if outcome.Status == "pending_new" {
		resolved, ok := s.pollAuctionPendingOrder(ctx, orderID, ownerLookupHash, outcome, func(status string) bool {
			return auctionRegisterStatusAccepted(status, req.pool.Instant)
		})
		if !ok {
			return unknownOutcome("pending_unresolved")
		}
		outcome = resolved
	}

	switch {
	case outcome.Status == "rejected":
		cleanup()
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d status=402 code=%q", id, orderID, len(req.Requests), "pool_insufficient_balance")
		return nil, &APIError{
			Status:  http.StatusPaymentRequired,
			Message: "insufficient balance for pool batch hold",
			Type:    "insufficient_balance_error",
			Code:    "pool_insufficient_balance",
		}
	case auctionRegisterStatusAccepted(outcome.Status, req.pool.Instant):
		expiresAt, ok := parseAuctionExpiresAt(outcome.ExpiresAt)
		if !ok || outcome.WorkspaceID == "" || outcome.CeilingPrice < 0 || outcome.HoldMicrodollars < 0 {
			return unknownOutcome("register_unusable_fields")
		}
		if aj.storage != nil && expiresAt.After(time.Unix(aj.storage.job.manifest.DeadlineBound, 0)) {
			return unknownOutcome("register_after_bound")
		}
		aj.State = auctionStateRegistered
		if aj.MinPrivacy == auctionMinPrivacyOpen {
			aj.State = auctionStateRegisteredOpen
		}
		aj.Status = StatusInProgress
		aj.ExpiresAt = expiresAt.Unix()
		aj.CeilingPrice = outcome.CeilingPrice
		aj.HoldMicrodollars = outcome.HoldMicrodollars
		aj.WorkspaceID = outcome.WorkspaceID

		updatedData, err := json.Marshal(aj)
		if err != nil {
			return unknownOutcome("encode_registered")
		}
		registeredObj, err := s.putObject(ctx, activeObject.Name, updatedData, PutCondition{Generation: activeObject.Generation})
		confirmedAJ, readBack := aj, false
		if err != nil {
			// The write may have landed with its answer lost, and a job
			// stored as registered is worked on. For a caller that has gone
			// nothing is confirmed: no one would get the batch's id, so its
			// order is canceled.
			var confirmed bool
			if ctx.Err() == nil {
				registeredObj, confirmedAJ, readBack, confirmed = s.confirmAuctionRegistered(ctx, id, aj, updatedData, activeObject.Generation)
			}
			if !confirmed {
				cancelRes, cancelErr := cancelOrder()
				if aj.Instant || auctionOrderCancelEnded(orderID, cancelRes, cancelErr) {
					s.abandonUnansweredAuctionJob(ctx, id, orderID)
				}
				s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, len(req.Requests), "update_registered_failed")
				return nil, &APIError{
					Status:  http.StatusServiceUnavailable,
					Message: "pool batch registration could not be confirmed; if it was registered, the batch is " + id,
					Type:    "server_error",
					Code:    "pool_unavailable",
				}
			}
		}
		s.logf("batch.auction_created id=%q order_id=%q endpoint=%q grade=%q request_count=%d", id, orderID, req.Endpoint, aj.Grade, len(req.Requests))
		publicBatch := aj.publicBatch()
		// A record that was read back can have been worked on since it was
		// written: its order may be handled as an ordinary one by now, and a
		// gateway that is being replaced leaves it to the others.
		if confirmedAJ.Instant && !confirmedAJ.terminal() && auctionJobDeadlineDue(confirmedAJ, s.now()) && !(readBack && s.draining()) {
			s.startInstantAuctionDeadline(registeredObj, confirmedAJ)
		}
		return &publicBatch, nil
	default:
		return unknownOutcome("register_unknown_status")
	}
}

func (s *Service) writePoolFormat2(ctx context.Context, aj *auctionJob, payload []byte) (createObjects, *APIError) {
	id, orderID := aj.ID, aj.OrderID
	// In shadow the epoch is picked and the manifest written before the
	// input; the input and every write of the record then carry their side
	// fields, the registration's rewrite included. With the switch off
	// aj.side is nil and ctx carries nothing.
	aj.side = s.shadowCreate(ctx, shadowPoolManifest(*aj))
	ctx = shadowContext(ctx, aj.side, ShadowCreate)
	encrypted, err := s.sealArtifact(ctx, id, "input", aj.InputObject, payload)
	clear(payload)
	if err != nil {
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, aj.RequestCounts.Total, "encryption_unavailable")
		return createObjects{}, internalAPIError("batch storage encryption unavailable")
	}
	inputObject, err := s.putObject(ctx, aj.InputObject, encrypted, PutCondition{Generation: 0})
	if err != nil {
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, aj.RequestCounts.Total, "storage_unavailable")
		return createObjects{}, internalAPIError("batch storage unavailable")
	}

	jobData, err := json.Marshal(aj)
	if err != nil {
		s.removeAuctionObjects(ctx, inputObject)
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, aj.RequestCounts.Total, "encode_job")
		return createObjects{}, internalAPIError("could not encode batch")
	}
	activeObject, err := s.putObject(ctx, auctionActiveJobName(id), jobData, PutCondition{Generation: 0})
	if err != nil {
		s.removeAuctionObjects(ctx, inputObject)
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, aj.RequestCounts.Total, "storage_unavailable")
		return createObjects{}, internalAPIError("batch storage unavailable")
	}
	return createObjects{active: activeObject, input: inputObject}, nil
}

// repeatAuctionWrite makes a conditional write again that storage did not
// answer, until it does: nil says that the write landed now and returns the
// stored object, ErrPrecondition that the object is not (or no longer) as the
// condition wants it, which the first try may have brought about itself. Any
// other error says that no try was answered, so the write may have landed and
// may land later.
func (s *Service) repeatAuctionWrite(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	return repeatUnanswered(ctx, s, func(ctx context.Context) (StoredObject, error) {
		return s.putObject(ctx, name, data, condition)
	})
}

// tryPutObject is putObject for a caller that knows what to do after a write that the
// store did not answer: one that panics is such a write.
func (s *Service) tryPutObject(ctx context.Context, name string, data []byte, condition PutCondition) (stored StoredObject, err error) {
	err = panicguard.Try("batch_write", "", func() (err error) {
		stored, err = s.putObject(ctx, name, data, condition)
		return err
	})
	return stored, err
}

// repeatUnanswered makes a write again, as repeatAuctionWrite says, that try
// makes in one go.
func repeatUnanswered[T any](ctx context.Context, s *Service, try func(context.Context) (T, error)) (T, error) {
	var (
		none T
		err  error
	)
	for range auctionWriteRepeats {
		if waitErr := s.auctionWait(ctx, auctionWriteRepeatPause); waitErr != nil {
			return none, waitErr
		}
		tryCtx, cancel := context.WithTimeout(ctx, auctionWriteRepeatLimit)
		var written T
		written, err = try(tryCtx)
		cancel()
		if err == nil || errors.Is(err, ErrPrecondition) {
			return written, err
		}
	}
	return none, err
}

// confirmAuctionRegistered reports whether a batch is stored as registered
// after the write that says so failed. The write is made again, apart from
// the request's context; where it is refused, the stored job says whether an
// earlier try landed. The job is returned as it is stored, with readBack when
// it was read: other gateways can have worked on it since it was written.
func (s *Service) confirmAuctionRegistered(ctx context.Context, id string, aj auctionJob, data []byte, generation int64) (object StoredObject, job auctionJob, readBack, confirmed bool) {
	ctx = context.WithoutCancel(ctx)
	stored, err := s.repeatAuctionWrite(ctx, auctionActiveJobName(id), data, PutCondition{Generation: generation})
	if err == nil {
		return stored, aj, false, true
	}
	if !errors.Is(err, ErrPrecondition) {
		return StoredObject{}, auctionJob{}, false, false
	}
	for n := range auctionWriteRepeats {
		if n > 0 && s.auctionWait(ctx, auctionWriteRepeatPause) != nil {
			return StoredObject{}, auctionJob{}, false, false
		}
		stored, decoded, retry, ok := s.confirmAuctionRegisteredAttempt(ctx, id, aj)
		if ok {
			return stored, decoded, true, true
		}
		if !retry {
			return StoredObject{}, auctionJob{}, false, false
		}
	}
	return StoredObject{}, auctionJob{}, false, false
}

// confirmAuctionRegisteredAttempt runs one bounded read, decode, and bind
// confirmation attempt under auctionWriteRepeatLimit, cancelling its context
// before returning. It reports retry=true only for transient storage Get errors.
func (s *Service) confirmAuctionRegisteredAttempt(ctx context.Context, id string, aj auctionJob) (StoredObject, auctionJob, bool, bool) {
	readCtx, cancel := context.WithTimeout(ctx, auctionWriteRepeatLimit)
	defer cancel()

	name := auctionActiveJobName(id)
	stored, err := s.store.Get(readCtx, name)
	if errors.Is(err, ErrNotFound) {
		// A batch that is done by now has moved on.
		name = auctionTerminalJobName(id)
		stored, err = s.store.Get(readCtx, name)
	}
	if err != nil {
		return StoredObject{}, auctionJob{}, isTransientAuctionGetError(err), false
	}
	if stored.Name != name && (aj.storage != nil || stored.Name != "") {
		return StoredObject{}, auctionJob{}, false, false
	}
	decoded, err := s.loadAuctionJobAs(readCtx, stored, "", ShadowCreate)
	if err != nil {
		return StoredObject{}, auctionJob{}, isTransientAuctionLoadError(err), false
	}
	if decoded.ID != id {
		return StoredObject{}, auctionJob{}, false, false
	}
	if aj.storage != nil {
		if !sameHeldJob(aj.storage.job, decoded.storage) {
			return StoredObject{}, auctionJob{}, false, false
		}
	} else if decoded.storage != nil {
		return StoredObject{}, auctionJob{}, false, false
	}
	if auctionStateIsRegistered(decoded.State) {
		return stored, decoded, false, true
	}
	return StoredObject{}, auctionJob{}, false, false
}

// isTransientAuctionGetError reports whether an error from store.Get is a
// transient storage read failure rather than object absence or a held refusal.
func isTransientAuctionGetError(err error) bool {
	if err == nil {
		return false
	}
	return !errors.Is(err, ErrNotFound) &&
		!errors.Is(err, errHeldKeyUnavailable) &&
		!errors.Is(err, errHeldNotClear) &&
		!errors.Is(err, sendcheck.ErrHelperUnavailable)
}

// isTransientAuctionLoadError reports whether an error from loadAuctionJobAs
// (with an empty caller) came from a transient manifest or marker store.Get
// rather than an invalid record/manifest/MAC, newer format, or key/clearance refusal.
func isTransientAuctionLoadError(err error) bool {
	if !isTransientAuctionGetError(err) {
		return false
	}
	var check *heldCheckError
	return !errors.Is(err, errStorageInvalid) &&
		!errors.Is(err, errFormatNewer) &&
		!errors.Is(err, errHeldKeyOperation) &&
		!errors.As(err, &check)
}

func auctionRegisterStatusAccepted(status string, instant bool) bool {
	switch status {
	case "new", "partially_filled", "filled":
		return true
	case "expired":
		return instant
	default:
		return false
	}
}

// pollAuctionPendingOrder asks for an order that is still being placed until
// it has a status that says more: rejected, or one that accepted takes. It
// reports false when none came, or the answer cannot be used.
func (s *Service) pollAuctionPendingOrder(
	ctx context.Context,
	orderID string,
	ownerLookupHash string,
	initial trustedrouter.AuctionOrderRegisterResult,
	accepted func(status string) bool,
) (trustedrouter.AuctionOrderRegisterResult, bool) {
	sleep := s.auctionSleep
	if sleep == nil {
		sleep = auctionSleepDefault
	}
	for range auctionPendingMaxPolls {
		if err := sleep(ctx, auctionPendingPollInterval); err != nil {
			return trustedrouter.AuctionOrderRegisterResult{}, false
		}
		statusRes, err := s.auction.Orders.AuctionOrderStatus(ctx, trustedrouter.AuctionOrderStatusRequest{
			OrderID:          orderID,
			APIKeyLookupHash: ownerLookupHash,
		})
		if err != nil {
			if ctx.Err() != nil {
				return trustedrouter.AuctionOrderRegisterResult{}, false
			}
			continue
		}
		if statusRes == nil || (statusRes.OrderID != "" && statusRes.OrderID != orderID) {
			return trustedrouter.AuctionOrderRegisterResult{}, false
		}
		switch {
		case statusRes.Status == "pending_new":
			continue
		case statusRes.Status == "rejected":
			merged := initial
			merged.Status = "rejected"
			return merged, true
		case accepted(statusRes.Status):
			if statusRes.HoldMicrodollars < 0 {
				return trustedrouter.AuctionOrderRegisterResult{}, false
			}
			merged := initial
			merged.Status = statusRes.Status
			if statusRes.ExpiresAt != "" {
				merged.ExpiresAt = statusRes.ExpiresAt
			}
			if statusRes.WorkspaceID != "" {
				merged.WorkspaceID = statusRes.WorkspaceID
			}
			if statusRes.HoldMicrodollars > 0 || merged.HoldMicrodollars == 0 {
				merged.HoldMicrodollars = statusRes.HoldMicrodollars
			}
			return merged, true
		default:
			return trustedrouter.AuctionOrderRegisterResult{}, false
		}
	}
	return trustedrouter.AuctionOrderRegisterResult{}, false
}

// classifyAuctionRegisterError maps definite control-plane refusals of
// orders/register (where no order was placed) to client APIErrors. Returns
// definite=false for every ambiguous/unknown outcome.
func classifyAuctionRegisterError(err error) (*APIError, bool) {
	var cpErr *trustedrouter.ControlPlaneError
	if !errors.As(err, &cpErr) {
		return nil, false
	}
	errType := strings.TrimSpace(cpErr.Type)
	message := strings.TrimSpace(cpErr.Message)
	switch cpErr.StatusCode {
	case http.StatusBadRequest:
		if errType == "" {
			return nil, false
		}
		if message == "" {
			message = "invalid pool batch"
		}
		return &APIError{
			Status:  http.StatusBadRequest,
			Message: message,
			Type:    "invalid_request_error",
			Code:    errType,
		}, true
	case http.StatusTooManyRequests:
		if errType == "" {
			return nil, false
		}
		if message == "" {
			message = "too many pool batches, retry later"
		}
		return &APIError{
			Status:  http.StatusTooManyRequests,
			Message: message,
			Type:    "rate_limit_error",
			Code:    errType,
		}, true
	case http.StatusForbidden:
		code := errType
		if code == "" {
			code = "forbidden"
		}
		if message == "" {
			message = "pool batch forbidden"
		}
		return &APIError{
			Status:  http.StatusForbidden,
			Message: message,
			Type:    "permission_error",
			Code:    code,
		}, true
	case http.StatusNotFound:
		if errType != "" {
			if message == "" {
				message = "invalid API key"
			}
			return &APIError{
				Status:  http.StatusUnauthorized,
				Message: message,
				Type:    "authentication_error",
				Code:    errType,
			}, true
		}
		if trustedrouter.AuctionUnavailable(err) {
			return &APIError{
				Status:  http.StatusServiceUnavailable,
				Message: "pool batches are temporarily unavailable",
				Type:    "server_error",
				Code:    "pool_unavailable",
			}, true
		}
		return nil, false
	case http.StatusConflict, http.StatusUnprocessableEntity:
		// Without the control plane's error type the answer is not known to
		// be its own refusal, as for 400 and 429.
		if errType == "" {
			return nil, false
		}
		code := errType
		if message == "" {
			message = "invalid pool batch"
		}
		return &APIError{
			Status:  http.StatusBadRequest,
			Message: message,
			Type:    "invalid_request_error",
			Code:    code,
		}, true
	case http.StatusServiceUnavailable:
		if errType == "pool_unavailable" && trustedrouter.AuctionUnavailable(err) {
			if message == "" {
				message = "pool batches are temporarily unavailable"
			}
			return &APIError{
				Status:  http.StatusServiceUnavailable,
				Message: message,
				Type:    "server_error",
				Code:    "pool_unavailable",
			}, true
		}
		if errType == "pool_index_unavailable" {
			if message == "" {
				message = "pool index price is temporarily unavailable"
			}
			return &APIError{
				Status:  http.StatusServiceUnavailable,
				Message: message,
				Type:    "server_error",
				Code:    "pool_index_unavailable",
			}, true
		}
		return nil, false
	default:
		return nil, false
	}
}

func (s *Service) prepareGetAuction(ctx context.Context, bearer, id string) (*PreparedBatch, *APIError) {
	if err := s.readMarker(ctx, id, trustedrouter.LookupHash(bearer)); err != nil {
		return nil, storageAPIError(err)
	}
	stored, err := s.store.Get(ctx, auctionActiveJobName(id))
	if errors.Is(err, ErrNotFound) {
		stored, err = s.store.Get(ctx, auctionTerminalJobName(id))
	}
	if errors.Is(err, ErrNotFound) {
		return nil, &APIError{Status: 404, Message: "batch not found", Type: "invalid_request_error", Code: "not_found"}
	}
	if err != nil {
		return nil, internalAPIError("batch storage unavailable")
	}
	aj, err := s.loadAuctionJob(ctx, stored, trustedrouter.LookupHash(bearer))
	if err != nil {
		return nil, storageAPIError(err)
	}
	if aj.OwnerLookupHash != trustedrouter.LookupHash(bearer) {
		return nil, &APIError{Status: 404, Message: "batch not found", Type: "invalid_request_error", Code: "not_found"}
	}
	// A sealed job is read with its two headers, a Pool job as a managed one
	// (PrepareGet): without them the read ends here.
	if sealedPoolJob(aj) {
		return nil, sealedHeaderRequiredError()
	}
	ctx = storageContext(ctx, aj.storage)
	ctx = shadowContext(ctx, aj.side, ShadowRead)
	prepared := &PreparedBatch{Batch: aj.publicBatch(), service: s, batchID: id, auction: true, storage: aj.storage, side: aj.side}
	if prepared.Batch.Status == StatusCompleted || prepared.Batch.Status == StatusExpired {
		prepared.ResultSet = true
		if aj.ResultsObject != "" {
			resultObject, err := s.store.Get(ctx, aj.ResultsObject)
			if err != nil {
				return nil, internalAPIError("batch results unavailable")
			}
			plaintext, err := s.openArtifact(ctx, id, "results", resultObject.Name, resultObject.Data)
			if err != nil {
				if aj.storage != nil {
					return nil, storageAPIError(err)
				}
				return nil, internalAPIError("batch results unavailable")
			}
			if err := json.Unmarshal(plaintext, &prepared.legacy); err != nil {
				clear(plaintext)
				return nil, internalAPIError("batch results unavailable")
			}
			clear(plaintext)
		} else if aj.State == auctionStateRegisteredOld {
			prepared.present, err = s.listItemResultPresenceAt(
				ctx, id, prepared.Batch.RequestCounts.Total, auctionItemResultPrefix(id), auctionOldItemResultName,
			)
			if err != nil {
				return nil, internalAPIError("batch results unavailable")
			}
			if prepared.Batch.Status == StatusCompleted {
				for _, exists := range prepared.present {
					if !exists {
						return nil, internalAPIError("batch results unavailable")
					}
				}
			}
		} else {
			runs, err := decodeAuctionKeptResults(aj.KeptResults, prepared.Batch.RequestCounts.Total)
			if err != nil {
				return nil, internalAPIError("batch results unavailable")
			}
			if prepared.Batch.Status == StatusCompleted {
				for _, run := range runs {
					if run == "" {
						return nil, internalAPIError("batch results unavailable")
					}
				}
			}
			prepared.auctionRuns = runs
		}
	}
	if err := storageCheck(ctx); err != nil {
		return nil, storageAPIError(err)
	}
	return prepared, nil
}
