package trustedrouter

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type sealedItemKey struct{}

type sealedItem struct {
	batchID string
	index   int64
	settled *sealedSettlementRecord
	// nonce is the invocation nonce of the item's authorization
	// (WithSealedItemJob). Without one the invocation has its own, as every
	// other request has.
	nonce string
	// stopped reports whether the run that the item was marked in was stopped.
	stopped func() bool
	// earlier says that the item's batch was created before sealedLevelFrom.
	earlier bool
}

// sealedLevelFrom is 2026-12-27T00:00:00Z in Unix seconds. From then on the
// requests of a new managed batch have a privacy level when they name none
// (SealedItemRouting). A gateway without that rule can have authorized an item
// of an earlier batch. The gateway that runs the item again has to ask with the
// same request: the control plane refuses another one under the item's key, and
// the item would lose the charge that it had. A managed batch is over 25 hours
// after its create, so the constant and sealedItem.earlier can go after that.
const sealedLevelFrom = 1_798_329_600

// WithSealedItem marks ctx as carrying the request of item index of the
// sealed batch batchID (first launch design, "The idempotency key"). The
// marker belongs to one worker attempt and must not be shared across items.
// ctx is the run's: when it is canceled the run was stopped, and the item is
// left to a later one (sealedItemStopped).
func WithSealedItem(ctx context.Context, batchID string, index int64) context.Context {
	return context.WithValue(ctx, sealedItemKey{}, sealedItem{
		batchID: batchID, index: index, settled: &sealedSettlementRecord{},
		stopped: func() bool { return errors.Is(ctx.Err(), context.Canceled) },
	})
}

// WithSealedItemJob names the job of ctx's item by the digest of the job's
// manifest, so that every attempt of the item is one invocation to the
// control plane (sealedItemNonce). createdAt is the job's create in Unix
// seconds, which decides whether the item's request has a privacy level when it
// names none (sealedLevelFrom).
func WithSealedItemJob(ctx context.Context, manifest [sha256.Size]byte, createdAt int64) context.Context {
	item, ok := ctx.Value(sealedItemKey{}).(sealedItem)
	if !ok {
		return ctx
	}
	item.nonce = sealedItemNonce(manifest, item.index)
	item.earlier = createdAt < sealedLevelFrom
	return context.WithValue(ctx, sealedItemKey{}, item)
}

// sealedItemNonce is the invocation nonce of item index of the job whose
// manifest has the digest manifest. The control plane answers a second
// authorization under the item's key with the first one and with the nonce
// that was given then, and the client uses such an answer only when the nonce
// is its own. An item that has no stored answer when its run ends can be run
// again, here or by another gateway. It gives the same nonce, so it gets back
// the authorization that it had, if it had one, and the control plane closes
// that one time.
//
// The key alone would not do. A caller names a batch, and can give a new job
// the id of one that was removed, or send an ordinary request under an item's
// key. The job has another manifest and the request a nonce of its own, so
// neither is let in on what the item was authorized for.
func sealedItemNonce(manifest [sha256.Size]byte, index int64) string {
	digest := sha256.New()
	digest.Write([]byte("trustedrouter sealed batch item invocation v1\x00"))
	digest.Write(manifest[:])
	_ = binary.Write(digest, binary.BigEndian, index)
	return hex.EncodeToString(digest.Sum(nil)[:16])
}

// sealedInvocationNonce is the nonce of ctx's item, or "" for a request that
// has only the nonce of its own invocation.
func sealedInvocationNonce(ctx context.Context) string {
	item, _ := ctx.Value(sealedItemKey{}).(sealedItem)
	return item.nonce
}

// sealedItemStopped reports whether ctx carries a sealed item whose run was
// stopped: the process ends, the worker lost the job, or another item ended
// the run. The item's own deadline and the job's hard end are not that: an
// item that they end has failed.
func sealedItemStopped(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	item, ok := ctx.Value(sealedItemKey{}).(sealedItem)
	return ok && item.stopped != nil && item.stopped()
}

// unlessStopped is ctx, and for a sealed item one under which nothing leaves
// once the item's run was stopped. That is asked with the job's own
// permission, as each request leaves, and after it: the permission can be
// waited for, and the run can be stopped meanwhile.
func unlessStopped(ctx context.Context) context.Context {
	if _, _, marked := SealedItem(ctx); !marked {
		return ctx
	}
	return sendcheck.With(ctx, func() error {
		if err := sendcheck.Check(ctx); err != nil {
			return err
		}
		if sealedItemStopped(ctx) {
			return context.Canceled
		}
		return nil
	})
}

// SealedSettlement is what a settlement of a marked request charged: the
// token counts sent (or returned for a replay), and the cost, billing mode,
// generation, provider and region, as the control plane answered them or the
// gateway priced them. CostKnown says whether the cost is known: an unknown
// cost is not an explicit zero.
type SealedSettlement struct {
	InputTokens      int
	OutputTokens     int
	CostMicrodollars int
	CostKnown        bool
	UsageType        string
	GenerationID     string
	Provider         string
	Region           string
}

// sealedSettlementRecord keeps the last settlement made under one mark, for
// the batch run that set the mark.
type sealedSettlementRecord struct {
	mu         sync.Mutex
	settled    SealedSettlement
	ok         bool
	unanswered *SealedSettlement
	booked     bool
}

// An unanswered attempt may already have committed. Keep it apart from
// both the last successful response and any price promised on a retry.
func noteUnansweredSealedSettlement(ctx context.Context, usage Usage) {
	if ctx == nil {
		return
	}
	item, ok := ctx.Value(sealedItemKey{}).(sealedItem)
	if !ok || item.settled == nil {
		return
	}
	item.settled.mu.Lock()
	defer item.settled.mu.Unlock()
	if item.settled.unanswered == nil {
		counts, _ := sealedCounts(usage)
		item.settled.unanswered = &SealedSettlement{InputTokens: counts.InputTokens, OutputTokens: counts.OutputTokens}
	}
}

// UnansweredSealedSettlement reports a settle attempt lost before its
// reply could be read. A report of an estimated cost never clears it.
func UnansweredSealedSettlement(ctx context.Context) (SealedSettlement, bool) {
	if ctx == nil {
		return SealedSettlement{}, false
	}
	item, ok := ctx.Value(sealedItemKey{}).(sealedItem)
	if !ok || item.settled == nil {
		return SealedSettlement{}, false
	}
	item.settled.mu.Lock()
	defer item.settled.mu.Unlock()
	if item.settled.unanswered == nil {
		return SealedSettlement{}, false
	}
	return *item.settled.unanswered, true
}

// SealedItemSettlement returns the last settlement Client.Settle made under
// ctx's mark. An item that runs under a grant has none: the item is not billed,
// and what it used is in the outcome of the grant's run (AuctionGrantOutcome).
func SealedItemSettlement(ctx context.Context) (SealedSettlement, bool) {
	if ctx == nil {
		return SealedSettlement{}, false
	}
	item, ok := ctx.Value(sealedItemKey{}).(sealedItem)
	if !ok || item.settled == nil {
		return SealedSettlement{}, false
	}
	item.settled.mu.Lock()
	defer item.settled.mu.Unlock()
	return item.settled.settled, item.settled.ok
}

// recordSealedSettlement keeps a settlement of a marked request, made with
// usage and answered with result, under ctx's mark. Its cost is known when
// the answer carries one.
func recordSealedSettlement(ctx context.Context, usage Usage, result *SettleResult) {
	recordSealedBilling(ctx, usage, result, false)
}

// Only a checked reply for the authorization sent by this invocation can
// establish a booked amount. A second terminal result on this mark needs
// reconciliation, even if an individual reply would establish an amount.
func recordSealedBilling(ctx context.Context, usage Usage, result *SettleResult, booked bool) {
	if ctx == nil || result == nil {
		return
	}
	item, ok := ctx.Value(sealedItemKey{}).(sealedItem)
	if !ok || item.settled == nil {
		return
	}
	settled := SealedSettlement{
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		UsageType:    result.UsageType,
		GenerationID: result.GenerationID,
		Provider:     result.Provider,
		Region:       result.Region,
	}
	if result.HasCost() {
		settled.CostMicrodollars, settled.CostKnown = result.CostMicrodollars, true
	}
	item.settled.mu.Lock()
	defer item.settled.mu.Unlock()
	item.settled.booked = booked && !item.settled.ok && item.settled.unanswered == nil
	item.settled.settled = settled
	item.settled.ok = true
}

// SealedItemPrice returns the mark and its booking status together.
// Presence of a reported cost alone says nothing about finality.
func SealedItemPrice(ctx context.Context) (settled SealedSettlement, present, booked bool) {
	if ctx == nil {
		return SealedSettlement{}, false, false
	}
	item, ok := ctx.Value(sealedItemKey{}).(sealedItem)
	if !ok || item.settled == nil {
		return SealedSettlement{}, false, false
	}
	item.settled.mu.Lock()
	defer item.settled.mu.Unlock()
	return item.settled.settled, item.settled.ok, item.settled.booked && item.settled.unanswered == nil
}

// RecordSealedItemCharge keeps under ctx's mark the charge of the settlement
// the gateway made with usage, as the gateway priced it (reported): the token
// counts settled and reported's cost, which is then known. A queued estimate
// cannot establish a terminal price. The rest of what the control
// plane answered for the settlement stays as recordSealedSettlement kept it.
// A report without a cost changes nothing, so that an unknown cost never
// replaces a known one, and neither is a request without the mark touched.
func RecordSealedItemCharge(ctx context.Context, usage Usage, reported *SettleResult) {
	if ctx == nil || !reported.HasCost() {
		return
	}
	item, ok := ctx.Value(sealedItemKey{}).(sealedItem)
	if !ok || item.settled == nil {
		return
	}
	item.settled.mu.Lock()
	defer item.settled.mu.Unlock()
	if item.settled.booked || (item.settled.ok && reported.AlreadySettled) {
		// A later gateway estimate cannot replace the terminal response.
		return
	}
	settled := item.settled.settled
	if !item.settled.ok {
		counts, valid := sealedCounts(usage)
		if !valid {
			return
		}
		settled.InputTokens, settled.OutputTokens = counts.InputTokens, counts.OutputTokens
	}
	settled.CostMicrodollars, settled.CostKnown = reported.CostMicrodollars, true
	item.settled.settled = settled
	item.settled.ok = true
}

// SealedItem reports the sealed item that ctx carries.
func SealedItem(ctx context.Context) (batchID string, index int64, ok bool) {
	if ctx == nil {
		return "", 0, false
	}
	item, ok := ctx.Value(sealedItemKey{}).(sealedItem)
	return item.batchID, item.index, ok
}

// SealedItemRouting is the routing preferences under which the request that ctx
// carries is authorized and sent. An item of a sealed batch goes to a
// confidential provider unless its request asks for another privacy level
// (docs/design/sealed-batches-first-launch.md). So one that names no
// provider.min_privacy asks for "confidential". A level that the request names
// stands, a lower one too, and so does every other preference. provider itself
// is not changed.
//
// An item that runs under a grant has its level from the grant
// (sealedItemGrantAllowed), and an ordinary request has what it came with. So
// has an item of a batch that was created before the rule (sealedLevelFrom).
func SealedItemRouting(ctx context.Context, provider *qtypes.ProviderRouting) *qtypes.ProviderRouting {
	if !lacksSealedLevel(ctx, provider) {
		return provider
	}
	var routing qtypes.ProviderRouting
	if provider != nil {
		routing = *provider
	}
	routing.MinPrivacy = "confidential"
	return &routing
}

// sealedLevelApplies reports whether the request that ctx carries has a privacy
// level when it names none.
func sealedLevelApplies(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	item, sealed := ctx.Value(sealedItemKey{}).(sealedItem)
	return sealed && !item.earlier && auctionGrantRunFromContext(ctx) == nil
}

// lacksSealedLevel reports whether that request, with provider as its routing
// preferences, names none.
func lacksSealedLevel(ctx context.Context, provider *qtypes.ProviderRouting) bool {
	return sealedLevelApplies(ctx) && (provider == nil || strings.TrimSpace(provider.MinPrivacy) == "")
}

// ExplainSealedLevel is message, the text of a refusal that a request can get
// because it asks for confidential providers. For an item that asks for them when
// it names no level (SealedItemRouting) it also says that: the customer may not
// have named one. A trusted level is always the request's own.
func ExplainSealedLevel(ctx context.Context, message string) string {
	if !sealedLevelApplies(ctx) || !ConfidentialOnly(ctx) || TrustedOnly(ctx) {
		return message
	}
	const level = "A request of a sealed batch goes to confidential providers alone unless it names another provider.min_privacy."
	if message = strings.TrimRight(strings.TrimSpace(message), "."); message == "" {
		return level
	}
	return message + ". " + level
}

// explainSealedRefusal is err, the control plane's answer to an authorization,
// with the message of ExplainSealedLevel when it refuses the model under the
// request's routing preferences.
func explainSealedRefusal(ctx context.Context, err error) error {
	var refused *ControlPlaneError
	if !errors.As(err, &refused) || refused.StatusCode != http.StatusBadRequest || refused.Type != "model_not_supported" {
		return err
	}
	explained := *refused
	if explained.Message = ExplainSealedLevel(ctx, refused.Message); explained.Message == refused.Message {
		return err
	}
	return &explained
}

func sealedRouteUnavailableError(path string) *ControlPlaneError {
	return &ControlPlaneError{
		Path:       path,
		StatusCode: http.StatusBadRequest,
		Type:       "sealed_route_unavailable",
		Message:    "this route is not available for sealed batch items",
	}
}

// sealedItemIdempotencyKeyAllowed is the first launch's rule that every
// charge a sealed item makes names its item: its key is the item's key,
// tr-batch:<batch id>:<index>, exactly. No path open to a sealed item derives
// another key from it.
func sealedItemIdempotencyKeyAllowed(batchID string, index int64, key string) bool {
	return batchID != "" && index >= 0 && key == fmt.Sprintf("tr-batch:%s:%d", batchID, index)
}

// sealedChatRouteAllowed lists the routes of the batch endpoints. A route
// that fans out, serial selection and web search each authorize under a route
// of their own, so a marked request that reached one is refused here even if
// the handler's refusal missed it.
func sealedChatRouteAllowed(routeType string) bool {
	switch routeType {
	case "chat.completions", "responses", "messages":
		return true
	default:
		return false
	}
}

// sealedEmbeddingsRouteAllowed is given the route exactly as it is put on
// the wire.
func sealedEmbeddingsRouteAllowed(routeType string) bool {
	return routeType == "embeddings"
}

// sealedValidateRouteAllowed lists the routes a marked request's key is
// validated under: the paths of the two batch endpoints whose parse may ask
// whether the key is lenient. The route is compared exactly as it is put on
// the wire.
func sealedValidateRouteAllowed(route string) bool {
	return route == "/v1/chat/completions" || route == "/v1/responses"
}

// ForSealedItem reports whether a was authorized for a sealed item's request.
func (a *Authorization) ForSealedItem() bool {
	return a != nil && a.sealed
}

// sealedRequest reports whether a control-plane call is made for a sealed
// item: ctx carries an item's mark, or auth was authorized for one. A
// settlement or refund queued for a retry outlives the request's context;
// its authorization carries the mark.
func sealedRequest(ctx context.Context, auth *Authorization) bool {
	_, _, sealed := SealedItem(ctx)
	return sealed || auth.ForSealedItem() || sealedDetached(ctx)
}

// sealedItemOrder is the id of the order that the sealed batch batchID works
// off, and false for a batch that is not a Pool batch. The two ids carry the
// same digits (internal/batch makes both), so an item and a grant can be
// compared here.
func sealedItemOrder(batchID string) (string, bool) {
	digits, pooled := strings.CutPrefix(batchID, "batch_pool_")
	return "pool_" + digits, pooled && digits != ""
}

// sealedItemGrantAllowed reports whether an item of the sealed batch batchID
// may be authorized under run, or without a grant if run is nil
// (docs/design/sealed-pool-orders.md, "Running"). An item of a Pool batch runs
// under a grant of its own batch's order and in no other way, so nothing but
// the settlement of a portion ever charges for it. The grant is not an open
// one, which could name a provider without a confidential grade. An item of a
// managed batch has no grant.
//
// The grant names one of the Pool's confidential routes exactly. For any other
// Pool item the privacy that the request asks for is checked, and that lets it
// through on a confidential route that the Pool does not have.
//
// Nor is the grant one of a provider that is reached through a separate process
// where the batch's check cannot be asked (HelperProvider). That provider's
// client would refuse the item too, but its
// refusal stops everything that the job does, giving the portion back included,
// so the job's next pass would go on with the same portion. Refused here, the
// portion ends unused and the job goes on to another one.
//
// That the request asks for confidential providers, is pinned to the grant's
// provider alone and names the grant's model is checked for it as for every
// grant that is not open (authorizeAuctionGrant).
func sealedItemGrantAllowed(batchID string, run *AuctionGrantRun) bool {
	order, pooled := sealedItemOrder(batchID)
	if run == nil {
		return !pooled
	}
	grant := run.Grant()
	upstream, confidential := ConfidentialAuctionRoute(grant.Provider, grant.Model)
	return pooled && grant.OrderID == order && !grant.Open &&
		confidential && grant.UpstreamModel == upstream && !HelperProvider(grant.Provider)
}

// validateSealedChatAuthorization refuses a sealed item's request that must not
// be authorized. One of a managed batch has to name its privacy level by now
// (SealedItemRouting): without one the control plane could choose any provider,
// and nobody would have asked for that.
func validateSealedChatAuthorization(ctx context.Context, req *qtypes.OpenAIChatRequest, routeType, path string) (bool, error) {
	batchID, index, sealed := SealedItem(ctx)
	if !sealed {
		return false, nil
	}
	if !sealedChatRouteAllowed(routeType) {
		return true, sealedRouteUnavailableError(path)
	}
	run := auctionGrantRunFromContext(ctx)
	if req != nil && sealedItemIdempotencyKeyAllowed(batchID, index, req.IdempotencyKey) && sealedItemGrantAllowed(batchID, run) &&
		!lacksSealedLevel(ctx, req.Provider) {
		return true, nil
	}
	refused := sealedRouteUnavailableError(path)
	if run != nil {
		// The batch worker chose the key and the grant, so this refusal says
		// nothing about the request. The run notes it, and the item stays
		// open. A refusal that the run does not know of is read as one of the
		// request itself, and would become the item's answer.
		run.recordAuthorizeFailureIfUnclaimed(refused.StatusCode, refused.Type)
	}
	return true, refused
}

func validateSealedEmbeddingsAuthorization(ctx context.Context, req *qtypes.EmbeddingRequest, routeType, path string) (bool, error) {
	batchID, index, sealed := SealedItem(ctx)
	if !sealed {
		return false, nil
	}
	// No grant is one for embeddings, so an item of a Pool batch, which runs
	// under a grant alone, has no embeddings request.
	if auctionGrantRunFromContext(ctx) != nil || !sealedItemGrantAllowed(batchID, nil) ||
		req == nil || !sealedEmbeddingsRouteAllowed(routeType) || !sealedItemIdempotencyKeyAllowed(batchID, index, req.IdempotencyKey) ||
		lacksSealedLevel(ctx, req.Provider) {
		return true, sealedRouteUnavailableError(path)
	}
	return true, nil
}

// keepUsableRoutes leaves in auth only the routes that this build can use for
// the request, in the control plane's order, and makes the first of them the
// authorization's own. The control plane's catalog does not know which routes
// those are. Two kinds are taken out:
//
//   - for a request that asks for confidential or trusted providers alone, a
//     route that this build does not admit as one (privateRouteAllowed). The
//     catalog can gain such a route before a release of the gateway admits it.
//     The request goes to the admitted ones.
//   - for a sealed item, a route through a separate process where the batch's
//     check cannot be asked (HelperRoute). The provider's client refuses a
//     request that carries the check, and that refusal stops all of the job's
//     work, not only the item's: every later pass would begin with the same
//     route and stop again, until the job's time is over.
//
// What is left still passes every check that an authorization passes. When no
// route is admitted at all, the authorization stays as it is, and
// validateConfidentialAuthorization refuses it. When only the second rule leaves
// nothing, the item is refused, and its answer says so.
//
// A request that allows no fallbacks is given one route by the control plane.
// With several, nothing is taken out: that could leave one, which the caller did
// not allow, and the gateway's own check of the number (cmd/enclave,
// validateAuthorizationRouting) would see nothing wrong. An item is refused then
// on every endpoint. An ordinary request is judged as it came.
func keepUsableRoutes(ctx context.Context, auth *Authorization, fallbacks bool, path string) *ControlPlaneError {
	_, _, sealed := SealedItem(ctx)
	floor := ConfidentialOnly(ctx)
	if !sealed && !floor {
		return nil
	}
	routes := auth.RouteCandidates
	if len(routes) == 0 {
		routes = []RouteCandidate{auth.ownRoute()}
	}
	if !fallbacks && len(routes) > 1 {
		if !sealed {
			return nil
		}
		return &ControlPlaneError{
			Path:       path,
			StatusCode: http.StatusBadGateway,
			Type:       "routing_integrity_error",
			Message:    "routing integrity check failed",
		}
	}
	admitted := 0
	var kept []RouteCandidate
	for _, route := range routes {
		if floor && !auth.privateRoute(ctx, route) {
			continue
		}
		admitted++
		// An omitted member is the authorization's own, as it is when the
		// route is used.
		if !sealed || !HelperRoute(cmp.Or(route.Provider, auth.Provider), cmp.Or(route.Model, auth.Model), route.UpstreamModel) {
			kept = append(kept, route)
		}
	}
	switch {
	case admitted == 0 || len(kept) == len(routes):
		return nil
	case len(kept) == 0:
		return &ControlPlaneError{
			Path:          path,
			StatusCode:    http.StatusBadRequest,
			Type:          "sealed_route_unavailable",
			Message:       ExplainSealedLevel(ctx, "no provider that takes sealed batch items offers this model under the request's routing preferences"),
			noSealedRoute: true,
		}
	}
	auth.RouteCandidates = kept
	auth.setOwnRoute(kept[0])
	return nil
}

// SealedItemHasNoRoute reports whether err is this client's refusal of a sealed
// item because no route was left for it, and gives the message. A reply of the
// control plane is never taken for one, whatever status and type it has.
func SealedItemHasNoRoute(err error) (message string, ok bool) {
	var refused *ControlPlaneError
	if !errors.As(err, &refused) || !refused.noSealedRoute {
		return "", false
	}
	return refused.Message, true
}

// What a body sent to the control plane keeps for a sealed item: the members
// that price and route the request, and the gateway's own ids, each with its
// type, nested members included. Every other member is dropped: a label the
// caller set (user, session, trace, metadata, tags, referrer, categories, the
// client's context), a digest of the content (the request fingerprint, the
// cache affinity key), what key validation learned of the body (a contract
// rejection, the lenience probe), a member of a listed object that the object
// does not define, and any member a later change adds to these bodies until
// it is listed here. A listed member whose value has another type is not
// dropped: dropping a routing preference could widen the request, so the body
// is refused (sealedMemberTypeError).
//
// A keep function returns what is kept of value, and false when value does
// not have the member's type.
type sealedKeep func(value any) (any, bool)

// sealedProviderMembers lists the supported routing preferences for a marked item.
var sealedProviderMembers = map[string]sealedKeep{
	"preferred_max_latency":    keepSealedThreshold,
	"preferred_min_throughput": keepSealedThreshold,
	"allow_fallbacks":          keepSealedBool,
	"billing":                  keepSealedString,
	"country":                  keepSealedString,
	"data_collection":          keepSealedString,
	"headquarters_country":     keepSealedString,
	"ignore":                   keepSealedStringList,
	"jurisdiction":             keepSealedString,
	"max_price": keepSealedObject(map[string]sealedKeep{
		"prompt":     keepSealedDecimal,
		"completion": keepSealedDecimal,
	}),
	"min_privacy":        keepSealedString,
	"only":               keepSealedStringList,
	"order":              keepSealedStringList,
	"provider_country":   keepSealedString,
	"require_parameters": keepSealedBool,
	"sort": keepSealedEither(keepSealedString, keepSealedObject(map[string]sealedKeep{
		"sort":      keepSealedString,
		"strategy":  keepSealedString,
		"by":        keepSealedString,
		"partition": keepSealedString,
	})),
	"usage":      keepSealedString,
	"usage_type": keepSealedString,
	"zdr":        keepSealedBool,
}

var (
	sealedAuthorizeBody = keepSealedObject(map[string]sealedKeep{
		"api_key_lookup_hash":    keepSealedString,
		"model":                  keepSealedString,
		"models":                 keepSealedStringList,
		"estimated_input_tokens": keepSealedInteger,
		"max_output_tokens":      keepSealedInteger,
		"max_tokens":             keepSealedInteger,
		"region":                 keepSealedString,
		"route_type":             keepSealedString,
		"idempotency_key":        keepSealedString,
		"idempotency_key_source": keepSealedString,
		"stream":                 keepSealedBool,
		"provider":               keepSealedObject(sealedProviderMembers),
		"allow_fallbacks":        keepSealedBool,
		"service_tier":           keepSealedString,
		"requested_parameters":   keepSealedStringList,
		"input_modalities":       keepSealedStringList,
		"inference_receipt":      keepSealedBool,
		"rampart_applied":        keepSealedBool,
		"additional_cost_reservation_microdollars": keepSealedInteger,
		"app": keepSealedString,
		// Added at the authorize seam, after the body is built.
		"invocation_nonce":   keepSealedString,
		"gateway_request_id": keepSealedString,
		"spend_lease_echo": keepSealedObject(map[string]sealedKeep{
			"lease_id":               keepSealedString,
			"state":                  keepSealedString,
			"remaining_micro":        keepSealedInteger,
			"enclave_estimate_micro": keepSealedInteger,
			"catalog_version":        keepSealedString,
			"would_admit":            keepSealedBool,
		}),
	})
	sealedSettleBody = keepSealedObject(map[string]sealedKeep{
		"authorization_id":               keepSealedString,
		"gateway_request_id":             keepSealedString,
		"request_id":                     keepSealedString,
		"status":                         keepSealedString,
		"finish_reason":                  keepSealedString,
		"streamed":                       keepSealedBool,
		"usage_estimated":                keepSealedBool,
		"elapsed_seconds":                keepSealedNumber,
		"selected_model":                 keepSealedString,
		"selected_endpoint":              keepSealedString,
		"route_type":                     keepSealedString,
		"app":                            keepSealedString,
		"actual_input_tokens":            keepSealedInteger,
		"actual_output_tokens":           keepSealedInteger,
		"reasoning_tokens":               keepSealedInteger,
		"price_tier_input_tokens":        keepSealedInteger,
		"cache_read_input_tokens":        keepSealedInteger,
		"cache_creation_input_tokens":    keepSealedInteger,
		"cache_creation_1h_input_tokens": keepSealedInteger,
		"additional_cost_microdollars":   keepSealedInteger,
		"service_tier":                   keepSealedString,
	})
	sealedRefundBody = keepSealedObject(map[string]sealedKeep{
		"authorization_id":   keepSealedString,
		"gateway_request_id": keepSealedString,
		"error_status":       keepSealedInteger,
		"error_type":         keepSealedString,
		"elapsed_seconds":    keepSealedNumber,
		"streamed":           keepSealedBool,
		"selected_model":     keepSealedString,
		"selected_endpoint":  keepSealedString,
		"route_type":         keepSealedString,
		"app":                keepSealedString,
	})
	sealedValidateBody = keepSealedObject(map[string]sealedKeep{
		"api_key_lookup_hash": keepSealedString,
		"route_type":          keepSealedString,
	})
)

func keepSealedString(value any) (any, bool) {
	text, ok := value.(string)
	return text, ok
}

func keepSealedBool(value any) (any, bool) {
	flag, ok := value.(bool)
	return flag, ok
}

func keepSealedInteger(value any) (any, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return nil, false
	}
	if _, err := number.Int64(); err != nil {
		return nil, false
	}
	return number, true
}

func keepSealedNumber(value any) (any, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return nil, false
	}
	if _, err := number.Float64(); err != nil {
		return nil, false
	}
	return number, true
}

// The router accepts a scalar or a nonempty set of these four percentiles.
func keepSealedThreshold(value any) (any, bool) {
	finite := func(raw any) (any, bool) {
		n, ok := raw.(json.Number)
		if !ok {
			return nil, false
		}
		f, err := n.Float64()
		return n, err == nil && f >= 0 && !math.IsInf(f, 0) && !math.IsNaN(f)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return finite(value)
	}
	kept := make(map[string]any)
	for _, name := range []string{"p50", "p75", "p90", "p99"} {
		if raw, ok := object[name]; ok {
			n, valid := finite(raw)
			if !valid {
				return nil, false
			}
			kept[name] = n
		}
	}
	return kept, len(kept) > 0
}

// keepSealedDecimal keeps a number, or a string that spells a finite number,
// as a price limit may be written.
func keepSealedDecimal(value any) (any, bool) {
	if number, ok := keepSealedNumber(value); ok {
		return number, true
	}
	text, ok := value.(string)
	if !ok {
		return nil, false
	}
	parsed, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsInf(parsed, 0) || math.IsNaN(parsed) {
		return nil, false
	}
	return text, true
}

func keepSealedStringList(value any) (any, bool) {
	list, ok := value.([]any)
	if !ok {
		return nil, false
	}
	for _, item := range list {
		if _, ok := item.(string); !ok {
			return nil, false
		}
	}
	return list, true
}

// keepSealedObject keeps an object's listed members, each as its own keep
// function keeps it, and drops the others; null stands for a listed member as
// it is. A listed member of another type makes the object not kept.
func keepSealedObject(members map[string]sealedKeep) sealedKeep {
	return func(value any) (any, bool) {
		object, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		kept := make(map[string]any, len(object))
		for name, member := range object {
			keep, listed := members[name]
			if !listed {
				continue
			}
			if member == nil {
				kept[name] = nil
				continue
			}
			out, ok := keep(member)
			if !ok {
				return nil, false
			}
			kept[name] = out
		}
		return kept, true
	}
}

func keepSealedEither(keeps ...sealedKeep) sealedKeep {
	return func(value any) (any, bool) {
		for _, keep := range keeps {
			if out, ok := keep(value); ok {
				return out, true
			}
		}
		return nil, false
	}
}

// sealedMemberTypeError refuses a sealed item's control-plane body in which
// a listed member has a value of another type.
func sealedMemberTypeError(path string) *ControlPlaneError {
	return &ControlPlaneError{
		Path:       path,
		StatusCode: http.StatusBadRequest,
		Type:       "invalid_request_error",
		Message:    "a routing preference of this sealed batch item has a value of another type",
	}
}

// marshalControlPlaneBody serializes a body sent to path on the control
// plane: the one place where a sealed item's bodies are made. For a sealed
// request (sealedRequest) the body is serialized from schema alone, after
// every member is in it; an unmarked request's body is serialized as it is.
func marshalControlPlaneBody(ctx context.Context, auth *Authorization, path string, body map[string]any, schema sealedKeep) ([]byte, error) {
	encoded, err := json.Marshal(body)
	if err != nil || !sealedRequest(ctx, auth) {
		return encoded, err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, err
	}
	kept, ok := schema(decoded)
	if !ok {
		return nil, sealedMemberTypeError(path)
	}
	if fields, ok := kept.(map[string]any); ok {
		if _, present := fields["app"]; present {
			fields["app"] = "TrustedRouter Batch"
		}
	}
	return json.Marshal(kept)
}

// The outer handler needs only the error, but the sealed worker needs
// the recorded outcome too. This makes one request, with the same budget and
// endpoint as an ordinary refund. For an item's later attempt, a reply that
// does not say how the authorization was closed is an error, and the refund
// is sent again (untilAnswered).
func (c *Client) postSealedRefund(ctx context.Context, auth *Authorization, endpoint int, body []byte, bootAuth string) (*SettleResult, error) {
	var raw json.RawMessage
	if _, err := c.postJSONBytesWithBootAuthAtEndpoint(ctx, refundPath, body, &raw, endpoint, bootAuth); err != nil {
		noteUnansweredSealedSettlement(ctx, Usage{})
		return nil, err
	}
	defer clear(raw)
	envelope, ok := sealedBookingFields(raw)
	if !ok || len(envelope) != 1 {
		noteUnansweredSealedSettlement(ctx, Usage{})
		return nil, fmt.Errorf("trustedrouter: ambiguous sealed refund")
	}
	data := envelope["data"]
	var result SettleResult
	if err := json.Unmarshal(data, &result); err != nil {
		noteUnansweredSealedSettlement(ctx, Usage{})
		return nil, fmt.Errorf("trustedrouter: invalid sealed refund")
	}
	if (sealedDetached(ctx) || auth.SealedItemAgain()) && !sealedAuthorizationClosed(body, data, &result, nil) {
		noteUnansweredSealedSettlement(ctx, Usage{})
		return nil, fmt.Errorf("trustedrouter: unconfirmed sealed refund")
	}
	booked := sealedBound(ctx) && sealedBookingConfirmed(body, data, &result, nil)
	if booked || auth.SealedItemAgain() {
		recordSealedBilling(ctx, Usage{InputTokens: result.InputTokens, OutputTokens: result.OutputTokens}, &result, booked)
	} else {
		noteUnansweredSealedSettlement(ctx, Usage{})
	}
	return &result, nil
}

// The envelope and its data are each one complete JSON value. Check
// member names before reading any outcome, including the data member.
// Ordinary JSON struct matching accepts case variants and repeated fields.
func sealedBookingFields(raw []byte) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok || name == "" {
			return nil, false
		}
		for _, r := range name {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
				return nil, false
			}
		}
		if _, seen := fields[name]; seen {
			return nil, false
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return nil, false
		}
		fields[name] = v
	}
	end, err := dec.Token()
	return fields, err == nil && end == json.Delim('}')
}

// postSealedSettlement shares the original frozen body, authority and
// retry policy. Read terminal evidence from the billing reply itself,
// before the gateway enriches usage for its caller. For an item's later
// attempt, a reply that does not say how the authorization was closed is no
// answer, and the settlement is sent again (untilAnswered).
func (c *Client) postSealedSettlement(ctx context.Context, auth *Authorization, body []byte, usage Usage) (*SettleResult, error) {
	counts, valid := sealedCounts(usage)
	var result SettleResult
	booked := false
	err := c.untilAnswered(ctx, auth, func(ctx context.Context) error {
		var raw json.RawMessage
		if err := c.postSettlementJSON(ctx, auth, body, &raw); err != nil {
			return err
		}
		defer clear(raw)
		envelope, ok := sealedBookingFields(raw)
		data := envelope["data"]
		result = SettleResult{}
		if !ok || len(envelope) != 1 || json.Unmarshal(data, &result) != nil {
			return fmt.Errorf("trustedrouter: ambiguous sealed settlement")
		}
		if (sealedDetached(ctx) || auth.SealedItemAgain()) && !sealedAuthorizationClosed(body, data, &result, &counts) {
			return fmt.Errorf("trustedrouter: unconfirmed sealed settlement")
		}
		booked = sealedBound(ctx) && valid && sealedBookingConfirmed(body, data, &result, &counts)
		return nil
	})
	if err != nil {
		noteUnansweredSealedSettlement(ctx, usage)
		return nil, err
	}
	if valid {
		usage = counts
	}
	// Keep the winning reply together even if its usage disagreed with
	// this request. Such a reply still needs reconciliation.
	if result.AlreadySettled && result.InputTokens >= 0 && result.OutputTokens >= 0 {
		usage.InputTokens, usage.OutputTokens = result.InputTokens, result.OutputTokens
	}
	recordSealedBilling(ctx, usage, &result, booked)
	return &result, nil
}

// Only the explicit result for this authorization can establish a price.
// The replay path currently defaults missing settlement amounts to zero,
// so a zero on a replayed charge still requires the typed ledger read.
func sealedBookingConfirmed(body, reply []byte, result *SettleResult, sent *Usage) bool {
	if !sealedReplyComplete(body, reply, result, sent) {
		return false
	}
	switch result.FinalizationOutcome {
	case "refunded":
		fresh := sent == nil && result.Disposition == "finalized" && result.Settled && !result.AlreadySettled
		replay := result.Disposition == "already_finalized" && result.AlreadySettled && !result.Settled
		return result.CostMicrodollars == 0 && (fresh || replay)
	case "settled":
		if sent != nil && result.Disposition == "finalized" && result.Settled && !result.AlreadySettled {
			return result.CostMicrodollars >= 0
		}
		return result.Disposition == "already_finalized" && result.Settled && result.AlreadySettled && result.CostMicrodollars > 0
	case "reaped_snapshot":
		return result.Disposition == "reaped_snapshot" && result.Settled && result.AlreadySettled && result.CostMicrodollars > 0
	default:
		return false
	}
}

// sealedReplyComplete reports whether reply names the authorization of body,
// an amount, and the token counts that belong to it, sent's own if sent is
// given.
func sealedReplyComplete(body, reply []byte, result *SettleResult, sent *Usage) bool {
	fields, ok := sealedBookingFields(reply)
	if !ok || (string(fields["settled"]) != "true" && string(fields["settled"]) != "false") {
		return false
	}
	if v, seen := fields["already_settled"]; seen && string(v) != "true" && string(v) != "false" {
		return false
	}
	var request, response struct {
		ID string `json:"authorization_id"`
	}
	if json.Unmarshal(body, &request) != nil || json.Unmarshal(reply, &response) != nil || request.ID == "" || request.ID != response.ID ||
		!result.HasCost() || result.InputTokens < 0 || result.OutputTokens < 0 || result.OutputTokens > math.MaxInt-result.InputTokens {
		return false
	}
	// The decimal is optional compatibility data. It can never supply
	// the price. When present it must agree with the integer booking.
	if v, present := fields["cost"]; present && !sealedDecimalAgrees(v, result.CostMicrodollars) {
		return false
	}
	// A paid replay or snapshot can describe another attempt. Never
	// pair its amount with this attempt's counts. A refund request has
	// no usage of its own, so any winning charge needs both counts too.
	input, output := fields["input_tokens"], fields["output_tokens"]
	replayedCharge := result.AlreadySettled && result.FinalizationOutcome != "refunded"
	if replayedCharge || input != nil || output != nil {
		if input == nil || output == nil || string(input) == "null" || string(output) == "null" {
			return false
		}
		// A refund has no usage of its own. A replay with defaulted counts
		// cannot establish a charge for it.
		if sent == nil && replayedCharge && result.InputTokens == 0 && result.OutputTokens == 0 {
			return false
		}
		if sent != nil && (sent.InputTokens != result.InputTokens || sent.OutputTokens != result.OutputTokens) {
			return false
		}
	}
	return true
}

// sealedAuthorizationClosed reports whether reply says that the authorization
// that body settles or gives back is closed, and at what cost: by this very
// terminal, or before it by the settlement or refund of another attempt of the
// item, with that one's own counts and cost. A terminal that was left to be
// sent later has nothing more to do then, and a later attempt of the item has
// its price. A reply for another authorization, one that calls the outcome
// pending and one without an amount leave both open.
func sealedAuthorizationClosed(body, reply []byte, result *SettleResult, sent *Usage) bool {
	if sealedBookingConfirmed(body, reply, result, sent) {
		return true
	}
	if !result.AlreadySettled {
		return false
	}
	// What a model without a price was charged is zero. The control plane
	// answers a missing amount with zero too, and then with no tokens.
	free := result.CostMicrodollars == 0 && result.Settled &&
		result.FinalizationOutcome == "settled" && result.Disposition == "already_finalized"
	return sealedBookingConfirmed(body, reply, result, nil) ||
		(free && sealedReplyComplete(body, reply, result, nil))
}

// Compare the JSON dollar amount exactly, including exponent notation.
// Limit both the number of input bytes and the exponent. Never scale an
// integer or round a fraction when checking the signed price.
func sealedDecimalAgrees(raw []byte, microdollars int) bool {
	if len(raw) == 0 || len(raw) > 64 || microdollars < 0 ||
		!json.Valid(raw) || len(bytes.TrimSpace(raw)) != len(raw) {
		return false
	}
	text, negative := strings.CutPrefix(string(raw), "-")
	if len(text) == 0 || text[0] < '0' || text[0] > '9' {
		return false
	}
	exponent := 0
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		n, err := strconv.ParseInt(text[i+1:], 10, 16)
		if err != nil || n < -64 || n > 64 {
			return false
		}
		exponent = int(n)
		text = text[:i]
	}
	whole, fraction, _ := strings.Cut(text, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return microdollars == 0
	}
	if negative || microdollars == 0 {
		return false
	}

	// The position of the first nonzero digit must agree after moving
	// the decimal point six places. Then compare all significant digits.
	want := strconv.Itoa(microdollars)
	return len(digits)+exponent+6-len(fraction) == len(want) &&
		strings.TrimRight(digits, "0") == strings.TrimRight(want, "0")
}

func restrictedReply(ctx context.Context, path string) bool {
	if path != settlePath && path != refundPath && path != "/internal/gateway/authorize" && path != "/internal/gateway/validate" {
		return false
	}
	return sealedRequest(ctx, nil)
}

// The router reports the total prompt, including reads and writes to the
// cache. The one-hour count is a subset of the creation count.
func sealedCounts(u Usage) (Usage, bool) {
	if u.InputTokens < 0 || u.OutputTokens < 0 || u.CacheReadInputTokens < 0 ||
		u.CacheCreationInputTokens < 0 || u.CacheCreation1hInputTokens < 0 ||
		u.CacheCreation1hInputTokens > u.CacheCreationInputTokens {
		return Usage{}, false
	}
	if u.InputExcludesCache {
		for _, extra := range []int{u.CacheReadInputTokens, u.CacheCreationInputTokens} {
			if extra > math.MaxInt-u.InputTokens {
				return Usage{}, false
			}
			u.InputTokens += extra
		}
		u.InputExcludesCache = false
	}
	return u, u.OutputTokens <= math.MaxInt-u.InputTokens
}

type detachedBillingKey struct{}
type boundBillingKey struct{}

func sealedDetached(ctx context.Context) bool {
	return ctx != nil && ctx.Value(detachedBillingKey{}) == true
}
func sealedBound(ctx context.Context) bool { return ctx != nil && ctx.Value(boundBillingKey{}) == true }

// An authorization belongs to the exact mark that created it. A detached
// retry may use the same transport restrictions but cannot certify a result
// for any caller. No job data goes in the retry or the billing body.
//
// One that was made under a grant belongs to that grant's run as well: its
// settlement and its refund are noted there and nowhere else, so they are
// taken only from the invocation that was authorized, with its mark and its
// run. It has no detached retry. One that the control plane made is not
// settled where a grant is.
func bindBilling(ctx context.Context, auth *Authorization, path string) (context.Context, error) {
	if !sealedRequest(ctx, auth) {
		return ctx, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	item, marked := ctx.Value(sealedItemKey{}).(sealedItem)
	if marked && (!auth.sealed || auth.sealedMark == nil || auth.sealedMark != item.settled) {
		return nil, sealedRouteUnavailableError(path)
	}
	if run := auctionGrantRunFromContext(ctx); run != auth.auctionRun || (run != nil && !marked) {
		return nil, sealedRouteUnavailableError(path)
	}
	if !marked {
		return context.WithValue(ctx, detachedBillingKey{}, true), nil
	}
	return context.WithValue(ctx, boundBillingKey{}, true), nil
}
