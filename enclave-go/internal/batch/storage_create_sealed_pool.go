package batch

import (
	"encoding/json"
	"math"
	"strconv"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// What the sealed create does differently for a create with a pool block
// (docs/design/sealed-pool-orders.md). A sealed Pool job is accepted by the
// create-only write of its record, by the code of the sealed managed create
// (storage_create_sealed.go): here is only which pool blocks are taken, from
// whom, and what the job's objects say because it is a Pool job.

// The two positions of the switch for sealed creates with a pool block that
// take any (Options.SealedPoolCreate). Every other value is off.
const (
	sealedPoolCreateTest   = "test"
	sealedPoolCreateAccept = "accept"
)

// fromSealedTestWorkspace reports whether a validated key is one of the test
// workspace. It is the one question that "test" asks, for every sealed create
// and for one with a pool block.
func (s *Service) fromSealedTestWorkspace(identity *trustedrouter.KeyIdentity) bool {
	return identity != nil && s.sealedTestWorkspace != nil && s.sealedTestWorkspace(identity.WorkspaceID)
}

// takesSealedPool reports whether the switch for sealed creates with a pool
// block takes one from the caller with this validated key. It is asked only
// about a caller whose sealed creates are taken, and only when a create in the
// sealed form has a pool block.
func (s *Service) takesSealedPool(identity *trustedrouter.KeyIdentity) bool {
	switch s.sealedPoolCreate {
	case sealedPoolCreateAccept:
		return true
	case sealedPoolCreateTest:
		return s.fromSealedTestWorkspace(identity)
	default:
		return false
	}
}

func sealedPoolUnavailableError(param, message string) *APIError {
	return badRequest(message, param, "sealed_pool_unavailable")
}

// sealedPoolOfCreate checks what a sealed create with a pool block says in the
// clear, before anything is looked up or opened: whether such a create is
// taken from this caller at all, then the pool block, then the endpoint and
// the model. A gateway without the Pool's clients takes one from nobody, and
// says so with the same answer: the sealed form allows a pool block, and its
// clients know this code.
func (s *Service) sealedPoolOfCreate(create sealedfmt.Create, identity *trustedrouter.KeyIdentity) (*auctionPoolConfig, *APIError) {
	if !s.takesSealedPool(identity) || s.auction == nil {
		return nil, sealedPoolUnavailableError("pool", "a sealed create cannot carry a pool block")
	}
	cfg, apiErr := parseSealedPoolBlock(create.PoolObject)
	if apiErr != nil {
		return nil, apiErr
	}
	if cfg.Grade, apiErr = validateAuctionBatchHeader(create.Endpoint, create.Model); apiErr != nil {
		return nil, apiErr
	}
	return cfg, nil
}

// parseSealedPoolBlock reads the pool object of a sealed create (design, "What
// is taken"). First comes the form of the object and of each member, answered
// as an ordinary create answers it. Then comes the first of finish_within,
// on_deadline and min_privacy, in this order, that says what this version does
// not take. The rule about two members together comes last, as in the design,
// though it refuses nothing that is left by then.
func parseSealedPoolBlock(object []byte) (*auctionPoolConfig, *APIError) {
	cfg, apiErr := readAuctionPoolBlock(object, nil)
	if apiErr != nil {
		return nil, apiErr
	}
	switch {
	case cfg.Instant || cfg.LifetimeSeconds > sealedPoolMaxLifetimeSeconds:
		return nil, sealedPoolUnavailableError("pool.finish_within",
			`a sealed pool batch takes a pool.finish_within of 60 seconds to 3 days, and not "instant"`)
	case cfg.OnDeadline != sealedPoolOnDeadline:
		return nil, sealedPoolUnavailableError("pool.on_deadline",
			`a sealed pool batch needs pool.on_deadline "cancel": left out it means "spot", which is not available`)
	case cfg.MinPrivacy != sealedPoolMinPrivacy:
		return nil, sealedPoolUnavailableError("pool.min_privacy",
			`a sealed pool batch takes only "confidential" as pool.min_privacy`)
	}
	if apiErr := auctionPoolPairRule(cfg); apiErr != nil {
		return nil, apiErr
	}
	return cfg, nil
}

// maxSealedPoolSum is the most that the input bounds of a sealed Pool job's
// requests may add up to, and the most that their output caps may. A signed
// summary's integers end there, and no item is charged for more tokens than
// its own bounds, so the totals of every job fit its summary.
const maxSealedPoolSum int64 = 1 << 53

// sealedPoolSumPassesAt is the index of the first request with which the sum
// of the input bounds or the sum of the output caps passes maxSealedPoolSum,
// and whether there is one. Each bound is compared with what is left of its
// sum, so that no addition can overflow.
func sealedPoolSumPassesAt(bounds []trustedrouter.AuctionRequestBound) (int, bool) {
	left := [2]int64{maxSealedPoolSum, maxSealedPoolSum}
	for index, bound := range bounds {
		for side, tokens := range bound {
			if tokens > left[side] {
				return index, true
			}
			left[side] -= tokens
		}
	}
	return 0, false
}

// sealedPoolSumMessage goes into the sealed detail of such a request.
const sealedPoolSumMessage = "with this request the input bounds or the output token caps of the batch add up to more than 9007199254740992"

// sealedPoolInputBound is sealedInputBound for a create with a pool block.
// Beside what every input holds, a Pool job's holds two numbers for each
// request, and a request without an output cap is stored with the default one.
func sealedPoolInputBound(owner, endpoint, model string, sealed [][]byte) int64 {
	const (
		wrapper  = `,"bounds":[]`
		capMark  = `,"":`
		twoBound = "[9223372036854775807,9223372036854775807],"
	)
	bound := sealedInputBound(owner, model, sealed)
	if bound == math.MaxInt64 {
		return bound
	}
	perRequest := len(capMark) + len(AuctionDefaultOutputCapField(endpoint)) +
		len(strconv.FormatInt(defaultAuctionMaxOutputTokens, 10)) + len(twoBound)
	return bound + int64(len(wrapper)) + int64(len(sealed))*int64(perRequest)
}

// marshalSealedInput is the stored input of a sealed create, before it is
// encrypted: the requests as an ordinary create of the same kind stores them,
// and for a Pool job the bound of each beside them.
func marshalSealedInput(owner string, req CreateRequest) ([]byte, error) {
	if req.pool == nil {
		return json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: req.Requests})
	}
	return json.Marshal(auctionEncryptedPayload{APIKeyLookupHash: owner, Requests: req.Requests, Bounds: req.auctionBounds})
}

// sealedPoolHeaderTerms are the Pool terms that the manifest of the job id
// has to hold for a create with this header, as newSealedPoolJob makes them
// from the create's pool object. It reports false for a header without terms
// and for one whose terms this version does not take.
func sealedPoolHeaderTerms(id string, header sealedfmt.Header) (format3.PoolTerms, bool) {
	grade, graded := parseAuctionGrade(header.Model)
	if header.Pool == nil || !graded {
		return format3.PoolTerms{}, false
	}
	limitBPS, priceErr := parseAuctionMaxPrice(header.Pool.MaxPrice)
	lifetime, lifetimeErr := parseAuctionFinishWithin(header.Pool.FinishWithin)
	if priceErr != nil || lifetimeErr != nil {
		return format3.PoolTerms{}, false
	}
	terms := format3.PoolTerms{
		OrderID:         auctionOrderIDForBatch(id),
		Grade:           grade,
		LimitBPS:        int64(limitBPS),
		LifetimeSeconds: int64(lifetime),
		OnDeadline:      header.Pool.OnDeadline,
		MinPrivacy:      header.Pool.MinPrivacy,
		MaxPrice:        header.Pool.MaxPrice,
		FinishWithin:    header.Pool.FinishWithin,
	}
	return terms, sealedPoolTerms(&terms)
}

// sealedKindMatchesCreate reports whether a stored job is of the kind of the
// create's header and, for a Pool job, has the terms that the header binds.
func sealedKindMatchesCreate(h *heldJob, header sealedfmt.Header) bool {
	if h.manifest.Kind != header.Kind() {
		return false
	}
	if header.Pool == nil {
		return h.manifest.Pool == nil
	}
	terms, ok := sealedPoolHeaderTerms(h.batchID, header)
	return ok && h.manifest.Pool != nil && *h.manifest.Pool == terms
}

// sealedPoolSummaryBatch adds what a Pool job's batch object has beside a
// managed one's to the batch object of the job's summary: the terms, which
// the summary does not repeat, come from the create's header. It reports false
// for a summary that does not name one answer for every item.
func sealedPoolSummaryBatch(b *Batch, final sealedfmt.Summary, header sealedfmt.Header) bool {
	terms, ok := sealedPoolHeaderTerms(final.BatchID, header)
	if !ok {
		return false
	}
	if _, err := sealedfmt.KeptRuns(final.Kept, final.Count); err != nil {
		return false
	}
	b.CompletionWindow = terms.FinishWithin
	b.Pool = &PoolInfo{
		MaxPrice: terms.MaxPrice, FinishWithin: terms.FinishWithin, OnDeadline: terms.OnDeadline,
		MinPrivacy: terms.MinPrivacy, OrderID: terms.OrderID,
	}
	return true
}
