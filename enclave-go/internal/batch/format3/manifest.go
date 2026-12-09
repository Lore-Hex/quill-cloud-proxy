package format3

import "crypto/sha256"

// A manifest's plaintext:
//
//	{"v":1,"batch_id":"..","kind":"managed","sealed":false,"owner":"<64 hex>",
//	 "endpoint":"..","model":"..","count":2,"created_at":<unix>,
//	 "deadline_bound":<unix>,"epoch":"<32 hex>"}
//
// on one line with no white space, and for a Pool job, before the closing
// brace:
//
//	,"pool":{"order_id":"..","grade":"..","limit_bps":<n>,"lifetime_seconds":<n>,
//	 "on_deadline":"..","min_privacy":"..","max_price":"..","finish_within":"..",
//	 "instant":false}
//
// "sealed" is false in this step: there is no other spelling, so a manifest
// that says true does not parse.
const (
	manifestOpen     = `{"v":1,"batch_id":"`
	manifestKind     = `","kind":"`
	manifestOwner    = `","sealed":false,"owner":"`
	manifestEndpoint = `","endpoint":"`
	manifestModel    = `","model":"`
	manifestCount    = `","count":`
	manifestCreated  = `,"created_at":`
	manifestDeadline = `,"deadline_bound":`
	manifestEpoch    = `,"epoch":"`
	manifestClose    = `"}`

	manifestPool       = `","pool":{"order_id":"`
	manifestGrade      = `","grade":"`
	manifestLimit      = `","limit_bps":`
	manifestLifetime   = `,"lifetime_seconds":`
	manifestOnDeadline = `,"on_deadline":"`
	manifestMinPrivacy = `","min_privacy":"`
	manifestMaxPrice   = `","max_price":"`
	manifestFinish     = `","finish_within":"`
	manifestInstant    = `","instant":`
	manifestPoolClose  = `}}`

	// maxBatchIDBytes and maxKindBytes bound those two texts while they are
	// read; their exact forms are checked afterwards.
	maxBatchIDBytes = len(poolIDPrefix) + batchIDHexSize
	maxKindBytes    = len(KindManaged)
)

// Manifest fixes what must never change about a batch. It is written once,
// at create, and is the only source for the owner, the endpoint, the model,
// the count, the epoch and a Pool order's terms.
type Manifest struct {
	// BatchID is the job's id, of the form its Kind has.
	BatchID string
	// Kind is KindManaged or KindPool.
	Kind string
	// Owner is the hash of the API key that created the batch.
	Owner string
	// Endpoint and Model are the create's, each a text of printable ASCII
	// characters other than the quotation mark and the backslash.
	Endpoint string
	Model    string
	// Count is the number of requests.
	Count int64
	// CreatedAt is the create time in Unix seconds.
	CreatedAt int64
	// DeadlineBound is the latest time the job's deadline can be: for a
	// managed job the deadline itself, 24 hours after the create; for a Pool
	// job the create time plus the lifetime asked for plus one hour.
	DeadlineBound int64
	// Epoch is the job's epoch.
	Epoch EpochID
	// Pool holds the order's terms in the form the job's record keeps them,
	// so that the two compare field by field. It is present exactly for a
	// Pool job.
	Pool *PoolTerms
}

// PoolTerms are a Pool order's terms in a manifest. This package checks
// their form only; what a term may say is the batch service's rule.
type PoolTerms struct {
	OrderID         string
	Grade           string
	LimitBPS        int64
	LifetimeSeconds int64
	OnDeadline      string
	MinPrivacy      string
	MaxPrice        string
	FinishWithin    string
	// Instant says that the customer asked for the finish time "instant".
	// Such an order is stored, here as in its record, with FinishWithin
	// "60s" and LifetimeSeconds 60: the word itself is not a stored value.
	Instant bool
}

// valid reports whether the manifest can be stored: every value has its form
// and the fields agree with each other.
func (m Manifest) valid() bool {
	if !ValidBatchID(m.Kind, m.BatchID) || !ValidOwner(m.Owner) ||
		!validText(m.Endpoint, MaxEndpointBytes) || !validText(m.Model, MaxModelBytes) ||
		m.Count < 1 || !validInteger(m.Count) ||
		m.CreatedAt < 1 || !validInteger(m.CreatedAt) || !validInteger(m.DeadlineBound) {
		return false
	}
	switch m.Kind {
	case KindManaged:
		return m.Pool == nil && m.DeadlineBound == m.CreatedAt+managedDeadlineSeconds
	case KindPool:
		pool := m.Pool
		if pool == nil {
			return false
		}
		for _, term := range []string{
			pool.OrderID, pool.Grade, pool.OnDeadline, pool.MinPrivacy, pool.MaxPrice, pool.FinishWithin,
		} {
			if !validText(term, maxTermBytes) {
				return false
			}
		}
		if !validInteger(pool.LimitBPS) || pool.LifetimeSeconds < 1 || !validInteger(pool.LifetimeSeconds) {
			return false
		}
		return m.DeadlineBound == m.CreatedAt+pool.LifetimeSeconds+poolDeadlineMarginSeconds
	default:
		return false
	}
}

// Encode returns the manifest's plaintext, or ErrValue for a manifest that
// cannot be stored. The limits on its texts keep every manifest it writes
// far inside MaxManifestBytes.
func (m Manifest) Encode() ([]byte, error) {
	if !m.valid() {
		return nil, ErrValue
	}
	out := make([]byte, 0, 512+len(m.Endpoint)+len(m.Model))
	out = append(out, manifestOpen...)
	out = append(out, m.BatchID...)
	out = append(out, manifestKind...)
	out = append(out, m.Kind...)
	out = append(out, manifestOwner...)
	out = append(out, m.Owner...)
	out = append(out, manifestEndpoint...)
	out = append(out, m.Endpoint...)
	out = append(out, manifestModel...)
	out = append(out, m.Model...)
	out = append(out, manifestCount...)
	out = appendInteger(out, m.Count)
	out = append(out, manifestCreated...)
	out = appendInteger(out, m.CreatedAt)
	out = append(out, manifestDeadline...)
	out = appendInteger(out, m.DeadlineBound)
	out = append(out, manifestEpoch...)
	out = appendHex(out, m.Epoch[:])
	if pool := m.Pool; pool != nil {
		out = append(out, manifestPool...)
		out = append(out, pool.OrderID...)
		out = append(out, manifestGrade...)
		out = append(out, pool.Grade...)
		out = append(out, manifestLimit...)
		out = appendInteger(out, pool.LimitBPS)
		out = append(out, manifestLifetime...)
		out = appendInteger(out, pool.LifetimeSeconds)
		out = append(out, manifestOnDeadline...)
		out = append(out, pool.OnDeadline...)
		out = append(out, manifestMinPrivacy...)
		out = append(out, pool.MinPrivacy...)
		out = append(out, manifestMaxPrice...)
		out = append(out, pool.MaxPrice...)
		out = append(out, manifestFinish...)
		out = append(out, pool.FinishWithin...)
		out = append(out, manifestInstant...)
		out = appendBoolean(out, pool.Instant)
		out = append(out, manifestPoolClose...)
	} else {
		out = append(out, manifestClose...)
	}
	return out, nil
}

// ParseManifest reads a manifest's plaintext. It accepts the bytes Encode
// writes and nothing else: bytes in another spelling are refused with
// ErrSpelling, and a manifest that Encode would not have written with
// ErrValue.
func ParseManifest(plaintext []byte) (Manifest, error) {
	if len(plaintext) > MaxManifestBytes {
		return Manifest{}, ErrTooLarge
	}
	var m Manifest
	r := newReader(plaintext)
	r.literal(manifestOpen)
	m.BatchID = r.text(maxBatchIDBytes)
	r.literal(manifestKind)
	m.Kind = r.text(maxKindBytes)
	r.literal(manifestOwner)
	m.Owner = r.text(ownerHexSize)
	r.literal(manifestEndpoint)
	m.Endpoint = r.text(MaxEndpointBytes)
	r.literal(manifestModel)
	m.Model = r.text(MaxModelBytes)
	r.literal(manifestCount)
	m.Count = r.integer()
	r.literal(manifestCreated)
	m.CreatedAt = r.integer()
	r.literal(manifestDeadline)
	m.DeadlineBound = r.integer()
	r.literal(manifestEpoch)
	r.hex(m.Epoch[:])
	if m.Kind == KindPool {
		pool := &PoolTerms{}
		r.literal(manifestPool)
		pool.OrderID = r.text(maxTermBytes)
		r.literal(manifestGrade)
		pool.Grade = r.text(maxTermBytes)
		r.literal(manifestLimit)
		pool.LimitBPS = r.integer()
		r.literal(manifestLifetime)
		pool.LifetimeSeconds = r.integer()
		r.literal(manifestOnDeadline)
		pool.OnDeadline = r.text(maxTermBytes)
		r.literal(manifestMinPrivacy)
		pool.MinPrivacy = r.text(maxTermBytes)
		r.literal(manifestMaxPrice)
		pool.MaxPrice = r.text(maxTermBytes)
		r.literal(manifestFinish)
		pool.FinishWithin = r.text(maxTermBytes)
		r.literal(manifestInstant)
		pool.Instant = r.boolean()
		r.literal(manifestPoolClose)
		m.Pool = pool
	} else {
		r.literal(manifestClose)
	}
	if !r.end() {
		return Manifest{}, ErrSpelling
	}
	if !m.valid() {
		return Manifest{}, ErrValue
	}
	return m, nil
}

// ManifestHash is the SHA-256 of a manifest's plaintext, which the record
// envelope names and the wrap of every content key is bound to.
func ManifestHash(plaintext []byte) [HashSize]byte {
	return sha256.Sum256(plaintext)
}
