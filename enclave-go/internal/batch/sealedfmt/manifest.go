package sealedfmt

import (
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// The manifest of schema 2 ("Schema 2"), the plaintext under the held key:
//
//	{"v":2,"batch_id":"..","kind":"managed","sealed":false,"owner":"<64 hex>",
//	 "endpoint":"..","model":"..","count":2,"created_at":<unix>,
//	 "deadline_bound":<unix>,"epoch":"<32 hex>","end_bound":<unix>}
//
// on one line with no white space; when sealed is true, before the closing
// brace,
//
//	,"seal":{"header_hash":"<64 hex>","result_suite":"..","result_key":"<base64>"}
//
// and for a Pool job, after that, step 2's pool object with its fields in
// their order. A reader keeps step 2's rules (the id's form follows kind,
// pool is present exactly for a Pool job, deadline_bound, the forms of texts
// and integers) and adds two: seal is present exactly when sealed is true,
// and the result key has its suite's length. It does not check what a Pool
// term says, nor the value of end_bound.
const (
	manifestOpen       = `{"v":2,"batch_id":"`
	manifestKind       = `","kind":"`
	manifestSealed     = `","sealed":`
	manifestOwner      = `,"owner":"`
	manifestEndpoint   = `","endpoint":"`
	manifestModel      = `","model":"`
	manifestCount      = `","count":`
	manifestCreated    = `,"created_at":`
	manifestDeadline   = `,"deadline_bound":`
	manifestEpoch      = `,"epoch":"`
	manifestEndBound   = `","end_bound":`
	manifestSeal       = `,"seal":{"header_hash":"`
	manifestSuite      = `","result_suite":"`
	manifestResultKey  = `","result_key":"`
	manifestSealClose  = `"}`
	manifestPool       = `,"pool":{"order_id":"`
	manifestGrade      = `","grade":"`
	manifestLimit      = `","limit_bps":`
	manifestLifetime   = `,"lifetime_seconds":`
	manifestOnDeadline = `,"on_deadline":"`
	manifestMinPrivacy = `","min_privacy":"`
	manifestMaxPrice   = `","max_price":"`
	manifestFinish     = `","finish_within":"`
	manifestInstant    = `","instant":`
	manifestPoolClose  = `}`
	manifestClose      = `}`

	maxKindBytes = len(format3.KindManaged)
)

// ManifestSeal is what belongs to a sealed job's sealing in its manifest: its
// header's hash, and the result key, which the worker needs for every answer.
type ManifestSeal struct {
	HeaderHash  [HashSize]byte
	ResultSuite string
	ResultKey   []byte
}

// Manifest is a manifest of schema 2. It fixes what must never change about
// a batch; schema 2 adds the job's hard end, and for a sealed job its seal.
type Manifest struct {
	BatchID       string
	Kind          string
	Sealed        bool
	Owner         string
	Endpoint      string
	Model         string
	Count         int64
	CreatedAt     int64
	DeadlineBound int64
	Epoch         format3.EpochID
	// EndBound is the job's hard end. It is in every schema 2 manifest; its
	// value is the batch service's rule.
	EndBound int64
	// Seal is present exactly when Sealed is true.
	Seal *ManifestSeal
	// Pool holds the order's terms, as step 2's manifest does. It is present
	// exactly for a Pool job.
	Pool *format3.PoolTerms
}

// Common returns the fields that step 2's manifest also carries, with a copy
// of Pool that shares nothing with the receiver's.
func (m Manifest) Common() format3.Manifest {
	common := format3.Manifest{
		BatchID:       m.BatchID,
		Kind:          m.Kind,
		Owner:         m.Owner,
		Endpoint:      m.Endpoint,
		Model:         m.Model,
		Count:         m.Count,
		CreatedAt:     m.CreatedAt,
		DeadlineBound: m.DeadlineBound,
		Epoch:         m.Epoch,
	}
	if m.Pool != nil {
		terms := *m.Pool
		common.Pool = &terms
	}
	return common
}

func (m Manifest) valid() bool {
	if !format3.ValidBatchID(m.Kind, m.BatchID) || !format3.ValidOwner(m.Owner) ||
		!validText(m.Endpoint, format3.MaxEndpointBytes) || !validText(m.Model, format3.MaxModelBytes) ||
		m.Count < 1 || !validInteger(m.Count) || m.CreatedAt < 1 || !validInteger(m.CreatedAt) ||
		!validInteger(m.DeadlineBound) || !validInteger(m.EndBound) {
		return false
	}
	if m.Sealed != (m.Seal != nil) {
		return false
	}
	if seal := m.Seal; seal != nil {
		size, ok := PublicKeySize(seal.ResultSuite)
		if !ok || len(seal.ResultKey) != size {
			return false
		}
	}
	switch m.Kind {
	case format3.KindManaged:
		return m.Pool == nil && m.DeadlineBound == m.CreatedAt+managedDeadlineSeconds
	case format3.KindPool:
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
// cannot be stored.
func (m Manifest) Encode() ([]byte, error) {
	if !m.valid() {
		return nil, ErrValue
	}
	out := make([]byte, 0, 2048+len(m.Endpoint)+len(m.Model))
	out = append(out, manifestOpen...)
	out = append(out, m.BatchID...)
	out = append(out, manifestKind...)
	out = append(out, m.Kind...)
	out = append(out, manifestSealed...)
	out = appendBoolean(out, m.Sealed)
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
	out = append(out, manifestEndBound...)
	out = appendInteger(out, m.EndBound)
	if seal := m.Seal; seal != nil {
		out = append(out, manifestSeal...)
		out = appendHex(out, seal.HeaderHash[:])
		out = append(out, manifestSuite...)
		out = append(out, seal.ResultSuite...)
		out = append(out, manifestResultKey...)
		out = appendBase64(out, seal.ResultKey)
		out = append(out, manifestSealClose...)
	}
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
	}
	out = append(out, manifestClose...)
	if len(out) > MaxManifestBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}

// ParseManifest reads a manifest of schema 2. It accepts the bytes Encode
// writes and nothing else: bytes in another spelling are refused with
// ErrSpelling, and a manifest that Encode would not have written with
// ErrValue. A manifest of schema 1 is format3's, and its hash is
// format3.ManifestHash, as for schema 1.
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
	r.literal(manifestSealed)
	m.Sealed = r.boolean()
	r.literal(manifestOwner)
	m.Owner = r.text(ownerDigits)
	r.literal(manifestEndpoint)
	m.Endpoint = r.text(format3.MaxEndpointBytes)
	r.literal(manifestModel)
	m.Model = r.text(format3.MaxModelBytes)
	r.literal(manifestCount)
	m.Count = r.integer()
	r.literal(manifestCreated)
	m.CreatedAt = r.integer()
	r.literal(manifestDeadline)
	m.DeadlineBound = r.integer()
	r.literal(manifestEpoch)
	r.hex(m.Epoch[:])
	r.literal(manifestEndBound)
	m.EndBound = r.integer()
	if r.next(manifestSeal) {
		seal := &ManifestSeal{}
		r.hex(seal.HeaderHash[:])
		r.literal(manifestSuite)
		seal.ResultSuite = r.text(maxSuiteBytes)
		r.literal(manifestResultKey)
		seal.ResultKey = r.base64(MaxManifestBytes)
		r.literal(manifestSealClose)
		m.Seal = seal
	}
	if r.next(manifestPool) {
		pool := &format3.PoolTerms{}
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
	}
	r.literal(manifestClose)
	if !r.end() {
		return Manifest{}, ErrSpelling
	}
	if !m.valid() {
		return Manifest{}, ErrValue
	}
	return m, nil
}
