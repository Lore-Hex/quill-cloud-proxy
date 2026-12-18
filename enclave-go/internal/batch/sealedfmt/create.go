package sealedfmt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// A sealed create:
//
//	{"endpoint":"..","model":"..",
//	 "seal":{"v":1,"suite":"..","key_id":"<32 hex>","enc":"<base64>",
//	         "seal_id":"<32 hex>","result_key":{"suite":"..","public_key":"<base64>"},
//	         "count":2},
//	 "pool":{..},
//	 "requests":["<base64 ciphertext 0>","<base64 ciphertext 1>"]}
//
// The top-level members are endpoint, model, seal, pool if there is one, and
// requests, in that order and with exactly those names, each once. White
// space between the create's tokens is as today's. The seal block is in its
// one spelling wherever it sits. Every element of requests is a JSON string,
// the base64 of one ciphertext with no escape in it.
const (
	sealOpen        = `{"v":1,"suite":"`
	sealKeyID       = `","key_id":"`
	sealEnc         = `","enc":"`
	sealSealID      = `","seal_id":"`
	sealResultSuite = `","result_key":{"suite":"`
	sealPublicKey   = `","public_key":"`
	sealCount       = `"},"count":`
	sealClose       = `}`

	// maxSuiteBytes bounds a suite name while it is read; the name itself is
	// checked afterwards.
	maxSuiteBytes = len(SuiteX25519)
)

// SealBlock is the seal block of a create: everything about the sealing that
// is sent in the clear.
type SealBlock struct {
	// Suite and KeyID name the sealing key.
	Suite string
	KeyID string
	// Enc is the encapsulation of the create's HPKE context, of the suite's
	// size.
	Enc []byte
	// SealID is the 16 random bytes the client chose.
	SealID [SealIDSize]byte
	// ResultSuite and ResultKey are the result key's suite and public key,
	// of that suite's size.
	ResultSuite string
	ResultKey   []byte
	// Count is the number of requests, at least 1.
	Count int64
}

func (b SealBlock) valid() bool {
	sealing, ok := suiteNamed(b.Suite)
	if !ok || len(b.Enc) != sealing.encSize {
		return false
	}
	result, ok := suiteNamed(b.ResultSuite)
	return ok && len(b.ResultKey) == result.publicSize && validHex(b.KeyID, 32) &&
		b.Count >= 1 && validInteger(b.Count)
}

// Encode returns the seal block in its one spelling.
func (b SealBlock) Encode() ([]byte, error) {
	if !b.valid() {
		return nil, ErrValue
	}
	out := make([]byte, 0, 256+base64.StdEncoding.EncodedLen(len(b.Enc))+base64.StdEncoding.EncodedLen(len(b.ResultKey)))
	out = append(out, sealOpen...)
	out = append(out, b.Suite...)
	out = append(out, sealKeyID...)
	out = append(out, b.KeyID...)
	out = append(out, sealEnc...)
	out = appendBase64(out, b.Enc)
	out = append(out, sealSealID...)
	out = appendHex(out, b.SealID[:])
	out = append(out, sealResultSuite...)
	out = append(out, b.ResultSuite...)
	out = append(out, sealPublicKey...)
	out = appendBase64(out, b.ResultKey)
	out = append(out, sealCount...)
	out = appendInteger(out, b.Count)
	out = append(out, sealClose...)
	if len(out) > MaxSealBlockBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}

// ParseSealBlock reads a seal block. It accepts the bytes Encode writes and
// nothing else.
func ParseSealBlock(raw []byte) (SealBlock, error) {
	if len(raw) > MaxSealBlockBytes {
		return SealBlock{}, ErrTooLarge
	}
	var b SealBlock
	r := newReader(raw)
	r.literal(sealOpen)
	b.Suite = r.text(maxSuiteBytes)
	r.literal(sealKeyID)
	b.KeyID = r.text(32)
	r.literal(sealEnc)
	b.Enc = r.base64(MaxSealBlockBytes)
	r.literal(sealSealID)
	r.hex(b.SealID[:])
	r.literal(sealResultSuite)
	b.ResultSuite = r.text(maxSuiteBytes)
	r.literal(sealPublicKey)
	b.ResultKey = r.base64(MaxSealBlockBytes)
	r.literal(sealCount)
	b.Count = r.integer()
	r.literal(sealClose)
	if !r.end() {
		return SealBlock{}, ErrSpelling
	}
	if !b.valid() {
		return SealBlock{}, ErrValue
	}
	return b, nil
}

// EncodeSealedRequest returns one element of a sealed create's requests: the
// base64 of the ciphertext as a JSON string.
func EncodeSealedRequest(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < MinSealedCiphertextBytes {
		return nil, ErrRequest
	}
	out := make([]byte, 0, 2+base64.StdEncoding.EncodedLen(len(ciphertext)))
	out = append(out, '"')
	out = appendBase64(out, ciphertext)
	return append(out, '"'), nil
}

// ParseSealedRequest reads one element of a sealed create's requests: a JSON
// string with no escape, holding the base64 of a ciphertext of at least 17
// bytes.
func ParseSealedRequest(raw []byte) ([]byte, error) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, ErrRequest
	}
	ciphertext, ok := decodeBase64(raw[1 : len(raw)-1])
	if !ok || len(ciphertext) < MinSealedCiphertextBytes {
		return nil, ErrRequest
	}
	return ciphertext, nil
}

// Create is a sealed create as read.
type Create struct {
	// Endpoint and Model are the create's JSON strings as decoded.
	Endpoint string
	Model    string
	// Seal is the seal block.
	Seal SealBlock
	// Pool holds the Pool terms the header binds, for a Pool job, and
	// PoolObject the create's pool object as sent, for the rules of today's
	// Pool create. Both are nil for a managed job.
	Pool       *PoolTerms
	PoolObject []byte
	// Requests are the ciphertexts, in the order of the create.
	Requests [][]byte
}

// createMembers returns the members of a sealed create, in their order.
func createMembers(withPool bool) []string {
	if withPool {
		return []string{"endpoint", "model", "seal", "pool", "requests"}
	}
	return []string{"endpoint", "model", "seal", "requests"}
}

// ParseCreate reads a create that has a seal block, strictly: its size; one
// JSON value of valid UTF-8 in which no object gives a member twice; the
// top-level members in their order; the endpoint and the model as texts; the
// seal block in its one spelling; a result key that the suite can seal to;
// the Pool terms if there are any; every request a JSON string of base64
// without an escape; and as many requests as the seal block counts. It opens
// nothing and needs no key.
//
// The body is read where it stands. The requests are looked at one by one,
// and the first that is not a JSON string, or the first past MaxRequests,
// refuses the create before any request is decoded or kept: what is done
// before a refusal is bounded by the body's size.
func ParseCreate(body []byte) (Create, error) {
	if len(body) > MaxCreateBytes {
		return Create{}, ErrTooLarge
	}
	if !utf8.Valid(body) {
		return Create{}, ErrNotJSON
	}
	// checkNoDuplicates refuses a body that is not JSON, with ErrNotJSON,
	// before it looks for a member given twice.
	if err := checkNoDuplicates(body); err != nil {
		return Create{}, err
	}
	// A create has exactly the members of createMembers, in their order:
	// the first name out of its place refuses it.
	var values [5][]byte
	count, withPool := 0, false
	err := eachValue(body, '{', func(name, value []byte) error {
		var text [16]byte
		decoded := appendUnquoted(text[:0], name[1:len(name)-1])
		if count == 3 && string(decoded) == "pool" {
			withPool = true
		}
		want := createMembers(withPool)
		if count >= len(want) || string(decoded) != want[count] {
			return ErrFields
		}
		values[count] = value
		count++
		return nil
	})
	if err != nil {
		return Create{}, err
	}
	if count != len(createMembers(withPool)) {
		return Create{}, ErrFields
	}
	var c Create
	if c.Endpoint, err = decodeText(values[0], format3.MaxEndpointBytes); err != nil {
		return Create{}, err
	}
	if c.Model, err = decodeText(values[1], format3.MaxModelBytes); err != nil {
		return Create{}, err
	}
	if c.Seal, err = ParseSealBlock(values[2]); err != nil {
		return Create{}, err
	}
	if err := CheckResultKey(c.Seal.ResultSuite, c.Seal.ResultKey); err != nil {
		return Create{}, err
	}
	requests := values[count-1]
	if withPool {
		terms, err := poolTermsOfCheckedCreate(values[3])
		if err != nil {
			return Create{}, err
		}
		c.Pool = &terms
		c.PoolObject = bytes.Clone(values[3])
	}
	if requests[0] != '[' {
		return Create{}, ErrFields
	}
	n := 0
	if err := eachValue(requests, '[', func(_, element []byte) error {
		if n++; n > MaxRequests || element[0] != '"' {
			return ErrRequest
		}
		return nil
	}); err != nil {
		return Create{}, err
	}
	if n < 1 {
		return Create{}, ErrRequest
	}
	c.Requests = make([][]byte, 0, n)
	if err := eachValue(requests, '[', func(_, element []byte) error {
		ciphertext, err := ParseSealedRequest(element)
		if err != nil {
			return err
		}
		c.Requests = append(c.Requests, ciphertext)
		return nil
	}); err != nil {
		return Create{}, err
	}
	if c.Seal.Count != int64(len(c.Requests)) {
		return Create{}, ErrCount
	}
	return c, nil
}

// decodeText reads a JSON string and requires it to be a text of 1 to limit
// bytes.
func decodeText(raw []byte, limit int) (string, error) {
	var value string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
		return "", ErrValue
	}
	if !validText(value, limit) {
		return "", ErrValue
	}
	return value, nil
}

// Header builds the header of the create for the caller whose key hash is
// owner. The gateway computes the owner from the caller's API key; it is not
// sent.
func (c Create) Header(owner string) (Header, error) {
	h := Header{
		Suite:       c.Seal.Suite,
		KeyID:       c.Seal.KeyID,
		Endpoint:    c.Endpoint,
		Model:       c.Model,
		Count:       c.Seal.Count,
		Owner:       owner,
		SealID:      c.Seal.SealID,
		ResultSuite: c.Seal.ResultSuite,
		ResultKey:   bytes.Clone(c.Seal.ResultKey),
		Pool:        c.Pool,
	}
	if !h.valid() {
		return Header{}, ErrValue
	}
	return h, nil
}

// EncodeCreate writes a sealed create in compact JSON: the endpoint, the
// model, the seal block, the pool object as given (nil for a managed job)
// and the requests. It is the client's side; the gateway reads creates.
func EncodeCreate(endpoint, model string, seal SealBlock, pool []byte, requests [][]byte) ([]byte, error) {
	if !validText(endpoint, format3.MaxEndpointBytes) || !validText(model, format3.MaxModelBytes) {
		return nil, ErrValue
	}
	block, err := seal.Encode()
	if err != nil {
		return nil, err
	}
	if seal.Count != int64(len(requests)) {
		return nil, ErrCount
	}
	if pool != nil {
		if _, err := PoolTermsFromCreate(pool); err != nil {
			return nil, err
		}
	}
	out := make([]byte, 0, 64+len(endpoint)+len(model)+len(block)+len(pool))
	out = append(out, `{"endpoint":"`...)
	out = append(out, endpoint...)
	out = append(out, `","model":"`...)
	out = append(out, model...)
	out = append(out, `","seal":`...)
	out = append(out, block...)
	if pool != nil {
		out = append(out, `,"pool":`...)
		out = append(out, pool...)
	}
	out = append(out, `,"requests":[`...)
	for i, ciphertext := range requests {
		element, err := EncodeSealedRequest(ciphertext)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, element...)
		if len(out) > MaxCreateBytes {
			return nil, ErrTooLarge
		}
	}
	out = append(out, "]}"...)
	if len(out) > MaxCreateBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}
