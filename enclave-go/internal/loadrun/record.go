package loadrun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const (
	// A classified input must fail old JSON readers, including readers
	// which silently ignore additional JSON fields.
	recordStart = "\x00TRBI\x01"
	headerLimit = 2048
	inputLimit  = 191 << 20 // batch.maxBatchPlaintextBytes
)

// ErrRecord is terminal bad job data. Never retry it as another format.
var ErrRecord = fmt.Errorf("%w: invalid batch record", ErrDenied)

// JobFormat is required independent provenance, never inferred by a failed read.
type JobFormat uint8

const (
	LegacyOrdinary JobFormat = iota + 1
	RecordedOrdinary
	RecordedRestricted
)

// JobPin must come from authenticated immutable state for this exact job.
// Digest covers the complete plaintext, including framing. A hash supplied
// by the input itself is insufficient. Preserve the pin through all retries.
type JobPin struct {
	Format JobFormat
	Digest [32]byte
}

// JobIdentity is independently resolved from trusted job state. Shape
// must be the original approved schedule for restricted work and zero
// otherwise. Preserve the original model spelling, including Pool aliases.
type JobIdentity struct {
	OwnerHash, BatchID, Kind, OrderID string
	Endpoint, Model                   string
	Quantity                          int
	Shape                             Shape
}

func (j JobIdentity) valid() bool {
	if !owner.MatchString(j.OwnerHash) || j.Model == "" || j.Quantity < 1 || j.Quantity > 50_000 {
		return false
	}
	switch j.Endpoint {
	case "/v1/chat/completions", "/v1/messages", "/v1/responses":
	case "/v1/embeddings":
		if j.Kind != "managed" {
			return false
		}
	default:
		return false
	}
	switch j.Kind {
	case "managed":
		// The original managed reader also accepts upper-case hex.
		tail, ok := strings.CutPrefix(j.BatchID, "batch_")
		return ok && len(tail) == 32 && id.MatchString(strings.ToLower(tail)) && j.OrderID == ""
	case "pool":
		tail, ok := strings.CutPrefix(j.BatchID, "batch_pool_")
		return ok && id.MatchString(tail) && j.OrderID == "pool_"+tail
	}
	return false
}

type recordHeader struct {
	Class      string `json:"classification"`
	Owner      string `json:"owner"`
	Workspace  string `json:"workspace"`
	Boot       string `json:"boot"`
	Nonce      string `json:"nonce"`
	Expires    int64  `json:"expires"`
	Run        string `json:"run,omitempty"`
	Generation uint64 `json:"generation,omitempty"`
	Deadline   int64  `json:"deadline,omitempty"`
	BatchID    string `json:"batch"`
	Kind       string `json:"kind"`
	Order      string `json:"order,omitempty"`
	Count      int    `json:"count"`
	Endpoint   string `json:"endpoint"`
	ModelHash  string `json:"model_sha256"`
	Shape      *Shape `json:"shape,omitempty"`
}

func fitsRecord(header, payload int) bool {
	return header > 0 && header <= headerLimit && payload > 0 && payload <= inputLimit-len(recordStart)-2-header
}

func (j JobIdentity) header(c Classification, boot string, expires int64) recordHeader {
	r := c.identity
	h := recordHeader{
		Class: c.kind, Owner: r.OwnerHash, Workspace: r.WorkspaceID, Boot: boot, Nonce: c.nonce, Expires: expires,
		Run: r.Name, Generation: r.Generation, Deadline: r.WorkDeadline,
		BatchID: j.BatchID, Kind: j.Kind, Order: j.OrderID, Count: j.Quantity, Endpoint: j.Endpoint,
		ModelHash: fmt.Sprintf("%x", sha256.Sum256([]byte(j.Model))),
	}
	if c.kind == "restricted" {
		h.Shape = &j.Shape
	}
	return h
}

// Check the old payload boundaries without treating customer content, a
// model alias or a marker in the prompt as a classification. The batch
// service must still apply its existing full validation and bounds checks.
func (j JobIdentity) ordinary(input []byte) bool {
	if j.Shape != (Shape{}) || j.Model == HiddenModel {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(input))
	take := func(expected any) bool { v, err := d.Token(); return err == nil && v == expected }
	if !take(json.Delim('{')) || !take("api_key_lookup_hash") || !take(j.OwnerHash) ||
		!take("requests") || !take(json.Delim('[')) {
		return false
	}
	for i := 0; i < j.Quantity; i++ {
		var custom, model string
		var body map[string]json.RawMessage
		if !take(json.Delim('{')) || !take("custom_id") || d.Decode(&custom) != nil || custom == "" ||
			!take("body") || d.Decode(&body) != nil || json.Unmarshal(body["model"], &model) != nil ||
			model != j.Model || !take(json.Delim('}')) {
			return false
		}
	}
	if !take(json.Delim(']')) {
		return false
	}
	if j.Kind == "pool" {
		if !take("bounds") || !take(json.Delim('[')) {
			return false
		}
		for i := 0; i < j.Quantity; i++ {
			var size, limit int64
			if !take(json.Delim('[')) || d.Decode(&size) != nil || d.Decode(&limit) != nil ||
				!take(json.Delim(']')) || size <= 0 || limit <= 0 {
				return false
			}
		}
		if !take(json.Delim(']')) {
			return false
		}
	}
	return take(json.Delim('}')) && d.InputOffset() == int64(len(input))
}

// Reconstruct the exact normalized managed or Pool payload, including
// the concrete custom IDs and original per-request byte and output bounds.
func (j JobIdentity) synthetic(r Run, input []byte, create []byte, creating bool) bool {
	b := Batch{Run: r, BatchID: j.BatchID, Kind: j.Kind, Quantity: j.Quantity, Shape: j.Shape}
	if j.Endpoint != "/v1/chat/completions" || j.Model != b.model() || !b.usable() ||
		(creating && !b.MatchesCreate(create)) {
		return false
	}
	cut := func(expected string) bool {
		rest, ok := bytes.CutPrefix(input, []byte(expected))
		input = rest
		return ok
	}
	if !cut(`{"api_key_lookup_hash":"` + r.OwnerHash + `","requests":[`) {
		return false
	}
	size := 0
	for i := 0; i < b.Quantity; i++ {
		body := `{"max_tokens":` + strconv.Itoa(b.Shape.MaxTokens) + `,"messages":` + b.messages(i) + `,"model":"` + b.model() + `"}`
		size = len(body)
		if (i > 0 && !cut(",")) || !cut(`{"custom_id":"`+b.custom(i)+`","body":`+body+"}") {
			return false
		}
	}
	if b.Kind == "pool" {
		if !cut(`],"bounds":[`) {
			return false
		}
		bound := "[" + strconv.Itoa(size) + "," + strconv.Itoa(b.Shape.MaxTokens) + "]"
		for i := 0; i < b.Quantity; i++ {
			if (i > 0 && !cut(",")) || !cut(bound) {
				return false
			}
		}
	}
	return cut("]}") && len(input) == 0
}

func (c Classifier) current(ctx context.Context, expires int64) bool {
	end, ok := c.state.observe()
	return ok && end.wall.Unix() < expires && ctx.Err() == nil
}

// RecordJob performs one fresh create query. Supply the original create
// bytes and the normalized input after ordinary validation. Protect the
// entire result with the job's authenticated encryption and preserve its
// pin independently. Neither classification nor a pin grants admission.
func (c Classifier) RecordJob(ctx context.Context, j JobIdentity, create, input []byte, expires int64) (JobPin, []byte, Classification, error) {
	if !j.valid() || len(create) == 0 || len(input) == 0 || len(input) > inputLimit {
		return JobPin{}, nil, Classification{}, ErrRecord
	}
	original, normalized := sha256.Sum256(create), sha256.Sum256(input)
	result, err := c.Create(ctx, j.OwnerHash, expires)
	if err != nil {
		return JobPin{}, nil, Classification{}, ErrDenied
	}
	if original != sha256.Sum256(create) || normalized != sha256.Sum256(input) {
		return JobPin{}, nil, Classification{}, ErrRecord
	}
	format := RecordedOrdinary
	if run, ok := result.Restricted(); ok {
		format = RecordedRestricted
		if !j.synthetic(run, input, create, true) {
			return JobPin{}, nil, Classification{}, ErrRecord
		}
	} else if !result.Ordinary() || !j.ordinary(input) {
		return JobPin{}, nil, Classification{}, ErrRecord
	}
	header, err := json.Marshal(j.header(result, c.state.boot.BootID, expires))
	size := len(recordStart) + 2 + len(header) + len(input)
	if err != nil || !fitsRecord(len(header), len(input)) {
		return JobPin{}, nil, Classification{}, ErrRecord
	}
	frame := make([]byte, 0, size)
	frame = append(frame, recordStart...)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(header)))
	frame = append(frame, header...)
	frame = append(frame, input...)
	pin := JobPin{format, sha256.Sum256(frame)}
	if !c.current(ctx, expires) {
		clear(frame)
		return JobPin{}, nil, Classification{}, ErrDenied
	}
	return pin, frame, result, nil
}

// Only recover the original comparison value. Never expose it as a
// freshly verified identity. Expect exact authenticated bytes.
func (p JobPin) previous(j JobIdentity, frame []byte) (Classification, []byte, bool) {
	rest, ok := bytes.CutPrefix(frame, []byte(recordStart))
	if !ok || len(rest) < 2 {
		return Classification{}, nil, false
	}
	n := int(binary.BigEndian.Uint16(rest))
	if !fitsRecord(n, len(rest)-2-n) {
		return Classification{}, nil, false
	}
	raw, input := rest[2:2+n], rest[2+n:]
	var h recordHeader
	if json.Unmarshal(raw, &h) != nil || h.Owner != j.OwnerHash || !workspace.MatchString(h.Workspace) ||
		!id.MatchString(h.Boot) || !id.MatchString(h.Nonce) || h.Expires <= 1 || h.Expires > classificationMaxTime {
		return Classification{}, nil, false
	}
	r := Run{h.Workspace, h.Owner, h.Run, h.Generation, h.Deadline}
	prior := Classification{h.Class, h.Nonce, r}
	canonical, err := json.Marshal(j.header(prior, h.Boot, h.Expires))
	if err != nil || !bytes.Equal(raw, canonical) {
		return Classification{}, nil, false
	}
	switch p.Format {
	case RecordedOrdinary:
		if !prior.Ordinary() || r.Name != "" || r.Generation != 0 || r.WorkDeadline != 0 || !j.ordinary(input) {
			return Classification{}, nil, false
		}
	case RecordedRestricted:
		if h.Class != "restricted" || r.WorkDeadline < h.Expires || r.WorkDeadline > classificationMaxTime ||
			!j.synthetic(r, input, nil, false) {
			return Classification{}, nil, false
		}
	default:
		return Classification{}, nil, false
	}
	return prior, input, true
}

// Legacy inputs have no original response or nonce to present to Resume.
// Create here is a read-only identity query. Never admit, register, persist
// or reserve on its result. Reject every restricted response, even a valid one.
func (c Classifier) legacyOrdinary(ctx context.Context, ownerHash string, expires int64) (Classification, error) {
	result, err := c.Create(ctx, ownerHash, expires)
	if err != nil || !result.Ordinary() {
		return Classification{}, ErrDenied
	}
	return result, nil
}

// ResumeJob takes a verified job pin and decrypted input from a trusted
// reader. A pre-classification job has no historical query. Require explicit
// prior ordinary provenance and a fresh positive ordinary identity instead.
// Return only the new decision and a view into the caller's plaintext.
// Recheck admission, eligibility and dispatch permission separately.
func (c Classifier) ResumeJob(ctx context.Context, j JobIdentity, pin JobPin, frame []byte, expires int64) (Classification, []byte, error) {
	if !j.valid() || len(frame) == 0 || len(frame) > inputLimit || sha256.Sum256(frame) != pin.Digest {
		return Classification{}, nil, ErrRecord
	}
	var result Classification
	var err error
	input := frame
	if pin.Format == LegacyOrdinary {
		if !j.ordinary(input) {
			return Classification{}, nil, ErrRecord
		}
		result, err = c.legacyOrdinary(ctx, j.OwnerHash, expires)
	} else {
		prior, stored, ok := pin.previous(j, frame)
		if !ok {
			return Classification{}, nil, ErrRecord
		}
		input = stored
		result, err = c.Resume(ctx, j.OwnerHash, expires, prior)
	}
	if err != nil || sha256.Sum256(frame) != pin.Digest || !c.current(ctx, expires) {
		return Classification{}, nil, ErrDenied
	}
	return result, input, nil
}
