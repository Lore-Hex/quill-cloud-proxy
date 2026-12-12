package loadrun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
)

type jobExample struct {
	j             JobIdentity
	f             *classificationFixture
	c             Classifier
	create, input []byte
}

func exampleJob(t *testing.T, kind string, ordinary bool) jobExample {
	t.Helper()
	item := shaped(kind).item
	b := item.Batch
	example := examples[0]
	if kind == "pool" {
		example = examples[1]
	}
	f := newClassificationFixture(t)
	f.ordinary = ordinary
	f.edit = func(body string) string { return strings.ReplaceAll(body, "example-run", "sample-1") }
	c := f.classifier(t)
	c.state.nonce = func() string { return strings.Repeat("c", 32) }
	j := JobIdentity{classificationOwner, b.BatchID, b.Kind, item.OrderID, "/v1/chat/completions", b.model(), 2, b.Shape}
	body := example.normalized
	create := example.raw
	if ordinary {
		j.Shape = Shape{}
		if kind == "managed" {
			j.Model = "example/native"
		}
		body = strings.ReplaceAll(body, b.model(), j.Model)
		create = strings.ReplaceAll(create, b.model(), j.Model)
	}
	requests := fmt.Sprintf(`{"custom_id":"trload-s8-0","body":%s},{"custom_id":"trload-s8-1","body":%s}`, strings.Replace(body, "item=1", "item=0", 1), body)
	bounds := ""
	if kind == "pool" {
		bounds = fmt.Sprintf(`,"bounds":[[%d,22],[%d,22]]`, len(body), len(body))
	}
	input := fmt.Sprintf(`{"api_key_lookup_hash":"%s","requests":[%s]%s}`, j.OwnerHash, requests, bounds)
	return jobExample{j, f, c, []byte(create), []byte(input)}
}

func (x jobExample) replacement(t *testing.T) (Classifier, *classificationFixture) {
	t.Helper()
	f := newClassificationFixture(t)
	signer, err := receipt.NewSignerFromSeed(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.boot.BootID = strings.Repeat("e", 32)
	f.signer = signer
	f.boot.ReceiptKID = signer.Kid()
	f.edit = x.f.edit
	f.ordinary = x.f.ordinary
	f.now.wall = time.Unix(20, 0)
	c := f.classifier(t)
	c.state.nonce = func() string { return strings.Repeat("d", 32) }
	return c, f
}

func (x jobExample) store(t *testing.T) (JobPin, []byte) {
	t.Helper()
	pin, frame, result, err := x.c.RecordJob(t.Context(), x.j, x.create, x.input, 15)
	if err != nil || result.Ordinary() != x.f.ordinary || pin.Digest != sha256.Sum256(frame) || x.f.calls != 1 {
		t.Fatal("missing original authenticated identity", err)
	}
	return pin, frame
}

func (x jobExample) denied(t *testing.T, want error) {
	t.Helper()
	pin, frame, result, err := x.c.RecordJob(t.Context(), x.j, x.create, x.input, 15)
	if err != want || !errors.Is(err, ErrDenied) || pin != (JobPin{}) || frame != nil || result != (Classification{}) {
		t.Fatal("bad input produced a record", err)
	}
}

func refuseJob(t *testing.T, c Classifier, j JobIdentity, p JobPin, frame []byte, want error) {
	t.Helper()
	result, input, err := c.ResumeJob(t.Context(), j, p, frame, 25)
	if err != want || !errors.Is(err, ErrDenied) || result != (Classification{}) || input != nil {
		t.Fatal("unconfirmed recovery returned job data", err)
	}
}

func TestJobRecords(t *testing.T) {
	golden := map[string]map[bool]string{
		"managed": {
			false: "f750ac164f64a97a0d3ab3b668db9d55f0be542f071aa0e91711c3687073933e",
			true:  "135b7a683fc25c54a41d3e84936485a28a27214a847e1313383afbaedde99cd9",
		},
		"pool": {
			false: "729764409de8001a2da7f8cf0a4fed74385b4333f7b7028bb8cf6a0046abbd95",
			true:  "350910306fb8189309ea0778b9b04f29642a3465fe8c6a61ab496e6a576d7cb2",
		},
	}

	for _, kind := range []string{"managed", "pool"} {
		for _, ordinary := range []bool{false, true} {
			x := exampleJob(t, kind, ordinary)
			pin, frame := x.store(t)
			want := RecordedRestricted
			if ordinary {
				want = RecordedOrdinary
			}
			if pin.Format != want || json.Valid(frame) || !bytes.HasSuffix(frame, x.input) {
				t.Fatal("wrong frame")
			}
			if fmt.Sprintf("%x", pin.Digest) != golden[kind][ordinary] {
				t.Fatal("record bytes changed")
			}
			copyFrame := bytes.Clone(frame)
			clear(x.input)
			c, f := x.replacement(t)
			result, input, err := c.ResumeJob(t.Context(), x.j, pin, frame, 25)
			if err != nil || f.calls != 1 || !bytes.Equal(frame, copyFrame) || !bytes.Equal(input, exampleJob(t, kind, ordinary).input) ||
				result.Ordinary() != ordinary || result.nonce != strings.Repeat("d", 32) ||
				!strings.Contains(f.request.Body, `"operation":"resume"`) || !strings.Contains(f.request.Body, f.boot.BootID) {
				t.Fatal("replacement boot lost job identity", err)
			}
			if run, ok := result.Restricted(); ok == ordinary || (ok && (run.Name != "sample-1" || run.Generation != 1 || run.WorkDeadline != 40)) {
				t.Fatal("changed run")
			}
			if _, err := (Boot{}).Bind(shaped(kind).item.Batch); err != ErrDenied {
				t.Fatal("unexpected dispatch permission")
			}
		}
	}
}

func TestJobLegacy(t *testing.T) {
	for _, v := range []struct{ kind, endpoint, model string }{
		{"managed", "/v1/embeddings", "example/embedding"}, {"managed", "/v1/messages", "example/native"},
		{"managed", "/v1/responses", "Example/Alias+other"}, {"pool", "/v1/chat/completions", "trustedrouter/efficient"},
		{"pool", "/v1/responses", "efficient"}, {"pool", "/v1/messages", "trustedrouter/professional"},
	} {
		x := exampleJob(t, v.kind, true)
		if v.kind == "managed" {
			x.j.BatchID = "batch_" + strings.Repeat("A", 32)
		}
		x.input = bytes.ReplaceAll(x.input, []byte(x.j.Model), []byte(v.model))
		if v.kind == "pool" {
			before := len(examples[1].normalized)
			after := before + len(v.model) - len(x.j.Model)
			x.input = bytes.ReplaceAll(x.input, fmt.Appendf(nil, "[%d,22]", before), fmt.Appendf(nil, "[%d,22]", after))
		}
		x.j.Model = v.model
		x.j.Endpoint = v.endpoint
		pin := JobPin{LegacyOrdinary, sha256.Sum256(x.input)}
		c, f := x.replacement(t)
		result, payload, err := c.ResumeJob(t.Context(), x.j, pin, x.input, 25)
		if err != nil || !result.Ordinary() || !bytes.Equal(payload, x.input) || f.calls != 1 ||
			!strings.Contains(f.request.Body, `"operation":"create"`) {
			t.Fatal("ordinary history lost", err)
		}
		f.ordinary = false
		refuseJob(t, c, x.j, pin, x.input, ErrDenied)
		f.ordinary = true
		f.after = func(*ClassificationReply) error { return ErrDenied }
		refuseJob(t, c, x.j, pin, x.input, ErrDenied)
	}
}

func TestJobProvenance(t *testing.T) {
	for _, ordinary := range []bool{true, false} {
		x := exampleJob(t, "pool", ordinary)
		p, frame := x.store(t)
		c, f := x.replacement(t)
		other := RecordedOrdinary
		if ordinary {
			other = RecordedRestricted
		}
		for _, kind := range []JobFormat{0, 99, other, LegacyOrdinary} {
			refuseJob(t, c, x.j, JobPin{kind, p.Digest}, frame, ErrRecord)
		}
		refuseJob(t, c, x.j, JobPin{}, nil, ErrRecord)
		refuseJob(t, c, x.j, p, x.input, ErrRecord)
		refuseJob(t, c, x.j, JobPin{p.Format, sha256.Sum256(x.input)}, x.input, ErrRecord)
		edited := bytes.Replace(frame, []byte(strings.Repeat("c", 32)), []byte(strings.Repeat("a", 32)), 1)
		refuseJob(t, c, x.j, p, edited, ErrRecord)
		for _, n := range []int{0, 1, len(recordStart), len(recordStart) + 1, len(recordStart) + 2, len(frame) - len(x.input)} {
			short := frame[:n]
			refuseJob(t, c, x.j, JobPin{p.Format, sha256.Sum256(short)}, short, ErrRecord)
		}
		if f.calls != 0 {
			t.Fatal("queried before establishing provenance")
		}
	}
}

// Keep oversized fixtures representable so they reach the reader.
func fixturePrefix(t *testing.T, n int) []byte {
	t.Helper()
	if n >= 0 && n <= math.MaxUint16 {
		return binary.BigEndian.AppendUint16([]byte(recordStart), uint16(n))
	}
	t.Fatal("test header length is outside the wire range")
	return nil
}

func TestJobFrame(t *testing.T) {
	x := exampleJob(t, "managed", false)
	p, frame := x.store(t)
	start := len(recordStart) + 2
	raw := string(frame[start : len(frame)-len(x.input)])
	c, f := x.replacement(t)
	for name, edit := range map[string][2]string{
		"class":      {`"restricted"`, `"unknown"`},
		"unknown":    {"{", `{"future":1,`},
		"duplicate":  {"{", `{"classification":"ordinary",`},
		"case":       {`"owner"`, `"Owner"`},
		"extra":      {"{", "{ "},
		"nonce":      {strings.Repeat("c", 32), "other"},
		"boot":       {`"boot":"` + strings.Repeat("b", 32) + `"`, `"boot":"other"`},
		"workspace":  {`"example"`, `"bad space"`},
		"owner":      {classificationOwner, strings.Repeat("d", 64)},
		"expiry":     {`"expires":15`, `"expires":0`},
		"deadline":   {`"deadline":40`, `"deadline":14`},
		"max":        {`"deadline":40`, `"deadline":253402300800`},
		"generation": {`"generation":1`, `"generation":0`},
		"batch":      {"batch_", "batch_f"},
		"endpoint":   {"completions", "other"},
		"model":      {"model_sha256\":\"", "model_sha256\":\"a"},
		"quantity":   {`"count":2`, `"count":3`},
		"shape":      {`"MaxTokens":22`, `"MaxTokens":23`},
		"lane":       {`"managed"`, `"pool"`},
		"oversize":   {"{", "{" + strings.Repeat(" ", 2048)},
	} {
		t.Run(name, func(t *testing.T) {
			header := strings.Replace(raw, edit[0], edit[1], 1)
			if header == raw {
				t.Fatal("ineffective case")
			}
			changed := fixturePrefix(t, len(header))
			changed = append(changed, header...)
			changed = append(changed, x.input...)
			refuseJob(t, c, x.j, JobPin{p.Format, sha256.Sum256(changed)}, changed, ErrRecord)
		})
	}
	if f.calls != 0 {
		t.Fatal("queried before validation")
	}
}

func TestJobIdentity(t *testing.T) {
	x := exampleJob(t, "pool", false)
	p, frame := x.store(t)
	c, f := x.replacement(t)
	for name, edit := range map[string]func(*JobIdentity){
		"owner": func(j *JobIdentity) { j.OwnerHash = strings.Repeat("c", 64) },
		"batch": func(j *JobIdentity) {
			j.BatchID = "batch_pool_" + strings.Repeat("c", 32)
			j.OrderID = "pool_" + strings.Repeat("c", 32)
		},
		"order":    func(j *JobIdentity) { j.OrderID = "pool_" + strings.Repeat("a", 32) },
		"endpoint": func(j *JobIdentity) { j.Endpoint = "/v1/messages" },
		"model":    func(j *JobIdentity) { j.Model = "efficient" },
		"count":    func(j *JobIdentity) { j.Quantity++ },
		"shape":    func(j *JobIdentity) { j.Shape.MaxPrice = "1%" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := x.j
			edit(&changed)
			refuseJob(t, c, changed, p, frame, ErrRecord)
		})
	}
	if f.calls != 0 {
		t.Fatal("query with changed job")
	}
}

func TestJobCreate(t *testing.T) {
	for name, edit := range map[string]func(*jobExample){
		"model":    func(x *jobExample) { x.j.Model = "efficient" },
		"endpoint": func(x *jobExample) { x.j.Endpoint = "/v1/messages" },
		"order":    func(x *jobExample) { x.j.OrderID = "" },
		"shape":    func(x *jobExample) { x.j.Shape.Job = "other" },
		"empty":    func(x *jobExample) { x.input = nil },
		"missing":  func(x *jobExample) { x.create = nil },
		"create":   func(x *jobExample) { x.create[0] = ' ' },
		"amount":   func(x *jobExample) { x.j.Quantity++ },
		"payload":  func(x *jobExample) { x.input[len(x.input)-1] = ' ' },
		"custom":   func(x *jobExample) { x.input = bytes.Replace(x.input, []byte("trload-s8-0"), []byte("trload-s8-1"), 1) },
		"bounds":   func(x *jobExample) { x.input = bytes.Replace(x.input, []byte(",22]"), []byte(",23]"), 1) },
		"early":    func(x *jobExample) { x.input = bytes.Replace(x.input, []byte("item=0"), []byte("item=1"), 1) },
		"owner": func(x *jobExample) {
			x.input = bytes.Replace(x.input, []byte(x.j.OwnerHash), []byte(strings.Repeat("d", 64)), 1)
		},
		"after":         func(x *jobExample) { x.input = append(x.input, ' ') },
		"changed":       func(x *jobExample) { x.f.after = func(*ClassificationReply) error { x.create[0] = ' '; return nil } },
		"changed input": func(x *jobExample) { x.f.after = func(*ClassificationReply) error { x.input[0] = ' '; return nil } },
	} {
		t.Run(name, func(t *testing.T) {
			x := exampleJob(t, "pool", false)
			edit(&x)
			x.denied(t, ErrRecord)
		})
	}
}

func TestJobOrdinary(t *testing.T) {
	for name, edit := range map[string]func(*jobExample){
		"scope":           func(x *jobExample) { x.j.Shape = shaped("pool").item.Batch.Shape },
		"owner":           func(x *jobExample) { x.j.OwnerHash = strings.Repeat("d", 64) },
		"count":           func(x *jobExample) { x.j.Quantity = 1 },
		"zero":            func(x *jobExample) { x.j.Quantity = 0 },
		"large":           func(x *jobExample) { x.j.Quantity = 50001 },
		"empty model":     func(x *jobExample) { x.j.Model = "" },
		"different model": func(x *jobExample) { x.j.Model = "efficient" },
		"reserved": func(x *jobExample) {
			x.input = bytes.ReplaceAll(x.input, []byte(x.j.Model), []byte(HiddenModel))
			x.j.Model = HiddenModel
		},
		"unknown":    func(x *jobExample) { x.j.Endpoint = "/unknown" },
		"embeddings": func(x *jobExample) { x.j.Endpoint = "/v1/embeddings" },
		"bad id":     func(x *jobExample) { x.j.BatchID = "batch_pool_other"; x.j.OrderID = "pool_other" },
		"bad lane":   func(x *jobExample) { x.j.Kind = "unknown" },
		"bounds":     func(x *jobExample) { x.input = bytes.Replace(x.input, []byte(",22]"), []byte(",0]"), 1) },
		"extra":      func(x *jobExample) { x.input = append(x.input, ' ') },
		"tag": func(x *jobExample) {
			x.input = bytes.Replace(x.input, []byte(`"requests":`), []byte(`"classification":"restricted","requests":`), 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := exampleJob(t, "pool", true)
			edit(&x)
			x.denied(t, ErrRecord)
			refuseJob(t, x.c, x.j, JobPin{LegacyOrdinary, sha256.Sum256(x.input)}, x.input, ErrRecord)
		})
	}
}

func TestJobFresh(t *testing.T) {
	x := exampleJob(t, "managed", false)
	p, frame := x.store(t)
	for name, edit := range map[string]func(Classifier, *classificationFixture){
		"ordinary": func(_ Classifier, f *classificationFixture) { f.ordinary = true },
		"nonce":    func(c Classifier, _ *classificationFixture) { c.state.nonce = x.c.state.nonce },
		"generation": func(_ Classifier, f *classificationFixture) {
			f.edit = func(body string) string {
				return strings.Replace(x.f.edit(body), `"generation":1`, `"generation":2`, 1)
			}
		},
		"workspace": func(_ Classifier, f *classificationFixture) {
			f.edit = func(body string) string { return strings.Replace(x.f.edit(body), `"example"`, `"other"`, 1) }
		},
		"run": func(_ Classifier, f *classificationFixture) { f.edit = nil },
		"deadline": func(_ Classifier, f *classificationFixture) {
			f.edit = func(body string) string {
				return strings.Replace(x.f.edit(body), `"work_deadline":40`, `"work_deadline":41`, 1)
			}
		},
		"missing": func(_ Classifier, f *classificationFixture) {
			f.after = func(r *ClassificationReply) error { r.Proofs = nil; return nil }
		},
		"outage": func(_ Classifier, f *classificationFixture) {
			f.after = func(*ClassificationReply) error { return ErrDenied }
		},
		"replay": func(_ Classifier, f *classificationFixture) {
			f.after = func(r *ClassificationReply) error { *r = x.f.reply; return nil }
		},
		"expired": func(_ Classifier, f *classificationFixture) { f.now.wall = time.Unix(25, 0) },
		"replaced": func(_ Classifier, f *classificationFixture) {
			f.after = func(*ClassificationReply) error { frame[0]++; return nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() { frame[0] = 0 }()
			c, f := x.replacement(t)
			edit(c, f)
			refuseJob(t, c, x.j, p, frame, ErrDenied)
		})
	}
}

func TestJobCompletion(t *testing.T) {
	clock := func(c Classifier, f *classificationFixture) {
		calls := 0
		c.state.now = func() sample {
			calls++
			if calls >= 3 {
				f.now.elapsed = 5 * time.Second
			}
			return f.now
		}
	}
	x := exampleJob(t, "managed", true)
	clock(x.c, x.f)
	x.denied(t, ErrDenied)
	x = exampleJob(t, "managed", true)
	pin, frame := x.store(t)
	c, f := x.replacement(t)
	clock(c, f)
	refuseJob(t, c, x.j, pin, frame, ErrDenied)
	x = exampleJob(t, "managed", true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	x.c.state.now = func() sample {
		calls++
		if calls == 3 {
			cancel()
		}
		return x.f.now
	}
	_, _, _, err := x.c.RecordJob(ctx, x.j, x.create, x.input, 15)
	if err != ErrDenied {
		t.Fatal("canceled job accepted")
	}
}

func TestJobBounds(t *testing.T) {
	n := inputLimit - len(recordStart) - 2
	if !fitsRecord(1, n-1) || !fitsRecord(headerLimit, n-headerLimit) ||
		fitsRecord(0, 1) || fitsRecord(headerLimit+1, 1) || fitsRecord(1, 0) || fitsRecord(1, n) {
		t.Fatal("wrong envelope limits")
	}
	x := exampleJob(t, "managed", true)
	for _, change := range []func(*JobIdentity){
		func(j *JobIdentity) { j.OwnerHash = "bad" },
		func(j *JobIdentity) { j.Quantity = 50001 },
		func(j *JobIdentity) { j.Quantity = 0 },
		func(j *JobIdentity) { j.Model = "" },
		func(j *JobIdentity) { j.Kind = "other" },
		func(j *JobIdentity) { j.BatchID = "batch_" + strings.Repeat("x", 32) },
		func(j *JobIdentity) { j.BatchID = "other" },
		func(j *JobIdentity) { j.OrderID = "other" },
	} {
		j := x.j
		change(&j)
		if j.valid() {
			t.Fatal("invalid job identity")
		}
	}
}

func TestJobOrdinaryHistory(t *testing.T) {
	x := exampleJob(t, "managed", true)
	pin, frame := x.store(t)
	start := len(recordStart) + 2
	var h recordHeader
	if err := json.Unmarshal(frame[start:len(frame)-len(x.input)], &h); err != nil {
		t.Fatal(err)
	}
	c, f := x.replacement(t)
	for name, change := range map[string]func(*recordHeader){
		"run":        func(r *recordHeader) { r.Run = "other" },
		"generation": func(r *recordHeader) { r.Generation = 2 },
		"deadline":   func(r *recordHeader) { r.Deadline = 41 },
		"expiry":     func(r *recordHeader) { r.Expires = classificationMaxTime + 1 },
		"class":      func(r *recordHeader) { r.Class = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			altered := h
			change(&altered)
			header, err := json.Marshal(altered)
			if err != nil {
				t.Fatal(err)
			}
			stored := fixturePrefix(t, len(header))
			stored = append(stored, header...)
			stored = append(stored, x.input...)
			refuseJob(t, c, x.j, JobPin{pin.Format, sha256.Sum256(stored)}, stored, ErrRecord)
		})
	}
	if f.calls != 0 {
		t.Fatal("queried with invalid history")
	}
}

func TestJobBuffers(t *testing.T) {
	for _, field := range []string{"create", "input"} {
		t.Run(field, func(t *testing.T) {
			x := exampleJob(t, "managed", true)
			x.f.after = func(*ClassificationReply) error {
				target := x.input
				if field == "create" {
					target = x.create
				}
				target[bytes.Index(target, []byte("item=0"))] = 'I'
				return nil
			}
			x.denied(t, ErrRecord)
		})
	}
}
