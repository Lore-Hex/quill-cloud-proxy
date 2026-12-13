package loadrun

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
)

const (
	// HiddenModel is the single synthetic chat model. Selection confers no
	// authority. Pool uses an open grade with a separate pinned assignment.
	HiddenModel = "trustedrouter/stand-in-chat"
	PoolGrade   = "trustedrouter/efficient"
	createLimit = 10 << 20
)

// Shape comes from the approved schedule. Authenticate it with the rest
// of Batch at admission and on recovery. FinishSeconds and MaxPrice are
// the Pool order syntax only. All charges must independently be zero.
type Shape struct {
	Phase, Job           string
	TextBytes, MaxTokens int
	FinishSeconds        int
	MaxPrice             string
}

var (
	phaseName = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,31}$")
	jobName   = regexp.MustCompile("^[sc][1-9][0-9]{0,8}$")
	price     = regexp.MustCompile("^(0[.](0[1-9]|[1-9][0-9]?)|[1-9][0-9]{0,3}([.][0-9]{1,2})?|10000([.]00?)?)%$")
)

func (b Batch) marker(i int) string {
	return "trload/1 run=" + b.Run.Name + " phase=" + b.Shape.Phase + " kind=" + b.Kind + " job=" + b.Shape.Job + " item=" + strconv.Itoa(i) + " pad="
}

func (b Batch) usable() bool {
	s := b.Shape
	if !b.valid() || !b.Run.valid() || !phaseName.MatchString(s.Phase) || !jobName.MatchString(s.Job) ||
		s.TextBytes < 64 || s.TextBytes > 1<<20 || s.TextBytes > createLimit/b.Quantity ||
		s.MaxTokens < 2 || s.MaxTokens > 1_000_000 || len(b.marker(b.Quantity-1)) >= s.TextBytes {
		return false
	}
	if b.Kind == "managed" {
		if !(s.FinishSeconds == 0 && s.MaxPrice == "") {
			return false
		}
	} else if !(s.FinishSeconds >= 60 && s.FinishSeconds <= 2419200 && price.MatchString(s.MaxPrice)) {
		return false
	}
	return b.createSize() <= createLimit
}

func (b Batch) custom(i int) string {
	return "trload-" + b.Shape.Job + "-" + strconv.Itoa(i)
}

// Only call after checking usable and the index. All variable parts
// have restricted ASCII alphabets and cannot add a JSON field.
func (b Batch) messages(i int) string {
	head := b.marker(i)
	return `[{"role":"user","content":"` + head + strings.Repeat("x", b.Shape.TextBytes-len(head)) + `"}]`
}

func (b Batch) model() string {
	if b.Kind == "pool" {
		return PoolGrade
	}
	return HiddenModel
}

func (b Batch) header() string {
	prefix := `{"endpoint":"/v1/chat/completions","model":"` + b.model() + `"`
	if b.Kind == "pool" {
		prefix += `,"pool":{"max_price":"` + b.Shape.MaxPrice + `","finish_within":"` + strconv.Itoa(b.Shape.FinishSeconds) + `s","on_deadline":"cancel","min_privacy":"open"}`
	}

	return prefix + `,"requests":[`
}

func (b Batch) request(i int, messages string) string {
	return `{"custom_id":"` + b.custom(i) + `","body":{"messages":` + messages + `,"max_tokens":` + strconv.Itoa(b.Shape.MaxTokens) + `}}`
}

// createSize includes the complete framing, including commas, padding
// and every extra decimal digit of the custom IDs. All messages have the
// same length, so no allocation scales with the batch size on recovery.
func (b Batch) createSize() int {
	size := len(b.header()) + len("]}") + b.Quantity - 1 + b.Quantity*(len(b.request(0, ""))+len(`[{"role":"user","content":""}]`)+b.Shape.TextBytes)
	for n := 10; n < b.Quantity; n *= 10 {
		size += b.Quantity - n
	}
	return size
}

// MatchesCreate compares the original bytes with fixtures.create_body.
// This is an additional data check for a preclassified synthetic job. Run
// ordinary validation as well. Neither a match nor a marker authorizes it.
func (b Batch) MatchesCreate(raw []byte) bool {
	if len(raw) > createLimit || !b.usable() || b.Quantity > len(raw)/b.Shape.TextBytes {
		return false
	}
	raw, ok := bytes.CutPrefix(raw, []byte(b.header()))
	if !ok {
		return false
	}
	for i := 0; i < b.Quantity; i++ {
		sep := ""
		if i > 0 {
			sep = ","
		}
		request := sep + b.request(i, b.messages(i))
		raw, ok = bytes.CutPrefix(raw, []byte(request))
		if !ok {
			return false
		}
	}
	return bytes.Equal(raw, []byte("]}"))
}

// Wire checks one normalized stored item before route selection rewrites
// its model. Emit only regenerated synthetic content. Keep the original
// binding and ForSend checks through the last transport callback. This
// method does not authorize a route, grant, lease or network request.
func (b Binding) Wire(item Item, custom string, normalized []byte) ([]byte, error) {
	batch := b.batch
	if b.Check(item) != nil || !batch.usable() || batch.custom(item.Index) != custom {
		return nil, ErrDenied
	}
	prefix := `{"max_tokens":` + strconv.Itoa(batch.Shape.MaxTokens) + `,"messages":` + batch.messages(item.Index) + `,"model":"`
	if !bytes.Equal(normalized, []byte(prefix+batch.model()+`"}`)) {
		return nil, ErrDenied
	}
	body := []byte(prefix + HiddenModel + `","stream":true}`)
	if b.Check(item) != nil {
		return nil, ErrDenied
	}
	return body, nil
}
