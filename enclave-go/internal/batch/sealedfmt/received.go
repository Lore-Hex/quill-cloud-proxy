package sealedfmt

import (
	"encoding/json"
	"math"
	"strconv"
	"unicode/utf8"
)

// The answers of the API that carry the objects of Appendix C ("The answers
// that carry these objects"): the gateway writes them, and a client reads
// them by these rules:
//
//   - The bytes are valid UTF-8 with no byte order mark, checked before they
//     are parsed. encoding/json would read an invalid byte as U+FFFD.
//   - The members of an object come in any order, with white space between
//     the tokens, and of a member given twice the last counts.
//   - Member names are compared exactly, after JSON's escapes are read.
//   - Only an object that a client hashes or verifies is written again, from
//     the parsed members, in its one spelling, and those are the bytes it
//     checks: the seal object, the refusal, the sealed detail, the summary
//     and each answer. An integer of such an object is read by its IEEE 754
//     binary64 value and written back as an integer; a value that is not
//     whole, or is outside its range, is refused.
//
// So neither a member given twice nor a number in another form can change
// what verifies.

// The fixed text the gateway writes around the objects it answers with.
const (
	refusalCode   = "sealing_key_expired"
	refusalOpen   = `{"error":{"code":"` + refusalCode + `","refusal":`
	refusalClose  = `}}`
	rejectedCode  = "sealed_request_rejected"
	rejectedOpen  = `{"error":{"code":"` + rejectedCode + `","detail":`
	rejectedClose = `}}`
	handedOnOpen  = `{"id":"`
	handedOnSeal  = `","sealed":true,"seal":`
	handedOnClose = `}`
	readOpen      = `{"id":"`
	readStatus    = `","status":"`
	readFinal     = `","sealed":true,"final":`
	readResults   = `,"results":[`
	readClose     = `]}`

	// maxStatusBytes bounds the status a read writes.
	maxStatusBytes = 64

	// byteOrderMark is U+FEFF in UTF-8.
	byteOrderMark = "\xef\xbb\xbf"
)

// RefusalAnswer returns the body of 409 sealing_key_expired that carries a
// signed refusal: {"error":{"code":"sealing_key_expired","refusal":{..}}},
// the refusal in its one spelling. Its reason is said inside the refusal and
// nowhere else in the body.
func RefusalAnswer(refusal []byte) ([]byte, error) {
	if _, err := ParseRefusal(refusal); err != nil {
		return nil, err
	}
	return wrap(refusalOpen, refusal, refusalClose), nil
}

// RejectedAnswer returns the body of 400 sealed_request_rejected that
// carries a validation error's sealed detail:
// {"error":{"code":"sealed_request_rejected","detail":{..}}}. Its clear part
// is the same bytes whatever was wrong.
func RejectedAnswer(detail []byte) ([]byte, error) {
	if _, err := ParseDetail(detail); err != nil {
		return nil, err
	}
	return wrap(rejectedOpen, detail, rejectedClose), nil
}

// HandedOnAnswer returns the answer of an instance that cannot use the epoch
// and hands a stored receipt on: {"id":"batch_..","sealed":true,"seal":{..}},
// with no status.
func HandedOnAnswer(stored StoredReceipt) ([]byte, error) {
	seal, err := SealObject{Epoch: stored.Epoch, HeaderHash: stored.HeaderHash, Receipt: stored.Receipt}.Encode()
	if err != nil {
		return nil, err
	}
	if !validBatchID(stored.BatchID) {
		return nil, ErrValue
	}
	out := make([]byte, 0, len(handedOnOpen)+len(stored.BatchID)+len(handedOnSeal)+len(seal)+len(handedOnClose))
	out = append(out, handedOnOpen...)
	out = append(out, stored.BatchID...)
	out = append(out, handedOnSeal...)
	out = append(out, seal...)
	return append(out, handedOnClose...), nil
}

// ReadResponse returns the answer of the finished-answers branch with the
// members Appendix C names: the id, the status, sealed, the summary as stored
// in final, and the answers as returned in results, in the order given. It is
// ReadResponseOpening, the answers joined by ReadResponseSeparator, and
// ReadResponseClose.
func ReadResponse(batchID, status string, summary []byte, answers [][]byte) ([]byte, error) {
	opening, err := ReadResponseOpening(batchID, status, summary)
	if err != nil {
		return nil, err
	}
	size := len(opening) + len(readClose)
	for _, answer := range answers {
		if _, err := ParseReturnedAnswer(answer); err != nil {
			return nil, err
		}
		size += len(answer) + 1
	}
	out := make([]byte, 0, size)
	out = append(out, opening...)
	for i, answer := range answers {
		if i > 0 {
			out = append(out, ReadResponseSeparator)
		}
		out = append(out, answer...)
	}
	return append(out, readClose...), nil
}

// ReadResponseOpening returns what ReadResponse writes before the first
// answer: {"id":"..","status":"..","sealed":true,"final":<summary>,"results":[.
// It checks the id, the status and the summary as ReadResponse does, so that
// an answer written in pieces, one stored answer at a time, is the same bytes.
func ReadResponseOpening(batchID, status string, summary []byte) ([]byte, error) {
	if !validBatchID(batchID) || !validText(status, maxStatusBytes) {
		return nil, ErrValue
	}
	if _, err := ParseSummary(summary); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(readOpen)+len(batchID)+len(readStatus)+len(status)+len(readFinal)+len(summary)+
		len(readResults))
	out = append(out, readOpen...)
	out = append(out, batchID...)
	out = append(out, readStatus...)
	out = append(out, status...)
	out = append(out, readFinal...)
	out = append(out, summary...)
	return append(out, readResults...), nil
}

// ReadResponseSeparator is the byte ReadResponse writes between two answers.
const ReadResponseSeparator = ','

// ReadResponseClose returns what ReadResponse writes after the last answer.
func ReadResponseClose() []byte {
	return []byte(readClose)
}

func wrap(open string, object []byte, close string) []byte {
	out := make([]byte, 0, len(open)+len(object)+len(close))
	out = append(out, open...)
	out = append(out, object...)
	return append(out, close...)
}

// readAnswer reads an answer of the API: its size first (when it has a
// limit), its bytes as UTF-8 with no byte order mark, then one JSON value. It
// returns the members of the object the answer is, the last of a member
// given twice; an answer that is JSON but no object is ErrAnswer.
func readAnswer(body []byte, limit int) (map[string]json.RawMessage, error) {
	if limit > 0 && len(body) > limit {
		return nil, ErrTooLarge
	}
	if !utf8.Valid(body) {
		return nil, ErrNotUTF8
	}
	if len(body) >= len(byteOrderMark) && string(body[:len(byteOrderMark)]) == byteOrderMark {
		return nil, ErrByteOrderMark
	}
	if !json.Valid(body) {
		return nil, ErrNotJSON
	}
	members, err := objectMembers(body, false)
	if err != nil {
		return nil, ErrAnswer
	}
	return members, nil
}

// errorObject returns the object an error answer carries under code: the
// members of {"error":{"code":code,..}}, or ErrAnswer.
func errorObject(document map[string]json.RawMessage, code string) (map[string]json.RawMessage, error) {
	raw, ok := document["error"]
	if !ok {
		return nil, ErrAnswer
	}
	members, err := objectMembers(raw, false)
	if err != nil {
		return nil, ErrAnswer
	}
	if !isString(members["code"], code) {
		return nil, ErrAnswer
	}
	return members, nil
}

// isString reports whether raw is a JSON string whose decoded value is want.
func isString(raw json.RawMessage, want string) bool {
	var value string
	return len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &value) == nil && value == want
}

// RefusalFromAnswer reads the body of 409 sealing_key_expired as a client
// receives it and returns the signed refusal written again in its one
// spelling: the bytes that a client checks, and whose base64 its sealed job
// file keeps. It checks the size before it parses.
func RefusalFromAnswer(body []byte) ([]byte, error) {
	document, err := readAnswer(body, MaxRefusalAnswerBytes)
	if err != nil {
		return nil, err
	}
	members, err := errorObject(document, refusalCode)
	if err != nil {
		return nil, err
	}
	raw, ok := members["refusal"]
	if !ok {
		return nil, ErrAnswer
	}
	refusal, err := rebuild(raw, refusalShape())
	if err != nil {
		return nil, err
	}
	if _, err := ParseRefusal(refusal); err != nil {
		return nil, err
	}
	return refusal, nil
}

// DetailFromAnswer reads the body of 400 sealed_request_rejected as a client
// receives it and returns the sealed detail written again in its one
// spelling: the bytes whose signature a client checks before it opens them.
// It checks the size before it parses.
func DetailFromAnswer(body []byte) ([]byte, error) {
	document, err := readAnswer(body, MaxRejectedAnswerBytes)
	if err != nil {
		return nil, err
	}
	members, err := errorObject(document, rejectedCode)
	if err != nil {
		return nil, err
	}
	raw, ok := members["detail"]
	if !ok {
		return nil, ErrAnswer
	}
	detail, err := rebuild(raw, detailShape())
	if err != nil {
		return nil, err
	}
	if _, err := ParseDetail(detail); err != nil {
		return nil, err
	}
	return detail, nil
}

// handedOnParts reads an answer that hands a stored receipt on, as a client
// receives it, its size checked before it is parsed: the id it names, whether
// sealed is true, and its seal object as received. Other members are
// ignored.
func handedOnParts(body []byte) (id string, sealed bool, seal json.RawMessage, err error) {
	document, err := readAnswer(body, MaxHandedOnBytes)
	if err != nil {
		return "", false, nil, err
	}
	if raw, ok := document["id"]; ok && len(raw) > 0 && raw[0] == '"' {
		if json.Unmarshal(raw, &id) != nil {
			id = ""
		}
	}
	return id, string(document["sealed"]) == "true", document["seal"], nil
}

// ReadResponseParts reads the answer of the finished-answers branch as a
// client receives it, and returns the summary and the answers, each written
// again in its one spelling and checked in its form: the stored bytes that
// the signatures cover. The answer has to say sealed is true (ErrNotSealed),
// and final has to be an object and results a list (ErrAnswer). The answers
// come in the order of results. The answer may hold other members of a batch
// object, which are ignored. What the summary's values say of each other,
// and whether it is this batch's, is the client's check 1.
func ReadResponseParts(body []byte) (summary []byte, answers [][]byte, err error) {
	document, err := readAnswer(body, 0)
	if err != nil {
		return nil, nil, err
	}
	if string(document["sealed"]) != "true" {
		return nil, nil, ErrNotSealed
	}
	final, ok := document["final"]
	if !ok || !startsWith(final, '{') {
		return nil, nil, ErrAnswer
	}
	results, ok := document["results"]
	if !ok || !startsWith(results, '[') {
		return nil, nil, ErrAnswer
	}
	summary, err = rebuild(final, summaryShape())
	if err != nil {
		return nil, nil, err
	}
	if _, err := parseSummaryForm(summary); err != nil {
		return nil, nil, err
	}
	var elements []json.RawMessage
	if err := json.Unmarshal(results, &elements); err != nil {
		return nil, nil, ErrNotJSON
	}
	answers = make([][]byte, 0, len(elements))
	for _, element := range elements {
		answer, err := rebuild(element, returnedAnswerShape())
		if err != nil {
			return nil, nil, err
		}
		if _, err := ParseReturnedAnswer(answer); err != nil {
			return nil, nil, err
		}
		answers = append(answers, answer)
	}
	return summary, answers, nil
}

// The kinds of value a member of a rebuilt object holds.
type valueKind int

const (
	textValue valueKind = iota
	integerValue
	booleanValue
	objectValue
	listValue
)

// member is one member of an object that is written again in its one
// spelling: its name, its kind, whether it may be left out, and for an
// object (or a list of objects) the members inside.
type member struct {
	name     string
	kind     valueKind
	optional bool
	minItems int
	inside   []member
}

// The shapes of the objects a client writes again, in their one spellings'
// order. The one spelling's reader then checks every value's form.

func sealObjectShape() []member {
	return []member{{name: "epoch"}, {name: "header_hash"}, {name: "receipt"}}
}

func refusalShape() []member {
	return []member{{name: "batch_id"}, {name: "epoch"}, {name: "reason"}, {name: "sig"}}
}

func detailShape() []member {
	return []member{{name: "enc"}, {name: "ciphertext"}, {name: "sig"}}
}

func returnedAnswerShape() []member {
	return []member{
		{name: "index", kind: integerValue}, {name: "run"}, {name: "enc"}, {name: "ciphertext"}, {name: "sig"},
	}
}

func summaryShape() []member {
	return []member{
		{name: "v", kind: integerValue},
		{name: "batch_id"},
		{name: "header_hash"},
		{name: "epoch"},
		{name: "status"},
		{name: "count", kind: integerValue},
		{name: "completed", kind: integerValue},
		{name: "failed", kind: integerValue},
		{name: "created_at", kind: integerValue},
		{name: "finalized_at", kind: integerValue},
		{name: "ended_at", kind: integerValue},
		{name: "usage", kind: objectValue, inside: []member{
			{name: "prompt_tokens", kind: integerValue},
			{name: "completion_tokens", kind: integerValue},
			{name: "cost_microdollars", kind: integerValue},
			{name: "is_byok", kind: booleanValue},
		}},
		{name: "kept", kind: listValue, optional: true, minItems: 1, inside: []member{
			{name: "run"}, {name: "items"},
		}},
		{name: "sig"},
	}
}

// rebuild writes an object taken from an answer of the API again, in the
// order of its shape and with no white space: its members are exactly the
// shape's (in any order, names compared exactly), a text is a JSON string
// whose decoded value is made of text bytes, an integer is a JSON number
// whose binary64 value is a whole number from 0 to 2^53, and a boolean is
// true or false. A value of another kind is ErrValue, and members that are
// not exactly the shape's are ErrFields.
func rebuild(raw json.RawMessage, shape []member) ([]byte, error) {
	return appendRebuilt(nil, raw, shape)
}

func appendRebuilt(out []byte, raw json.RawMessage, shape []member) ([]byte, error) {
	members, err := objectMembers(raw, false)
	if err != nil {
		return nil, ErrValue
	}
	present := 0
	for _, m := range shape {
		if _, ok := members[m.name]; ok {
			present++
		} else if !m.optional {
			return nil, ErrFields
		}
	}
	if present != len(members) {
		return nil, ErrFields
	}
	out = append(out, '{')
	first := true
	for _, m := range shape {
		value, ok := members[m.name]
		if !ok {
			continue
		}
		if !first {
			out = append(out, ',')
		}
		first = false
		out = append(out, '"')
		out = append(out, m.name...)
		out = append(out, '"', ':')
		if out, err = appendRebuiltValue(out, value, m); err != nil {
			return nil, err
		}
	}
	return append(out, '}'), nil
}

func appendRebuiltValue(out []byte, raw json.RawMessage, m member) ([]byte, error) {
	switch m.kind {
	case textValue:
		var value string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil || !validTextOrEmpty(value, len(value)) {
			return nil, ErrValue
		}
		out = append(out, '"')
		out = append(out, value...)
		return append(out, '"'), nil
	case integerValue:
		value, ok := binary64Integer(raw)
		if !ok || !validInteger(value) {
			return nil, ErrValue
		}
		return appendInteger(out, value), nil
	case booleanValue:
		switch string(raw) {
		case "true", "false":
			return append(out, raw...), nil
		default:
			return nil, ErrValue
		}
	case objectValue:
		return appendRebuilt(out, raw, m.inside)
	case listValue:
		var elements []json.RawMessage
		if !startsWith(raw, '[') || json.Unmarshal(raw, &elements) != nil || len(elements) < m.minItems {
			return nil, ErrValue
		}
		out = append(out, '[')
		for i, element := range elements {
			if i > 0 {
				out = append(out, ',')
			}
			var err error
			if out, err = appendRebuilt(out, element, m.inside); err != nil {
				return nil, err
			}
		}
		return append(out, ']'), nil
	default:
		return nil, ErrValue
	}
}

// binary64Integer reads a JSON number by its IEEE 754 binary64 value, the
// value every SDK's JSON parser gives: 3.0 and 0e0 are 3 and 0, and
// 1.0000000000000001 is 1. It reports false for anything but a number, for a
// number that overflows binary64 (1e400), and for one whose value is not a
// whole number (1.5); a number that underflows (1e-400) is 0. A whole value
// outside int64's range is returned as math.MaxInt64 or math.MinInt64, which
// every caller refuses as outside its range.
func binary64Integer(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 || (raw[0] != '-' && (raw[0] < '0' || raw[0] > '9')) {
		return 0, false
	}
	value, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || math.IsInf(value, 0) || math.IsNaN(value) || value != math.Trunc(value) {
		return 0, false
	}
	switch {
	case value >= math.MaxInt64:
		return math.MaxInt64, true
	case value <= math.MinInt64:
		return math.MinInt64, true
	default:
		return int64(value), true
	}
}
