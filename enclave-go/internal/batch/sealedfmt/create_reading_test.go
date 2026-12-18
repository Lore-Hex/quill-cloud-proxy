package sealedfmt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// ParseCreate reads the body where it stands. Before, it read it with
// encoding/json's decoder: every token was made a value, every member's
// value was copied, and every request was kept before any was looked at.
// parseCreateWithTheDecoder and noDuplicatesWithTheDecoder are that reading,
// kept here so that the tests hold the two to the same answer for every
// body: the same refusal, or the same create. poolTermsWithTheDecoder is its
// reading of the pool object, which kept every name and value of the pool,
// and a map of them, before it looked at any name.

func parseCreateWithTheDecoder(body []byte) (Create, error) {
	if len(body) > MaxCreateBytes {
		return Create{}, ErrTooLarge
	}
	if !utf8.Valid(body) || !json.Valid(body) {
		return Create{}, ErrNotJSON
	}
	if err := noDuplicatesWithTheDecoder(body); err != nil {
		return Create{}, err
	}
	names, values, err := orderedMembers(body)
	if err != nil {
		return Create{}, err
	}
	withPool := slices.Contains(names, "pool")
	if !slices.Equal(names, createMembers(withPool)) {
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
	requests := values[len(values)-1]
	if withPool {
		terms, err := poolTermsWithTheDecoder(values[3])
		if err != nil {
			return Create{}, err
		}
		c.Pool = &terms
		c.PoolObject = bytes.Clone(values[3])
	}
	if requests[0] != '[' {
		return Create{}, ErrFields
	}
	var elements []json.RawMessage
	if err := json.Unmarshal(requests, &elements); err != nil {
		return Create{}, ErrNotJSON
	}
	for _, element := range elements {
		if element[0] != '"' {
			return Create{}, ErrRequest
		}
	}
	c.Requests = make([][]byte, 0, len(elements))
	for _, element := range elements {
		ciphertext, err := ParseSealedRequest(element)
		if err != nil {
			return Create{}, err
		}
		c.Requests = append(c.Requests, ciphertext)
	}
	if len(c.Requests) < 1 || len(c.Requests) > MaxRequests {
		return Create{}, ErrRequest
	}
	if c.Seal.Count != int64(len(c.Requests)) {
		return Create{}, ErrCount
	}
	return c, nil
}

func poolTermsWithTheDecoder(pool []byte) (PoolTerms, error) {
	members, err := objectMembers(pool, true)
	if err != nil {
		return PoolTerms{}, err
	}
	terms := PoolTerms{OnDeadline: DefaultOnDeadline, MinPrivacy: DefaultMinPrivacy}
	fields := map[string]*string{
		"max_price":     &terms.MaxPrice,
		"finish_within": &terms.FinishWithin,
		"on_deadline":   &terms.OnDeadline,
		"min_privacy":   &terms.MinPrivacy,
	}
	for name := range members {
		if fields[name] == nil {
			return PoolTerms{}, ErrFields
		}
	}
	for _, name := range []string{"max_price", "finish_within"} {
		if _, ok := members[name]; !ok {
			return PoolTerms{}, ErrFields
		}
	}
	for name, raw := range members {
		if raw[0] != '"' || json.Unmarshal(raw, fields[name]) != nil {
			return PoolTerms{}, ErrValue
		}
	}
	if !terms.valid() {
		return PoolTerms{}, ErrValue
	}
	return terms, nil
}

func noDuplicatesWithTheDecoder(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	// Each open object has the set of names seen in it; an open array has
	// nil. expectName tells whether the next string token is a member's
	// name, which it is at the start of an object and after each value in
	// one.
	var stack []map[string]bool
	expectName := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return ErrNotJSON
		}
		switch t := token.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, map[string]bool{})
				expectName = true
			case '[':
				stack = append(stack, nil)
				expectName = false
			default:
				stack = stack[:len(stack)-1]
				expectName = len(stack) > 0 && stack[len(stack)-1] != nil
			}
			continue
		case string:
			if expectName {
				seen := stack[len(stack)-1]
				if seen[t] {
					return ErrDuplicate
				}
				seen[t] = true
				expectName = false
				continue
			}
		}
		// A value: in an object, the next token is a name again.
		expectName = len(stack) > 0 && stack[len(stack)-1] != nil
	}
}

// sameReading fails the test when ParseCreate and the decoder's reading
// answer body differently.
func sameReading(t *testing.T, name string, body []byte) {
	t.Helper()
	got, gotErr := ParseCreate(body)
	want, wantErr := parseCreateWithTheDecoder(body)
	if (gotErr == nil) != (wantErr == nil) || (gotErr != nil && gotErr.Error() != wantErr.Error()) {
		t.Errorf("%s: ParseCreate answers %v, the decoder's reading %v", name, gotErr, wantErr)
		return
	}
	for _, sentinel := range []error{ErrTooLarge, ErrNotJSON, ErrDuplicate, ErrFields, ErrValue, ErrSpelling, ErrResultKeyUnusable, ErrRequest, ErrCount} {
		if errors.Is(gotErr, sentinel) != errors.Is(wantErr, sentinel) {
			t.Errorf("%s: ParseCreate answers %v, the decoder's reading %v", name, gotErr, wantErr)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: ParseCreate reads %+v, the decoder's reading %+v", name, got, want)
	}
}

// Every create the test vectors hold, every body they refuse or that must
// not open, and many bodies made from a create by changing it in one place,
// are answered as the decoder's reading answered them.
func TestParseCreateAnswersAsTheDecodersReadingDid(t *testing.T) {
	var file sealingFile
	loadVector(t, "sealing.json", &file)
	for _, c := range file.Cases {
		sameReading(t, c.Name, []byte(c.CreateBodyJSON))
		for _, b := range c.BodiesThatMustNotOpen {
			sameReading(t, c.Name+"/"+b.Variant, []byte(b.BodyJSON))
		}
	}
	for _, r := range file.BodiesThatAreRefused {
		sameReading(t, "refused/"+r.Variant, []byte(r.BodyJSON))
	}

	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 3)
	requests := [][]byte{[]byte("request zero"), []byte("request one"), []byte("request two")}
	managed := string(sealedBody(t, h, sealingKey, nil, requests))
	pooled := h
	pooled.Pool = &PoolTerms{MaxPrice: "150%", FinishWithin: "2d", OnDeadline: DefaultOnDeadline, MinPrivacy: DefaultMinPrivacy}
	pool := string(sealedBody(t, pooled, sealingKey, []byte(`{"finish_within":"2d","max_price":"150%"}`), requests))

	at := func(body, after string) int { return strings.Index(body, after) + len(after) }
	insert := func(body, after, text string) string {
		i := at(body, after)
		return body[:i] + text + body[i:]
	}
	// elements is the requests list of body, element by element.
	elements := func(body string) []string {
		list := body[at(body, `"requests":[`) : len(body)-2]
		return strings.Split(list, ",")
	}
	withElements := func(body string, list []string) string {
		return body[:at(body, `"requests":[`)] + strings.Join(list, ",") + "]}"
	}
	// last adds a member at the end of the object body is.
	last := func(body, member string) string { return body[:len(body)-1] + "," + member + "}" }
	escapedE := "\\" + "u0065"
	others := []string{"0", "-1.5e3", "true", "null", `{}`, `[]`, `{"a":1}`, `{"a":1,"a":2}`, `[{"b":[],"b":0}]`, `"AAAA"`, `"*"`, `"` + strings.Repeat("A", 24) + `"`, `"\u0041AAA"`}

	for name, base := range map[string]string{"managed": managed, "pool": pool} {
		bodies := map[string]string{
			"as it is":                         base,
			"white space everywhere":           strings.NewReplacer(`{`, "{ ", `}`, " }\n", `,`, " ,\t", `:`, " : ", `[`, "[\r\n", `]`, " ]").Replace(base),
			"a name with an escape":            strings.Replace(base, `"endpoint"`, `"`+escapedE+`ndpoint"`, 1),
			"the endpoint twice by an escape":  strings.Replace(base, `{"endpoint":"/v1/chat/completions"`, `{"endpoint":"/v1/chat/completions","`+escapedE+`ndpoint":"x"`, 1),
			"a member before the endpoint":     strings.Replace(base, `{"endpoint"`, `{"x":1,"endpoint"`, 1),
			"a member at the end":              last(base, `"x":1`),
			"the pool member last":             last(base, `"pool":{"max_price":"1%","finish_within":"1d"}`),
			"the seal last":                    last(strings.Replace(base, `"seal":`, `"x":`, 1), `"seal":1`),
			"no requests":                      strings.Replace(base, `"requests":`, `"x":`, 1),
			"requests empty":                   withElements(base, nil),
			"requests an object":               base[:at(base, `"requests":`)] + `{"a":[0,0]}}`,
			"requests a string":                base[:at(base, `"requests":`)] + `"AAAA"}`,
			"a duplicate deep in the requests": withElements(base, append(elements(base), `[[{"a":0,"b":{"c":1,"c":2}}]]`)),
			"a duplicate in the seal block":    strings.Replace(base, `"count":3}`, `"count":3,"count":3}`, 1),
			"a duplicate in the pool":          strings.Replace(base, `"pool":{`, `"pool":{"x":1,"x":2,`, 1),
			"a top-level array":                "[" + base + "]",
			"two values":                       base + " {}",
			"a trailing comma":                 base[:len(base)-2] + ",]}",
			"nothing":                          "",
			"a count of 4":                     strings.Replace(base, `"count":3}`, `"count":4}`, 1),
			"a count of 2":                     strings.Replace(base, `"count":3}`, `"count":2}`, 1),
			"a request with an escape":         insert(base, `"requests":["`, "\\"+"u0041"),
			"deep arrays in the requests":      withElements(base, append(elements(base), strings.Repeat("[", 9999)+strings.Repeat("]", 9999))),
			"too deep arrays in the requests":  withElements(base, append(elements(base), strings.Repeat("[", 10001)+strings.Repeat("]", 10001))),
			"a member after the pool's object": strings.Replace(base, `"finish_within":"2d"`, `"finish_within":"2d","on_deadline":"spot"`, 1),
			"an empty pool":                    strings.Replace(base, `{"finish_within":"2d","max_price":"150%"}`, `{}`, 1),
			"a byte order mark":                "\xef\xbb\xbf" + base,
			"a byte that is not UTF-8":         strings.Replace(base, `"model":"vendor/model-1"`, "\"model\":\"vendor/model-\xff\"", 1),
		}
		for i := range 3 {
			for _, other := range others {
				list := elements(base)
				list[i] = other
				bodies[fmt.Sprintf("request %d as %s", i, other)] = withElements(base, list)
				bodies[fmt.Sprintf("%s after request %d", other, i)] = withElements(base, slices.Insert(slices.Clone(list), i+1, other))
			}
		}
		for bodyName, body := range bodies {
			sameReading(t, name+"/"+bodyName, []byte(body))
		}
	}

	// The pool object, changed in one place: names that are not the pool's,
	// first, last, between and many, alone or with the terms; terms
	// missing, with names that are not the pool's and without; terms of
	// other types, alone and with other faults; names spelled with escapes;
	// and a pool's fault beside a fault elsewhere in the body.
	terms := `{"finish_within":"2d","max_price":"150%"}`
	many := func(n int) string {
		names := make([]string, n)
		for k := range names {
			names[k] = `"n` + strconv.Itoa(k) + `":0`
		}
		return strings.Join(names, ",")
	}
	escapedAll := func(name string) string {
		var b strings.Builder
		for _, c := range name {
			fmt.Fprintf(&b, "\\u%04x", c)
		}
		return b.String()
	}
	pools := map[string]string{
		"a name not the pool's first":               `{"x":1,"finish_within":"2d","max_price":"150%"}`,
		"a name not the pool's last":                `{"finish_within":"2d","max_price":"150%","x":1}`,
		"a name not the pool's between":             `{"finish_within":"2d","x":1,"max_price":"150%"}`,
		"many names not the pool's":                 `{` + many(1000) + `}`,
		"many names not the pool's, then the terms": `{` + many(1000) + `,"finish_within":"2d","max_price":"150%"}`,
		"the terms, then many names not the pool's": `{"finish_within":"2d","max_price":"150%",` + many(1000) + `}`,
		"max_price missing":                         `{"finish_within":"2d"}`,
		"finish_within missing":                     `{"max_price":"150%"}`,
		"a term missing and a name not the pool's":  `{"max_price":"150%","x":1}`,
		"a name not the pool's and a term missing":  `{"x":1,"max_price":"150%"}`,
		"a number for a term":                       `{"finish_within":2,"max_price":"150%"}`,
		"null for a term":                           `{"finish_within":"2d","max_price":null}`,
		"an object for a term":                      `{"finish_within":{"a":1},"max_price":"150%"}`,
		"an array for a term":                       `{"finish_within":["2d"],"max_price":"150%"}`,
		"true for a term":                           `{"finish_within":"2d","max_price":true}`,
		"a wrong type, then a name not the pool's":  `{"finish_within":2,"max_price":"150%","x":1}`,
		"a name not the pool's, then a wrong type":  `{"x":1,"finish_within":2,"max_price":"150%"}`,
		"a wrong type and a term missing":           `{"finish_within":2}`,
		"all four terms":                            `{"finish_within":"2d","max_price":"150%","on_deadline":"spot","min_privacy":"confidential"}`,
		"all four terms in another order":           `{"min_privacy":"confidential","on_deadline":"spot","max_price":"150%","finish_within":"2d"}`,
		"an optional term of another type":          `{"finish_within":"2d","max_price":"150%","on_deadline":1}`,
		"a term too long":                           `{"finish_within":"` + strings.Repeat("d", 129) + `","max_price":"150%"}`,
		"a term at the limit":                       `{"finish_within":"` + strings.Repeat("d", 128) + `","max_price":"150%"}`,
		"an empty term":                             `{"finish_within":"","max_price":"150%"}`,
		"a term with an escape":                     `{"finish_within":"2` + "\\" + `u0064","max_price":"150%"}`,
		"a term with a control character":           `{"finish_within":"2` + "\\" + `n","max_price":"150%"}`,
		"a term's name with an escape":              `{"max` + "\\" + `u005fprice":"150%","finish_within":"2d"}`,
		"the longest name all escapes":              `{"` + escapedAll("finish_within") + `":"2d","max_price":"150%"}`,
		"a name all escapes, one byte longer":       `{"` + escapedAll("finish_within ") + `":"2d","max_price":"150%"}`,
		"a name not the pool's with an escape":      `{"` + "\\" + `u0078":1,"finish_within":"2d","max_price":"150%"}`,
		"a name one byte short of a term":           `{"max_pric":"150%","finish_within":"2d"}`,
		"a name one byte past a term":               `{"max_price ":"150%","finish_within":"2d"}`,
		"a term's name in capitals":                 `{"MAX_PRICE":"150%","finish_within":"2d"}`,
		"a long name not the pool's":                `{"` + strings.Repeat("a", 100) + `":1,"finish_within":"2d","max_price":"150%"}`,
		"a name that is a lone surrogate":           `{"` + "\\" + `ud800":1,"finish_within":"2d","max_price":"150%"}`,
		"a term given twice":                        `{"max_price":"1%","max_price":"2%","finish_within":"2d"}`,
		"a term given twice by an escape":           `{"max_price":"1%","max` + "\\" + `u005fprice":"2%","finish_within":"2d"}`,
		"white space in the pool":                   "{ \"finish_within\" :\t\"2d\" ,\n\"max_price\" : \"150%\" }",
		"a pool's name deeper down":                 `{"finish_within":"2d","max_price":"150%","x":{"max_price":"1%"}}`,
		"an array":                                  `[]`,
		"a string":                                  `"x"`,
		"a number":                                  `1`,
		"null":                                      `null`,
	}
	for poolName, object := range pools {
		sameReading(t, "pool object/"+poolName, []byte(strings.Replace(pool, terms, object, 1)))
	}
	elsewhere := map[string]func(string) string{
		"a name given twice in the requests": func(b string) string {
			return withElements(b, append(elements(b), `{"a":0,"a":1}`))
		},
		"a number for a request":     func(b string) string { return withElements(b, append(elements(b), "0")) },
		"a count of 4":               func(b string) string { return strings.Replace(b, `"count":3}`, `"count":4}`, 1) },
		"a seal block spelled apart": func(b string) string { return strings.Replace(b, `"count":3}`, `"count":3.0}`, 1) },
		"a model that is not a text": func(b string) string { return strings.Replace(b, `"model":"vendor/model-1"`, `"model":""`, 1) },
	}
	for faultName, fault := range elsewhere {
		for _, poolName := range []string{"a name not the pool's first", "many names not the pool's", "a number for a term", "finish_within missing"} {
			sameReading(t, "pool object/"+poolName+", and "+faultName, []byte(fault(strings.Replace(pool, terms, pools[poolName], 1))))
		}
	}

	// At the limit of requests and one past it, with requests of every kind
	// and with numbers.
	h1, sealingKey1, _ := testHeader(t, SuiteX25519, SuiteX25519, 1)
	one := string(sealedBody(t, h1, sealingKey1, nil, requests[:1]))
	list := func(n int, element string) string {
		body := strings.Replace(one, `"count":1}`, `"count":`+strconv.Itoa(n)+`}`, 1)
		return body[:at(body, `"requests":[`)] + strings.TrimSuffix(strings.Repeat(element+",", n), ",") + "]}"
	}
	for _, n := range []int{MaxRequests, MaxRequests + 1} {
		for _, element := range []string{`"` + strings.Repeat("A", 24) + `"`, "0", `"*"`} {
			sameReading(t, fmt.Sprintf("%d requests of %s", n, element), []byte(list(n, element)))
		}
		long := list(n, `"`+strings.Repeat("A", 24)+`"`)
		sameReading(t, fmt.Sprintf("%d requests, the last a number", n), []byte(long[:len(long)-len(`"`+strings.Repeat("A", 24)+`"]}`)]+"0]}"))
	}
}

// The names that a JSON document can spell in more than one way: escapes of
// plain characters, the solidus, control characters, characters beyond
// U+FFFF as pairs of surrogates, and surrogates that are not in a pair,
// which encoding/json reads as the replacement character.
var spelledNames = []string{
	``, `a`, `b`, `\u0061`, `\u0062`, `A`, `\u0041`, `/`, `\/`, `\\`, `\u005c`, `\"`, `\u0022`, `\b`,
	`\u0008`, `\f`, `\n`, `\u000a`, `\u000A`, `\r`, `\t`, `\u0009`, `\u0000`, `é`, `\u00e9`, `\u00E9`,
	`😀`, `\ud83d\ude00`, `\uD83D\uDE00`, `\ud83d`, `\ude00`, `\ude00\ud83d`, `\ud83d\ud83d`,
	`\ud83d\u0061`, `\ud83da`, `\ufffd`, `\uFFFD`, `�`, `\ud800`, `\udbff\udfff`, `\udc00\udc00`,
	`a\u0061`, `aa`, `\u2028`, ` `, `model`, `mod\u0065l`,
}

// appendUnquoted gives every name the text that encoding/json gives it.
func TestNamesAreReadAsTheDecoderReadsThem(t *testing.T) {
	check := func(content string) {
		t.Helper()
		var want string
		if err := json.Unmarshal([]byte(`"`+content+`"`), &want); err != nil {
			t.Fatalf("%q: %v", content, err)
		}
		if got := string(appendUnquoted(nil, []byte(content))); got != want {
			t.Errorf("%q reads as %q, want %q", content, got, want)
		}
	}
	for _, a := range spelledNames {
		check(a)
		for _, b := range spelledNames {
			check(a + b)
		}
	}
}

// checkNoDuplicates finds a member given twice where the decoder's reading
// found one, and only there: in documents made of the names above, at every
// depth, in objects and in arrays.
func TestTheDuplicateCheckFindsWhatTheDecodersReadingFound(t *testing.T) {
	for _, a := range spelledNames {
		for _, b := range spelledNames {
			for _, doc := range []string{
				`{"` + a + `":1,"` + b + `":2}`,
				`[0,{"x":[],"` + a + `":{"` + b + `":0},"` + b + `":[{"` + a + `":1}]}]`,
				`{"x":{"` + a + `":[],"y":[[{"z":0}]],"` + b + `":"` + a + `"}}`,
			} {
				if got, want := checkNoDuplicates([]byte(doc)), noDuplicatesWithTheDecoder([]byte(doc)); got != want {
					t.Errorf("%s: %v, the decoder's reading %v", doc, got, want)
				}
			}
		}
	}

	// Objects up to and past smallObject names, with a name repeated at each
	// place, spelled with an escape: compared with each name before it, or
	// looked up among them.
	for _, k := range []int{smallObject, smallObject + 1, 31, 32, 33, 64, 65, 100} {
		names := make([]string, k)
		for i := range names {
			names[i] = "n" + strconv.Itoa(i)
		}
		object := func(names []string) []byte {
			members := make([]string, len(names))
			for i, name := range names {
				members[i] = `"` + name + `":` + strconv.Itoa(i)
			}
			return []byte(`{"x":[0,{` + strings.Join(members, ",") + `}]}`)
		}
		if got := checkNoDuplicates(object(names)); got != nil {
			t.Errorf("%d names, none repeated: %v", k, got)
		}
		for at := 0; at <= k; at++ {
			for _, j := range []int{0, k / 2, k - 1} {
				repeated := slices.Insert(slices.Clone(names), at, "\\"+"u006e"+names[j][1:])
				doc := object(repeated)
				if got, want := checkNoDuplicates(doc), noDuplicatesWithTheDecoder(doc); got != want || got == nil {
					t.Errorf("%d names, name %d repeated at %d: %v, the decoder's reading %v", k, j, at, got, want)
				}
			}
		}
	}

	// Documents made at random, with a fixed seed, some with objects of more
	// than smallObject names.
	r := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- fixed test inputs, not a secret.
	var value func(depth int) string
	value = func(depth int) string {
		switch k := r.IntN(8); {
		case depth > 4 || k < 3:
			return []string{"0", "-1.5", "true", "null", `"x"`, `"\u0061"`}[r.IntN(6)]
		case k < 5:
			n := r.IntN(4)
			list := make([]string, n)
			for i := range list {
				list[i] = value(depth + 1)
			}
			return "[" + strings.Join(list, " , ") + "]"
		default:
			n := r.IntN(6)
			if r.IntN(10) == 0 {
				n = 17 + r.IntN(20)
			}
			members := make([]string, n)
			for i := range members {
				members[i] = `"` + spelledNames[r.IntN(len(spelledNames))] + `":` + value(depth+1)
			}
			return "{" + strings.Join(members, ",") + "}"
		}
	}
	found := 0
	for range 20000 {
		doc := []byte(value(0))
		got, want := checkNoDuplicates(doc), noDuplicatesWithTheDecoder(doc)
		if got != want {
			t.Fatalf("%s: %v, the decoder's reading %v", doc, got, want)
		}
		if got != nil {
			found++
		}
	}
	if found < 1000 || found > 19000 {
		t.Fatalf("%d of the documents give a member twice: the documents do not test both answers", found)
	}
}
