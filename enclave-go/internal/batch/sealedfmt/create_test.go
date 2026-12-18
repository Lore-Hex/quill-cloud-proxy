package sealedfmt

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// unknownSuite names a suite the gateway does not offer.
const unknownSuite = "x448-hkdf-sha512-aes-256-gcm"

// The create, the header and the result key, beyond the vectors: a round
// trip through the client's sealing and the gateway's opening, what a create
// may and may not be, and that nothing of a create is in an error.

// testHeader is a managed header for a fresh sealing key and result key of
// the given suites.
func testHeader(t *testing.T, sealing, result string, count int64) (Header, hpke.PrivateKey, hpke.PrivateKey) {
	t.Helper()
	sealingSuite, _ := suiteNamed(sealing)
	resultSuite, _ := suiteNamed(result)
	sealingKey := must[hpke.PrivateKey](t)(sealingSuite.kem.GenerateKey())
	resultKey := must[hpke.PrivateKey](t)(resultSuite.kem.GenerateKey())
	h := Header{
		Suite:       sealing,
		KeyID:       testKeyID(t, sealing, sealingKey.PublicKey().Bytes()),
		Endpoint:    "/v1/chat/completions",
		Model:       "vendor/model-1",
		Count:       count,
		Owner:       strings.Repeat("ab", 32),
		ResultSuite: result,
		ResultKey:   resultKey.PublicKey().Bytes(),
	}
	copy(h.SealID[:], "0123456789abcdef")
	return h, sealingKey, resultKey
}

// sealedBody seals requests under h and returns the create's body.
func sealedBody(t *testing.T, h Header, sealingKey hpke.PrivateKey, pool []byte, requests [][]byte) []byte {
	t.Helper()
	enc, ciphertexts := must2(t)(SealCreate(h, sealingKey.PublicKey().Bytes(), requests))
	block := SealBlock{Suite: h.Suite, KeyID: h.KeyID, Enc: enc, SealID: h.SealID, ResultSuite: h.ResultSuite,
		ResultKey: h.ResultKey, Count: h.Count}
	return must[[]byte](t)(EncodeCreate(h.Endpoint, h.Model, block, pool, ciphertexts))
}

func must2(t *testing.T) func([]byte, [][]byte, error) ([]byte, [][]byte) {
	return func(a []byte, b [][]byte, err error) ([]byte, [][]byte) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return a, b
	}
}

// gatewayOpens reads and opens a create as the gateway does, for the caller
// whose key hash is owner.
func gatewayOpens(t *testing.T, body []byte, owner string, key hpke.PrivateKey) ([][]byte, error) {
	t.Helper()
	c, err := ParseCreate(body)
	if err != nil {
		return nil, err
	}
	h, err := c.Header(owner)
	if err != nil {
		return nil, err
	}
	header := must[[]byte](t)(h.Encode())
	recipient, err := NewCreateRecipient(c.Seal.Suite, key, c.Seal.Enc, header)
	if err != nil {
		return nil, &RequestError{Index: 0}
	}
	return OpenRequests(recipient, c.Requests)
}

func TestACreateSealedByTheClientOpensAtTheGateway(t *testing.T) {
	for _, suites := range [][2]string{{SuiteX25519, SuiteX25519}, {SuiteXWing, SuiteXWing}, {SuiteXWing, SuiteX25519}, {SuiteX25519, SuiteXWing}} {
		h, sealingKey, _ := testHeader(t, suites[0], suites[1], 3)
		requests := [][]byte{[]byte(`{"custom_id":"a","body":{}}`), []byte(`{"custom_id":"b","body":{}}`), []byte(`{"custom_id":"c","body":{}}`)}
		body := sealedBody(t, h, sealingKey, nil, requests)
		opened, err := gatewayOpens(t, body, h.Owner, sealingKey)
		if err != nil {
			t.Fatalf("%v: %v", suites, err)
		}
		for i := range requests {
			mustEqual(t, "opened", opened[i], requests[i])
		}
		// Another owner builds another header, and nothing opens.
		_, err = gatewayOpens(t, body, strings.Repeat("cd", 32), sealingKey)
		var requestErr *RequestError
		if !errors.As(err, &requestErr) || requestErr.Index != 0 {
			t.Errorf("%v: another owner: %v", suites, err)
		}
		// The same requests sealed again are another batch.
		again := sealedBody(t, h, sealingKey, nil, requests)
		first, second := must[Create](t)(ParseCreate(body)), must[Create](t)(ParseCreate(again))
		header := must[[]byte](t)(h.Encode())
		if must[string](t)(BatchID(header, first.Seal.Enc)) == must[string](t)(BatchID(header, second.Seal.Enc)) {
			t.Errorf("%v: two sealings are one batch", suites)
		}
	}
}

func TestOpenRequestsCountsTheMessages(t *testing.T) {
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 4)
	requests := [][]byte{[]byte("request zero, long enough"), []byte("request one"), []byte("request two"), []byte("request three")}
	enc, ciphertexts := must2(t)(SealCreate(h, sealingKey.PublicKey().Bytes(), requests))
	header := must[[]byte](t)(h.Encode())
	open := func(order []int) error {
		recipient := must[*hpke.Recipient](t)(NewCreateRecipient(h.Suite, sealingKey, enc, header))
		set := make([][]byte, 0, len(order))
		for _, i := range order {
			set = append(set, ciphertexts[i])
		}
		opened, err := OpenRequests(recipient, set)
		if err == nil && len(opened) != len(order) {
			t.Fatalf("%d opened of %d", len(opened), len(order))
		}
		return err
	}
	if err := open([]int{0, 1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		order []int
		index int
	}{
		{[]int{0, 2, 3}, 1},
		{[]int{0, 0, 1, 2}, 1},
		{[]int{1, 0, 2, 3}, 0},
		{[]int{0, 1, 3, 2}, 2},
	} {
		var requestErr *RequestError
		if err := open(c.order); !errors.As(err, &requestErr) || requestErr.Index != c.index {
			t.Errorf("%v: %v, want index %d", c.order, err, c.index)
		}
	}
	if _, err := OpenRequests(nil, ciphertexts); !errors.Is(err, ErrRequest) {
		t.Errorf("no opener: %v", err)
	}
	if _, err := OpenRequests(must[*hpke.Recipient](t)(NewCreateRecipient(h.Suite, sealingKey, enc, header)), nil); !errors.Is(err, ErrRequest) {
		t.Errorf("no requests: %v", err)
	}
}

// clearingOpener opens three messages and refuses the fourth, and keeps
// what it gave out, to see that OpenRequests clears it on a refusal.
type clearingOpener struct{ given [][]byte }

func (o *clearingOpener) Open(_, ciphertext []byte) ([]byte, error) {
	if len(o.given) == 3 {
		return nil, errors.New("the opener's own words")
	}
	plaintext := bytes.Clone(ciphertext)
	o.given = append(o.given, plaintext)
	return plaintext, nil
}

func TestOpenRequestsClearsWhatItOpenedWhenOneDoesNotOpen(t *testing.T) {
	opener := &clearingOpener{}
	_, err := OpenRequests(opener, [][]byte{[]byte("first plaintext"), []byte("second plaintext"), []byte("third plaintext"), []byte("fourth")})
	var requestErr *RequestError
	if !errors.As(err, &requestErr) || requestErr.Index != 3 || !errors.Is(err, ErrOpen) || requestErr.Opener == nil {
		t.Fatalf("%v", err)
	}
	if requestErr.Opener.Error() != "the opener's own words" || strings.Contains(err.Error(), "own words") {
		t.Errorf("the opener's error is %v, and the refusal says %q", requestErr.Opener, err.Error())
	}
	for i, given := range opener.given {
		if !bytes.Equal(given, make([]byte, len(given))) {
			t.Errorf("opened request %d is still there: %q", i, given)
		}
	}
	if strings.Contains(err.Error(), "plaintext") || strings.Contains(err.Error(), "3") {
		t.Errorf("the error says %q", err.Error())
	}
}

func TestCheckResultKey(t *testing.T) {
	x25519 := must[hpke.PrivateKey](t)(hpke.DHKEM(ecdh.X25519()).GenerateKey()).PublicKey().Bytes()
	xwing := must[hpke.PrivateKey](t)(hpke.MLKEM768X25519().GenerateKey()).PublicKey().Bytes()
	orderEight := unhex(t, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
	unreduced := append([]byte{0x01, 0xfd}, xwing[2:]...)
	for _, c := range []struct {
		name   string
		suite  string
		key    []byte
		usable bool
	}{
		{"an X25519 key", SuiteX25519, x25519, true},
		{"an X-Wing key", SuiteXWing, xwing, true},
		{"the all-zero X25519 key", SuiteX25519, make([]byte, 32), false},
		{"an X25519 key of order eight", SuiteX25519, orderEight, false},
		{"an X-Wing key whose ML-KEM part is not reduced", SuiteXWing, unreduced, false},
		{"an X-Wing key whose X25519 half is zero", SuiteXWing, append(bytes.Clone(xwing[:1184]), make([]byte, 32)...), false},
		{"an X-Wing key whose X25519 half is of order eight", SuiteXWing, append(bytes.Clone(xwing[:1184]), orderEight...), false},
		{"an X25519 key under the X-Wing suite", SuiteXWing, x25519, false},
		{"an X-Wing key under the X25519 suite", SuiteX25519, xwing, false},
		{"an unknown suite", unknownSuite, x25519, false},
	} {
		err := CheckResultKey(c.suite, c.key)
		if c.usable != (err == nil) || (err != nil && !errors.Is(err, ErrResultKeyUnusable)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestParseCreateReadsTheCreateStrictly(t *testing.T) {
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 2)
	requests := [][]byte{[]byte("request zero"), []byte("request one")}
	body := sealedBody(t, h, sealingKey, nil, requests)
	text := string(body)
	pool := []byte(`{"finish_within":"2d","max_price":"150%"}`)
	poolHeader := h
	poolHeader.Pool = &PoolTerms{MaxPrice: "150%", FinishWithin: "2d", OnDeadline: DefaultOnDeadline, MinPrivacy: DefaultMinPrivacy}
	poolBody := sealedBody(t, poolHeader, sealingKey, pool, requests)
	if opened, err := gatewayOpens(t, poolBody, h.Owner, sealingKey); err != nil || len(opened) != 2 {
		t.Fatalf("a Pool create: %v", err)
	}
	if c := must[Create](t)(ParseCreate(poolBody)); !bytes.Equal(c.PoolObject, pool) || *c.Pool != *poolHeader.Pool {
		t.Errorf("the Pool create reads as %+v", c)
	}
	spaced := strings.NewReplacer(`{"endpoint":`, "{ \"endpoint\" :\n", `,"requests":[`, " ,\t\"requests\" : [ ", `"]}`, "\" ] }\r\n").Replace(text)
	if opened, err := gatewayOpens(t, []byte(spaced), h.Owner, sealingKey); err != nil || len(opened) != 2 {
		t.Errorf("white space between the create's tokens: %v", err)
	}
	escaped := strings.Replace(text, `"model":"vendor/model-1"`, `"model":"vendor`+"\\"+`/model-1"`, 1)
	if opened, err := gatewayOpens(t, []byte(escaped), h.Owner, sealingKey); err != nil || len(opened) != 2 {
		t.Errorf("the model as a JSON string with an escape is the model as decoded: %v", err)
	}
	for _, c := range []struct {
		name string
		body string
		want error
	}{
		{"a byte order mark", "\xef\xbb\xbf" + text, ErrNotJSON},
		{"a byte that is not UTF-8", strings.Replace(text, `"model":"vendor/model-1"`, "\"model\":\"vendor/model-\xff\"", 1), ErrNotJSON},
		{"two values", text + " {}", ErrNotJSON},
		{"an array", "[" + text + "]", ErrFields},
		{"no seal block", strings.Replace(text, `"seal":`, `"sealed":`, 1), ErrFields},
		{"a pool after the requests", text[:len(text)-1] + `,"pool":{"max_price":"1%","finish_within":"1d"}}`, ErrFields},
		{"requests that are not a list", strings.Split(text, `"requests":`)[0] + `"requests":{"a":1}}`, ErrFields},
		{"a member after the model", strings.Replace(text, `"model":"vendor/model-1"`, `"model":"vendor/model-1","x":"y"`, 1), ErrFields},
		{"a model that is a number", strings.Replace(text, `"model":"vendor/model-1"`, `"model":1`, 1), ErrValue},
		{"an empty model", strings.Replace(text, `"model":"vendor/model-1"`, `"model":""`, 1), ErrValue},
		{"a model with a quotation mark", strings.Replace(text, `"model":"vendor/model-1"`, `"model":"vendor`+"\\"+`"model"`, 1), ErrValue},
		{"a request that is too short", strings.Replace(text, `,"requests":["`, `,"requests":["AAAA","`, 1), ErrRequest},
		{"a request that is not base64", strings.Replace(text, `,"requests":["`, `,"requests":["*`, 1), ErrRequest},
		{"a pool with a number", strings.Replace(string(poolBody), `"max_price":"150%"`, `"max_price":150`, 1), ErrValue},
		{"a pool with a member twice", strings.Replace(string(poolBody), `"max_price":"150%"`, `"max_price":"150%","max_price":"150%"`, 1), ErrDuplicate},
		{"a member twice in a request", strings.Replace(text, `,"requests":["`, `,"requests":[{"a":1,"a":2},"`, 1), ErrDuplicate},
	} {
		_, err := ParseCreate([]byte(c.body))
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := ParseCreate(make([]byte, MaxCreateBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a create over its limit: %v", err)
	}
}

func TestCreateBodyLimitIs10MiB(t *testing.T) {
	const wantLimit = 10 * 1024 * 1024
	if MaxCreateBytes != wantLimit {
		t.Fatalf("MaxCreateBytes = %d, want %d", MaxCreateBytes, wantLimit)
	}

	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 1)
	small := sealedBody(t, h, sealingKey, nil, [][]byte{[]byte("one request")})

	// Exact limit and one byte over via legal JSON whitespace in ParseCreate.
	t.Run("ParseCreate_whitespace_boundary", func(t *testing.T) {
		padded := make([]byte, wantLimit+1)
		copy(padded, small[:len(small)-1])
		for i := len(small) - 1; i < wantLimit-1; i++ {
			padded[i] = ' '
		}
		padded[wantLimit-1] = '}'
		if c, err := ParseCreate(padded[:wantLimit]); err != nil || len(c.Requests) != 1 {
			t.Fatalf("ParseCreate at exact 10 MiB limit: err=%v count=%d", err, len(c.Requests))
		}
		padded[wantLimit-1] = ' '
		padded[wantLimit] = '}'
		if _, err := ParseCreate(padded); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("ParseCreate at 10 MiB + 1: %v, want %v", err, ErrTooLarge)
		}
	})

	// Exact limit and one byte over in EncodeCreate (including "]}" framing)
	// using a field-length variant on model to hit the exact byte boundary.
	t.Run("EncodeCreate_boundary", func(t *testing.T) {
		parsed := must[Create](t)(ParseCreate(small))
		blockBytes := must[[]byte](t)(parsed.Seal.Encode())
		overhead := len(`{"endpoint":"`) + len(h.Endpoint) +
			len(`","model":"`) + len(h.Model) +
			len(`","seal":`) + len(blockBytes) +
			len(`,"requests":["`) + len(`"]}`)
		rem := wantLimit - overhead
		b64Len := (rem / 4) * 4
		modelPad := rem - b64Len
		exactModel := h.Model + strings.Repeat("a", modelPad)
		ct := make([]byte, (b64Len/4)*3)

		t.Run("exact_fit", func(t *testing.T) {
			exactBody, err := EncodeCreate(h.Endpoint, exactModel, parsed.Seal, nil, [][]byte{ct})
			if err != nil {
				t.Fatalf("EncodeCreate at exact 10 MiB limit: %v", err)
			}
			if len(exactBody) != wantLimit {
				t.Fatalf("encoded exact body length = %d, want %d", len(exactBody), wantLimit)
			}
			if c, err := ParseCreate(exactBody); err != nil || len(c.Requests) != 1 || len(c.Requests[0]) != len(ct) {
				t.Fatalf("ParseCreate on encoded exact 10 MiB body: err=%v count=%d", err, len(c.Requests))
			}
		})

		if _, err := EncodeCreate(h.Endpoint, exactModel+"a", parsed.Seal, nil, [][]byte{ct}); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("EncodeCreate at 10 MiB + 1: %v, want %v", err, ErrTooLarge)
		}
	})
}

func TestParseCreateTakesAtMost50000Requests(t *testing.T) {
	element := `"` + strings.Repeat("A", 24) + `"`
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 1)
	one := string(sealedBody(t, h, sealingKey, nil, [][]byte{[]byte("one request")}))
	build := func(n int) []byte {
		body := strings.Replace(one, `"count":1}`, `"count":`+strconv.Itoa(n)+`}`, 1)
		at := strings.Index(body, `,"requests":[`) + len(`,"requests":[`)
		return []byte(body[:at] + strings.TrimSuffix(strings.Repeat(element+",", n), ",") + "]}")
	}
	if c, err := ParseCreate(build(MaxRequests)); err != nil || len(c.Requests) != MaxRequests {
		t.Fatalf("50,000 requests: %v", err)
	}
	if _, err := ParseCreate(build(MaxRequests + 1)); !errors.Is(err, ErrRequest) {
		t.Errorf("50,001 requests: %v", err)
	}
}

func TestHeaderIsBuiltOnlyForValuesOfItsForms(t *testing.T) {
	h, _, _ := testHeader(t, SuiteX25519, SuiteX25519, 2)
	header := must[[]byte](t)(h.Encode())
	if back := must[Header](t)(ParseHeader(header)); back.Model != h.Model || back.Count != h.Count {
		t.Fatalf("the header reads as %+v", back)
	}
	for name, change := range map[string]func(*Header){
		"a key id in upper case": func(h *Header) { h.KeyID = strings.ToUpper(h.KeyID) },
		"a count of 0":           func(h *Header) { h.Count = 0 },
		"a count of 50,001":      func(h *Header) { h.Count = MaxRequests + 1 },
		"an owner of 63 digits":  func(h *Header) { h.Owner = h.Owner[1:] },
		"an endpoint with a tab": func(h *Header) { h.Endpoint = "/v1/\tchat" },
		"a result key too short": func(h *Header) { h.ResultKey = h.ResultKey[1:] },
		"an unknown result suite": func(h *Header) {
			h.ResultSuite = "x448-hkdf-sha512-aes-256-gcm"
		},
		"an empty Pool term": func(h *Header) {
			h.Pool = &PoolTerms{MaxPrice: "1%", FinishWithin: "", OnDeadline: "spot", MinPrivacy: "open"}
		},
	} {
		changed := h
		change(&changed)
		if _, err := changed.Encode(); !errors.Is(err, ErrValue) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, raw := range map[string][]byte{
		"a byte after the header": append(bytes.Clone(header), 0),
		"another label":           append([]byte("trustedrouter-sealed-v1/batch-headex"), header[len(labelHeader):]...),
		"a header cut short":      header[:len(header)-1],
		"no pool block field":     header[:len(header)-4],
		"version 2": func() []byte {
			changed := bytes.Clone(header)
			changed[len(labelHeader)+1+4+7] = 2
			return changed
		}(),
		"over its limit": make([]byte, MaxHeaderBytes+1),
	} {
		if _, err := ParseHeader(raw); err == nil {
			t.Errorf("%s: the header reads", name)
		}
	}
	// A pool block of another label inside the header.
	pooled := h
	pooled.Pool = &PoolTerms{MaxPrice: "1%", FinishWithin: "1d", OnDeadline: "spot", MinPrivacy: "open"}
	raw := must[[]byte](t)(pooled.Encode())
	at := bytes.Index(raw, []byte(labelHeaderPool))
	raw[at+len(labelHeaderPool)-1] = 'X'
	if _, err := ParseHeader(raw); !errors.Is(err, ErrSpelling) {
		t.Errorf("a pool block of another label: %v", err)
	}
}

func TestBatchFromReadHeaders(t *testing.T) {
	h, sealingKey, _ := testHeader(t, SuiteXWing, SuiteXWing, 1)
	enc, _ := must2(t)(SealCreate(h, sealingKey.PublicKey().Bytes(), [][]byte{[]byte("one request")}))
	b := must[Batch](t)(NewBatch(must[[]byte](t)(h.Encode()), enc))
	header, encText := b.ReadHeaders()
	if len(header)+len(encText) > MaxReadHeadersBytes {
		t.Fatalf("an X-Wing batch's two headers are %d bytes", len(header)+len(encText))
	}
	if again := must[Batch](t)(BatchFromReadHeaders(header, encText)); again.ID != b.ID {
		t.Errorf("the two headers give %s, want %s", again.ID, b.ID)
	}
	for name, c := range map[string][2]string{
		"base64 without its padding": {strings.TrimRight(header, "="), encText},
		"base64 with a line break":   {header[:4] + "\n" + header[4:], encText},
		"an enc of the other suite":  {header, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		"over 8 KiB together":        {header, encText + strings.Repeat("A", MaxReadHeadersBytes)},
	} {
		if _, err := BatchFromReadHeaders(c[0], c[1]); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// Nothing of a create is in an error: every way a create is refused says
// a fixed text.
func TestNoErrorHoldsAnythingOfTheCreate(t *testing.T) {
	marker := "MARKER7f3a"
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 1)
	h.Model = marker
	body := string(sealedBody(t, h, sealingKey, nil, [][]byte{[]byte(marker + " request")}))
	for _, broken := range []string{
		strings.Replace(body, `"model":"`+marker, `"model":"`+marker+"\\"+`"`, 1),
		strings.Replace(body, `"endpoint":`, `"`+marker+`":`, 1),
		strings.Replace(body, `{"endpoint":`, `{"`+marker+`":1,"endpoint":`, 1),
		strings.Replace(body, `,"requests":["`, `,"requests":["`+marker, 1),
		body[:len(body)-2] + `,"` + marker + `"]}`,
	} {
		_, err := ParseCreate([]byte(broken))
		if err == nil {
			t.Fatal("a broken create was read")
		}
		if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), hex.EncodeToString([]byte(marker))) {
			t.Errorf("the error %q holds the marker", err)
		}
	}
}

// A create whose requests are a long list of numbers is refused at the first
// of them, with the answer it had, and what reading it allocates stays
// under twice the body's size: the decoder's reading kept every element
// before it looked at any, and allocated more than a hundred times it. The
// first request that is not a JSON string refuses the create, before room
// is made for the requests, as the first past the limit does. A body with an
// object that repeats a name after its first sixteen stays under it too: the
// repeat is found where it stands, as the decoder's reading found it, not
// after every name of the object is kept.
func TestParseCreateRefusesALongListOfNumbersWithoutKeepingIt(t *testing.T) {
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 2)
	body := string(sealedBody(t, h, sealingKey, nil, [][]byte{[]byte("request zero"), []byte("request one")}))
	i := strings.Index(body, `"requests":[`) + len(`"requests":[`)
	var sixteen strings.Builder
	for k := range 16 {
		sixteen.WriteString(`"n` + strconv.Itoa(k) + `":0,`)
	}
	for _, c := range []struct {
		name string
		body []byte
		want error
	}{
		{"a million numbers", []byte(body[:i] + strings.TrimSuffix(strings.Repeat("0,", 1_000_000), ",") + "]}"), ErrRequest},
		{"as many numbers as requests may be", []byte(body[:i] + strings.TrimSuffix(strings.Repeat("0,", MaxRequests), ",") + "]}"), ErrRequest},
		{"a name repeated after sixteen", []byte(`{"a":{` + sixteen.String() + strings.TrimSuffix(strings.Repeat(`"":0,`, 1_000_000), ",") + "}}"), ErrDuplicate},
	} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := ParseCreate(c.body)
		runtime.ReadMemStats(&after)
		if !errors.Is(err, c.want) {
			t.Fatalf("%s: ParseCreate: %v, want %v", c.name, err, c.want)
		}
		allocated := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s, a body of %d bytes: %d bytes allocated", c.name, len(c.body), allocated)
		if allocated > 2*uint64(len(c.body)) {
			t.Errorf("%s: reading a body of %d bytes allocated %d bytes, more than twice its size", c.name, len(c.body), allocated)
		}
	}
}

// A create whose pool object has 400,000 names, none of them the pool's, is
// refused at the first of them, before any name or value of the pool is
// kept: reading the pool allocates under twice its size, where the
// decoder's reading kept every name and value, and a map of them, before it
// looked at any name. The whole-document check for a name given twice comes
// first, and keeps the names of an object to find a repeat among them; the
// pool's reading adds under twice the body to what that check allocates.
func TestParseCreateRefusesAPoolOfManyNamesWithoutKeepingThem(t *testing.T) {
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 1)
	body := string(sealedBody(t, h, sealingKey, nil, [][]byte{[]byte("request zero")}))
	var object strings.Builder
	object.WriteString("{")
	for k := range 400_000 {
		if k > 0 {
			object.WriteString(",")
		}
		object.WriteString(`"n` + strconv.Itoa(k) + `":0`)
	}
	object.WriteString("}")
	pool := []byte(object.String())
	i := strings.Index(body, `"requests":[`)
	withPool := []byte(body[:i] + `"pool":` + string(pool) + "," + body[i:])

	allocated := func(name string, read func() error, want error) uint64 {
		t.Helper()
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := read()
		runtime.ReadMemStats(&after)
		if !errors.Is(err, want) {
			t.Fatalf("%s: %v, want %v", name, err, want)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	reading := allocated("the pool's reading", func() error {
		_, err := poolTermsOfCheckedCreate(pool)
		return err
	}, ErrFields)
	check := allocated("the check for a name given twice", func() error { return checkNoDuplicates(withPool) }, nil)
	whole := allocated("ParseCreate", func() error {
		_, err := ParseCreate(withPool)
		return err
	}, ErrFields)
	t.Logf("a pool of %d bytes in a body of %d: its reading allocated %d bytes; the check for a name given twice %d; ParseCreate %d",
		len(pool), len(withPool), reading, check, whole)
	if reading > 2*uint64(len(pool)) {
		t.Errorf("reading a pool of %d bytes allocated %d bytes, more than twice its size", len(pool), reading)
	}
	if whole > check+2*uint64(len(withPool)) {
		t.Errorf("ParseCreate allocated %d bytes, more than twice the body's %d bytes past the %d of the check for a name given twice", whole, len(withPool), check)
	}
}
