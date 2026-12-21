package trustedrouter

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

type batchExchangeRoundTripFunc func(*http.Request) (*http.Response, error)

func (f batchExchangeRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type batchExchangeTrackingBody struct {
	reader   io.Reader
	onRead   func()
	readErr  error
	closeErr error
	readN    int
	closed   bool
}

func (b *batchExchangeTrackingBody) Read(p []byte) (int, error) {
	if b.onRead != nil {
		b.onRead()
	}
	if b.reader == nil {
		if b.readErr != nil {
			return 0, b.readErr
		}
		return 0, io.EOF
	}
	n, err := b.reader.Read(p)
	b.readN += n
	if err == io.EOF && b.readErr != nil {
		return n, b.readErr
	}
	return n, err
}

func (b *batchExchangeTrackingBody) Close() error {
	b.closed = true
	return b.closeErr
}

type batchExchangeTestCookieJar struct {
	cookiesCalled    int
	setCookiesCalled int
}

func (j *batchExchangeTestCookieJar) SetCookies(*url.URL, []*http.Cookie) {
	j.setCookiesCalled++
}

func (j *batchExchangeTestCookieJar) Cookies(*url.URL) []*http.Cookie {
	j.cookiesCalled++
	return []*http.Cookie{{Name: "session", Value: "should-not-send"}}
}

func batchExchangeTestBootAuth() string {
	kidBytes := make([]byte, 32)
	for i := range kidBytes {
		kidBytes[i] = byte(i + 1)
	}
	// Ensure both '-' and '_' appear in the base64url encoding.
	kidBytes[0] = 0xfb
	kidBytes[1] = 0xff
	kidBytes[2] = 0xfe

	sigBytes := make([]byte, 64)
	for i := range sigBytes {
		sigBytes[i] = byte(255 - i)
	}
	sigBytes[0] = 0xfb
	sigBytes[1] = 0xff
	sigBytes[2] = 0xfe

	return "kid=" + base64.RawURLEncoding.EncodeToString(kidBytes) +
		",sig=" + base64.RawURLEncoding.EncodeToString(sigBytes)
}

func batchExchangeLiveContext(t *testing.T, checkFn func() error) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	if checkFn == nil {
		checkFn = func() error { return nil }
	}
	return sendcheck.With(ctx, checkFn), cancel
}

func batchExchangeTestClient(rt http.RoundTripper) *Client {
	return &Client{
		baseURLs:      []string{"https://router.example.test"},
		internalToken: "test-internal-token-value",
		httpc: &http.Client{
			Transport: rt,
		},
	}
}

func batchExchangeTestRequest(path string) loadrun.ClassificationRequest {
	return loadrun.ClassificationRequest{
		Method:   http.MethodPost,
		Path:     path,
		BootAuth: batchExchangeTestBootAuth(),
		Body:     `{"batch":"sample","count":1}`,
	}
}

func assertBatchExchangeDenied(t *testing.T, reply loadrun.ClassificationReply, err error) {
	t.Helper()
	if err != loadrun.ErrDenied {
		t.Fatalf("got error %v, want loadrun.ErrDenied", err)
	}
	if reply.Status != 0 || reply.Body != "" || reply.Proofs != nil {
		t.Fatalf("expected zero reply on denial, got %+v", reply)
	}
}

func TestBatchExchangeMatchesInterface(t *testing.T) {
	var c *Client
	var fn loadrun.ClassificationExchange = c.BatchExchange
	if fn == nil {
		t.Fatal("expected non-nil ClassificationExchange method value")
	}
}

func TestBatchExchangeSuccessClassificationAndDispatch(t *testing.T) {
	cases := []struct {
		name        string
		origin      string
		path        string
		proofHeader string
		reqBody     string
		respBody    string
		proofValue  string
		extraHeader http.Header
		te          []string
	}{
		{
			name:        "classification exact fields",
			origin:      "https://router.example.test",
			path:        batchExchangeClassificationPath,
			proofHeader: loadrun.ClassificationProofHeader,
			reqBody:     `{"batch":"cls-1"}`,
			respBody:    "  {\"decision\":\"allow\"} \n",
			proofValue:  "sig-proof-classification-v1",
		},
		{
			name:        "dispatch exact fields with port",
			origin:      "https://router.example.test:8443",
			path:        batchExchangeDispatchPath,
			proofHeader: batchExchangeDispatchProofHeader,
			reqBody:     `{"batch":"dsp-1"}`,
			respBody:    `{"dispatched":true}`,
			proofValue:  "sig-proof-dispatch-v1",
		},
		{
			name:        "ipv6 origin and max boundary sizes",
			origin:      "https://[::1]:8443",
			path:        batchExchangeClassificationPath,
			proofHeader: loadrun.ClassificationProofHeader,
			reqBody:     strings.Repeat("a", batchExchangeMaxBodyBytes),
			respBody:    strings.Repeat("b", batchExchangeMaxBodyBytes),
			proofValue:  strings.Repeat("p", batchExchangeMaxProofBytes),
			extraHeader: http.Header{"Content-Encoding": {"identity"}},
			te:          []string{"chunked"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jar := &batchExchangeTestCookieJar{}
			bodyTracker := &batchExchangeTrackingBody{reader: strings.NewReader(tc.respBody)}
			calls := 0
			var seenMethod, seenURL, seenBody, seenToken, seenBootAuth, seenCT, seenAE string
			var seenTokenVals, seenBootAuthVals, seenCookieVals []string
			var seenGetBodyNil bool
			var seenContentLength int64

			rt := batchExchangeRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				seenMethod = req.Method
				seenURL = req.URL.String()
				seenGetBodyNil = req.GetBody == nil
				seenContentLength = req.ContentLength
				seenToken = req.Header.Get(internalTokenHeader)
				seenTokenVals = append([]string(nil), req.Header.Values(internalTokenHeader)...)
				seenBootAuth = req.Header.Get(spendlease.BootAuthHeader)
				seenBootAuthVals = append([]string(nil), req.Header.Values(spendlease.BootAuthHeader)...)
				seenCT = req.Header.Get("Content-Type")
				seenAE = req.Header.Get("Accept-Encoding")
				seenCookieVals = append([]string(nil), req.Header.Values("Cookie")...)
				raw, err := io.ReadAll(req.Body)
				if err != nil {
					return nil, err
				}
				seenBody = string(raw)

				hdr := http.Header{
					tc.proofHeader: {tc.proofValue},
					"Set-Cookie":   {"ignored=1"},
				}
				for k, vs := range tc.extraHeader {
					hdr[k] = append([]string(nil), vs...)
				}
				return &http.Response{
					StatusCode:       http.StatusOK,
					Header:           hdr,
					Body:             bodyTracker,
					TransferEncoding: tc.te,
				}, nil
			})

			client := &Client{
				baseURLs:      []string{tc.origin, "https://fallback.example.test"},
				internalToken: "exact-service-token",
				httpc: &http.Client{
					Transport: rt,
					Jar:       jar,
					Timeout:   time.Millisecond,
				},
			}
			msg := loadrun.ClassificationRequest{
				Method:   http.MethodPost,
				Path:     tc.path,
				BootAuth: batchExchangeTestBootAuth(),
				Body:     tc.reqBody,
			}

			refusalCalled := false
			ctx, cancel := batchExchangeLiveContext(t, nil)
			defer cancel()
			ctx = sendcheck.OnRefusal(ctx, func(error) { refusalCalled = true })

			reply, err := client.BatchExchange(ctx, msg)
			if err != nil {
				t.Fatalf("BatchExchange failed: %v", err)
			}
			if calls != 1 {
				t.Fatalf("got %d round trips, want 1", calls)
			}
			if refusalCalled {
				t.Fatal("OnRefusal callback must not be triggered")
			}
			if !bodyTracker.closed {
				t.Fatal("response body was not closed")
			}
			if seenMethod != http.MethodPost {
				t.Fatalf("got method %q, want POST", seenMethod)
			}
			if seenURL != tc.origin+tc.path {
				t.Fatalf("got URL %q, want %q", seenURL, tc.origin+tc.path)
			}
			if !seenGetBodyNil {
				t.Fatal("expected req.GetBody to be nil")
			}
			if seenContentLength != int64(len(tc.reqBody)) {
				t.Fatalf("got ContentLength %d, want %d", seenContentLength, len(tc.reqBody))
			}
			if seenBody != tc.reqBody {
				t.Fatalf("request body mismatch: got %q, want %q", seenBody, tc.reqBody)
			}
			if seenToken != client.internalToken || len(seenTokenVals) != 1 {
				t.Fatalf("got internal token %q (%v), want single %q", seenToken, seenTokenVals, client.internalToken)
			}
			if seenBootAuth != msg.BootAuth || len(seenBootAuthVals) != 1 {
				t.Fatalf("got boot auth %q (%v), want single %q", seenBootAuth, seenBootAuthVals, msg.BootAuth)
			}
			if seenCT != "application/json" {
				t.Fatalf("got Content-Type %q, want application/json", seenCT)
			}
			if seenAE != "identity" {
				t.Fatalf("got Accept-Encoding %q, want identity", seenAE)
			}
			if len(seenCookieVals) != 0 || jar.cookiesCalled != 0 || jar.setCookiesCalled != 0 {
				t.Fatalf("cookies must not be used: cookies=%v get=%d set=%d", seenCookieVals, jar.cookiesCalled, jar.setCookiesCalled)
			}
			if reply.Status != http.StatusOK {
				t.Fatalf("got status %d, want 200", reply.Status)
			}
			if reply.Body != tc.respBody {
				t.Fatalf("got reply body %q, want %q", reply.Body, tc.respBody)
			}
			if len(reply.Proofs) != 1 || reply.Proofs[0] != tc.proofValue {
				t.Fatalf("got reply proofs %v, want [%q]", reply.Proofs, tc.proofValue)
			}
		})
	}
}

func TestBatchExchangeOneTryNoFailoverOrRetry(t *testing.T) {
	cases := []struct {
		name string
		rt   func() (*http.Response, error)
	}{
		{
			name: "transport error",
			rt: func() (*http.Response, error) {
				return nil, errors.New("dial failed")
			},
		},
		{
			name: "503 response",
			rt: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Header:     http.Header{loadrun.ClassificationProofHeader: {"proof"}},
					Body:       io.NopCloser(strings.NewReader(`{"retry":true}`)),
				}, nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seenHosts []string
			rt := batchExchangeRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				seenHosts = append(seenHosts, req.URL.Host)
				return tc.rt()
			})
			client := &Client{
				baseURLs:      []string{"https://primary.example.test", "https://fallback.example.test"},
				internalToken: "test-token",
				httpc:         &http.Client{Transport: rt},
			}
			ctx, cancel := batchExchangeLiveContext(t, nil)
			defer cancel()

			reply, err := client.BatchExchange(ctx, batchExchangeTestRequest(batchExchangeClassificationPath))
			assertBatchExchangeDenied(t, reply, err)
			if len(seenHosts) != 1 || seenHosts[0] != "primary.example.test" {
				t.Fatalf("expected single primary attempt, got %v", seenHosts)
			}
		})
	}
}

func TestBatchExchangeNoRedirects(t *testing.T) {
	statuses := []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	}

	for _, code := range statuses {
		t.Run(http.StatusText(code), func(t *testing.T) {
			calls := 0
			body := &batchExchangeTrackingBody{reader: strings.NewReader("redirect")}
			rt := batchExchangeRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return &http.Response{
					StatusCode: code,
					Header: http.Header{
						"Location":                        {"https://redirect.example.test/internal/gateway/batch-classification"},
						loadrun.ClassificationProofHeader: {"proof-value"},
					},
					Body: body,
				}, nil
			})
			client := &Client{
				baseURLs:      []string{"https://router.example.test"},
				internalToken: "test-token",
				httpc: &http.Client{
					Transport:     rt,
					CheckRedirect: func(*http.Request, []*http.Request) error { return nil },
				},
			}
			ctx, cancel := batchExchangeLiveContext(t, nil)
			defer cancel()

			reply, err := client.BatchExchange(ctx, batchExchangeTestRequest(batchExchangeClassificationPath))
			assertBatchExchangeDenied(t, reply, err)
			if calls != 1 {
				t.Fatalf("redirect status %d caused %d round trips, want 1", code, calls)
			}
			if !body.closed {
				t.Fatalf("redirect status %d left response body open", code)
			}
		})
	}
}

func TestBatchExchangeClientAndOriginRefusals(t *testing.T) {
	validRT := batchExchangeRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("RoundTrip must not be called on refused client/origin")
		return nil, nil
	})

	cases := []struct {
		name   string
		client *Client
	}{
		{
			name:   "nil client",
			client: nil,
		},
		{
			name: "configuration error",
			client: &Client{
				baseURLs:           []string{"https://router.example.test"},
				internalToken:      "test-token",
				configurationError: errors.New("bad config"),
				httpc:              &http.Client{Transport: validRT},
			},
		},
		{
			name: "nil httpc",
			client: &Client{
				baseURLs:      []string{"https://router.example.test"},
				internalToken: "test-token",
				httpc:         nil,
			},
		},
		{
			name: "nil transport",
			client: &Client{
				baseURLs:      []string{"https://router.example.test"},
				internalToken: "test-token",
				httpc:         &http.Client{Transport: nil},
			},
		},
		{
			name: "empty internal token",
			client: &Client{
				baseURLs:      []string{"https://router.example.test"},
				internalToken: "",
				httpc:         &http.Client{Transport: validRT},
			},
		},
		{
			name: "whitespace internal token",
			client: &Client{
				baseURLs:      []string{"https://router.example.test"},
				internalToken: "   ",
				httpc:         &http.Client{Transport: validRT},
			},
		},
		{
			name: "padded internal token",
			client: &Client{
				baseURLs:      []string{"https://router.example.test"},
				internalToken: " test-token ",
				httpc:         &http.Client{Transport: validRT},
			},
		},
		{
			name: "multiline internal token",
			client: &Client{
				baseURLs:      []string{"https://router.example.test"},
				internalToken: "test-token\r\nX-Extra: 1",
				httpc:         &http.Client{Transport: validRT},
			},
		},
		{
			name: "no baseURLs",
			client: &Client{
				baseURLs:      nil,
				internalToken: "test-token",
				httpc:         &http.Client{Transport: validRT},
			},
		},
	}

	invalidOrigins := []string{
		"",
		"http://router.example.test",
		"HTTPS://router.example.test",
		"https://user@router.example.test",
		"https://user:pass@router.example.test",
		"https://router.example.test/",
		"https://router.example.test/prefix",
		"https://router.example.test?a=1",
		"https://router.example.test?",
		"https://router.example.test#frag",
		"https://router.example.test#",
		"https://router.example.test:",
		"https://:443",
		"https://router.example.test:0",
		"https://router.example.test:70000",
		"https://router.example.test:0443",
		" https://router.example.test",
		"https://router.example.test ",
		"https://router.example.test%2fother",
	}
	for _, origin := range invalidOrigins {
		origin := origin
		cases = append(cases, struct {
			name   string
			client *Client
		}{
			name: "origin=" + origin,
			client: &Client{
				baseURLs:      []string{origin},
				internalToken: "test-token",
				httpc:         &http.Client{Transport: validRT},
			},
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := batchExchangeLiveContext(t, nil)
			defer cancel()
			reply, err := tc.client.BatchExchange(ctx, batchExchangeTestRequest(batchExchangeClassificationPath))
			assertBatchExchangeDenied(t, reply, err)
		})
	}
}

func TestBatchExchangeRequestRefusals(t *testing.T) {
	rt := batchExchangeRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("RoundTrip must not be called on invalid request")
		return nil, nil
	})
	client := batchExchangeTestClient(rt)
	validBoot := batchExchangeTestBootAuth()
	kidPart := validBoot[4:47]
	sigPart := validBoot[52:138]

	// Construct non-canonical trailing-bit variants for 32-byte kid and 64-byte sig.
	zeroKid := strings.Repeat("A", 43)
	zeroSig := strings.Repeat("A", 86)
	nonCanonicalKid := strings.Repeat("A", 42) + "B"
	nonCanonicalSig := strings.Repeat("A", 85) + "B"

	// Standard base64 characters '+' and '/' instead of '-' and '_'.
	stdKid := strings.ReplaceAll(strings.ReplaceAll(kidPart, "-", "+"), "_", "/")
	stdSig := strings.ReplaceAll(strings.ReplaceAll(sigPart, "-", "+"), "_", "/")

	cases := []struct {
		name string
		msg  loadrun.ClassificationRequest
	}{
		{
			name: "empty method",
			msg:  loadrun.ClassificationRequest{Method: "", Path: batchExchangeClassificationPath, BootAuth: validBoot, Body: "{}"},
		},
		{
			name: "get method",
			msg:  loadrun.ClassificationRequest{Method: http.MethodGet, Path: batchExchangeClassificationPath, BootAuth: validBoot, Body: "{}"},
		},
		{
			name: "lowercase method",
			msg:  loadrun.ClassificationRequest{Method: "post", Path: batchExchangeClassificationPath, BootAuth: validBoot, Body: "{}"},
		},
		{
			name: "empty path",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: "", BootAuth: validBoot, Body: "{}"},
		},
		{
			name: "unlisted path",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: "/internal/gateway/other", BootAuth: validBoot, Body: "{}"},
		},
		{
			name: "path trailing slash",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath + "/", BootAuth: validBoot, Body: "{}"},
		},
		{
			name: "path with query",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath + "?x=1", BootAuth: validBoot, Body: "{}"},
		},
		{
			name: "path with fragment",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeDispatchPath + "#frag", BootAuth: validBoot, Body: "{}"},
		},
		{
			name: "empty body",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: validBoot, Body: ""},
		},
		{
			name: "oversize body",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: validBoot, Body: strings.Repeat("x", batchExchangeMaxBodyBytes+1)},
		},
		{
			name: "empty boot auth",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: "", Body: "{}"},
		},
		{
			name: "swapped boot auth order",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: "sig=" + sigPart + ",kid=" + kidPart, Body: "{}"},
		},
		{
			name: "space in boot auth",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: "kid=" + kidPart + ", sig=" + sigPart, Body: "{}"},
		},
		{
			name: "padded boot auth",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: "kid=" + kidPart + "=,sig=" + sigPart + "==", Body: "{}"},
		},
		{
			name: "short kid",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: "kid=" + kidPart[:42] + ",sig=" + sigPart, Body: "{}"},
		},
		{
			name: "short sig",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: "kid=" + kidPart + ",sig=" + sigPart[:85], Body: "{}"},
		},
		{
			name: "standard base64 kid",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: "kid=" + stdKid + ",sig=" + sigPart, Body: "{}"},
		},
		{
			name: "standard base64 sig",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: "kid=" + kidPart + ",sig=" + stdSig, Body: "{}"},
		},
		{
			name: "non-canonical kid trailing bits",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: "kid=" + nonCanonicalKid + ",sig=" + zeroSig, Body: "{}"},
		},
		{
			name: "non-canonical sig trailing bits",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: "kid=" + zeroKid + ",sig=" + nonCanonicalSig, Body: "{}"},
		},
		{
			name: "duplicate boot auth",
			msg:  loadrun.ClassificationRequest{Method: http.MethodPost, Path: batchExchangeClassificationPath, BootAuth: validBoot + "," + validBoot, Body: "{}"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := batchExchangeLiveContext(t, nil)
			defer cancel()
			reply, err := client.BatchExchange(ctx, tc.msg)
			assertBatchExchangeDenied(t, reply, err)
		})
	}
}

func TestBatchExchangeContextAndSendCheckRefusals(t *testing.T) {
	noCallRT := batchExchangeRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("RoundTrip must not be called")
		return nil, nil
	})
	client := batchExchangeTestClient(noCallRT)
	msg := batchExchangeTestRequest(batchExchangeClassificationPath)

	t.Run("nil context", func(t *testing.T) {
		var nilCtx context.Context
		reply, err := client.BatchExchange(nilCtx, msg)
		assertBatchExchangeDenied(t, reply, err)
	})

	t.Run("missing deadline", func(t *testing.T) {
		ctx := sendcheck.With(context.Background(), func() error { return nil })
		reply, err := client.BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
	})

	t.Run("missing sendcheck", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		reply, err := client.BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
	})

	t.Run("accounting strips sendcheck", func(t *testing.T) {
		ctx, cancel := batchExchangeLiveContext(t, nil)
		defer cancel()
		ctx = sendcheck.Accounting(ctx)
		reply, err := client.BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
	})

	t.Run("nil sendcheck func", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ctx = sendcheck.With(ctx, nil)
		reply, err := client.BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
	})

	t.Run("cancelled before send", func(t *testing.T) {
		ctx, cancel := batchExchangeLiveContext(t, nil)
		cancel()
		reply, err := client.BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
	})

	t.Run("expired deadline before send", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		ctx = sendcheck.With(ctx, func() error { return nil })
		reply, err := client.BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
	})

	t.Run("revoked before send", func(t *testing.T) {
		ctx, cancel := batchExchangeLiveContext(t, func() error {
			return errors.New("revoked")
		})
		defer cancel()
		reply, err := client.BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
	})

	t.Run("auction grant context refused", func(t *testing.T) {
		ctx, cancel := batchExchangeLiveContext(t, nil)
		defer cancel()
		ctx, _, err := WithAuctionGrant(ctx, validTestAuctionGrant())
		if err != nil {
			t.Fatal(err)
		}
		reply, err := client.BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
	})
}

func TestBatchExchangeCancellationAndRevocationDuringExchange(t *testing.T) {
	msg := batchExchangeTestRequest(batchExchangeClassificationPath)

	t.Run("cancelled during round trip", func(t *testing.T) {
		body := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
		ctx, cancel := batchExchangeLiveContext(t, nil)
		defer cancel()

		rt := batchExchangeRoundTripFunc(func(*http.Request) (*http.Response, error) {
			cancel()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{loadrun.ClassificationProofHeader: {"proof"}},
				Body:       body,
			}, nil
		})
		reply, err := batchExchangeTestClient(rt).BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
		if !body.closed {
			t.Fatal("response body was not closed")
		}
	})

	t.Run("revoked during round trip", func(t *testing.T) {
		revoked := false
		body := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
		ctx, cancel := batchExchangeLiveContext(t, func() error {
			if revoked {
				return errors.New("revoked")
			}
			return nil
		})
		defer cancel()

		rt := batchExchangeRoundTripFunc(func(*http.Request) (*http.Response, error) {
			revoked = true
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{loadrun.ClassificationProofHeader: {"proof"}},
				Body:       body,
			}, nil
		})
		reply, err := batchExchangeTestClient(rt).BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
		if !body.closed {
			t.Fatal("response body was not closed")
		}
	})

	t.Run("cancelled during body read", func(t *testing.T) {
		ctx, cancel := batchExchangeLiveContext(t, nil)
		defer cancel()
		body := &batchExchangeTrackingBody{
			reader: strings.NewReader(`{"ok":true}`),
			onRead: func() { cancel() },
		}

		rt := batchExchangeRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{loadrun.ClassificationProofHeader: {"proof"}},
				Body:       body,
			}, nil
		})
		reply, err := batchExchangeTestClient(rt).BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
		if !body.closed {
			t.Fatal("response body was not closed")
		}
	})

	t.Run("revoked during body read", func(t *testing.T) {
		revoked := false
		ctx, cancel := batchExchangeLiveContext(t, func() error {
			if revoked {
				return errors.New("revoked")
			}
			return nil
		})
		defer cancel()
		body := &batchExchangeTrackingBody{
			reader: strings.NewReader(`{"ok":true}`),
			onRead: func() { revoked = true },
		}

		rt := batchExchangeRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{loadrun.ClassificationProofHeader: {"proof"}},
				Body:       body,
			}, nil
		})
		reply, err := batchExchangeTestClient(rt).BatchExchange(ctx, msg)
		assertBatchExchangeDenied(t, reply, err)
		if !body.closed {
			t.Fatal("response body was not closed")
		}
	})
}

func TestBatchExchangeResponseValidationAndLimits(t *testing.T) {
	validProofHeader := func() http.Header {
		return http.Header{loadrun.ClassificationProofHeader: {"valid-proof"}}
	}

	cases := []struct {
		name     string
		path     string
		makeResp func() (*http.Response, *batchExchangeTrackingBody, error)
		maxReadN int
	}{
		{
			name: "transport error",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				return nil, nil, errors.New("transport failed")
			},
		},
		{
			name: "non-200 status 201",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{StatusCode: http.StatusCreated, Header: validProofHeader(), Body: b}, b, nil
			},
		},
		{
			name: "non-200 status 403",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"error":"no"}`)}
				return &http.Response{StatusCode: http.StatusForbidden, Header: validProofHeader(), Body: b}, b, nil
			},
		},
		{
			name: "compressed content-encoding gzip",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				h := validProofHeader()
				h.Set("Content-Encoding", "gzip")
				return &http.Response{StatusCode: http.StatusOK, Header: h, Body: b}, b, nil
			},
		},
		{
			name: "compressed content-encoding br",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				h := validProofHeader()
				h.Set("Content-Encoding", "br")
				return &http.Response{StatusCode: http.StatusOK, Header: h, Body: b}, b, nil
			},
		},
		{
			name: "compressed content-encoding list",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				h := validProofHeader()
				h.Set("Content-Encoding", "identity, gzip")
				return &http.Response{StatusCode: http.StatusOK, Header: h, Body: b}, b, nil
			},
		},
		{
			name: "resp.Uncompressed true",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{StatusCode: http.StatusOK, Header: validProofHeader(), Body: b, Uncompressed: true}, b, nil
			},
		},
		{
			name: "compressed transfer-encoding gzip",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{StatusCode: http.StatusOK, Header: validProofHeader(), Body: b, TransferEncoding: []string{"gzip"}}, b, nil
			},
		},
		{
			name: "trailer header announced",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				h := validProofHeader()
				h.Set("Trailer", "X-Checksum")
				return &http.Response{StatusCode: http.StatusOK, Header: h, Body: b}, b, nil
			},
		},
		{
			name: "trailer map populated before read",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     validProofHeader(),
					Trailer:    http.Header{"X-Checksum": {"abc"}},
					Body:       b,
				}, b, nil
			},
		},
		{
			name: "trailer map populated during body read",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				resp := &http.Response{
					StatusCode: http.StatusOK,
					Header:     validProofHeader(),
				}
				b := &batchExchangeTrackingBody{
					reader: strings.NewReader(`{"ok":true}`),
					onRead: func() {
						resp.Trailer = http.Header{"X-Checksum": {"late"}}
					},
				}
				resp.Body = b
				return resp, b, nil
			},
		},
		{
			name: "empty body",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader("")}
				return &http.Response{StatusCode: http.StatusOK, Header: validProofHeader(), Body: b}, b, nil
			},
		},
		{
			name: "oversize body 1537 bytes",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(strings.Repeat("z", batchExchangeMaxBodyBytes+1))}
				return &http.Response{StatusCode: http.StatusOK, Header: validProofHeader(), Body: b, ContentLength: -1}, b, nil
			},
			maxReadN: batchExchangeMaxBodyBytes + 1,
		},
		{
			name: "large stream bounded read",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(strings.Repeat("z", 16384))}
				return &http.Response{StatusCode: http.StatusOK, Header: validProofHeader(), Body: b, ContentLength: -1}, b, nil
			},
			maxReadN: batchExchangeMaxBodyBytes + 1,
		},
		{
			name: "oversize declared content length",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{
					StatusCode:    http.StatusOK,
					Header:        validProofHeader(),
					Body:          b,
					ContentLength: batchExchangeMaxBodyBytes + 1,
				}, b, nil
			},
		},
		{
			name: "body read error after partial data",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{
					reader:  strings.NewReader(`{"partial":`),
					readErr: io.ErrUnexpectedEOF,
				}
				return &http.Response{StatusCode: http.StatusOK, Header: validProofHeader(), Body: b}, b, nil
			},
		},
		{
			name: "body close error",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{
					reader:   strings.NewReader(`{"ok":true}`),
					closeErr: errors.New("close failed"),
				}
				return &http.Response{StatusCode: http.StatusOK, Header: validProofHeader(), Body: b}, b, nil
			},
		},
		{
			name: "missing proof header",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: b}, b, nil
			},
		},
		{
			name: "wrong proof header for classification",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{batchExchangeDispatchProofHeader: {"dispatch-only"}},
					Body:       b,
				}, b, nil
			},
		},
		{
			name: "wrong proof header for dispatch",
			path: batchExchangeDispatchPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{loadrun.ClassificationProofHeader: {"classification-only"}},
					Body:       b,
				}, b, nil
			},
		},
		{
			name: "duplicate proof header values",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{loadrun.ClassificationProofHeader: {"proof-1", "proof-2"}},
					Body:       b,
				}, b, nil
			},
		},
		{
			name: "duplicate proof header mixed casing",
			path: batchExchangeDispatchPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header: http.Header{
						batchExchangeDispatchProofHeader:                  {"proof-1"},
						strings.ToLower(batchExchangeDispatchProofHeader): {"proof-2"},
					},
					Body: b,
				}, b, nil
			},
		},
		{
			name: "empty proof header value",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{loadrun.ClassificationProofHeader: {""}},
					Body:       b,
				}, b, nil
			},
		},
		{
			name: "blank proof header value",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{loadrun.ClassificationProofHeader: {"   "}},
					Body:       b,
				}, b, nil
			},
		},
		{
			name: "proof header with comma",
			path: batchExchangeClassificationPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{loadrun.ClassificationProofHeader: {"proof-1,proof-2"}},
					Body:       b,
				}, b, nil
			},
		},
		{
			name: "oversized proof header 1025 bytes",
			path: batchExchangeDispatchPath,
			makeResp: func() (*http.Response, *batchExchangeTrackingBody, error) {
				b := &batchExchangeTrackingBody{reader: strings.NewReader(`{"ok":true}`)}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{batchExchangeDispatchProofHeader: {strings.Repeat("p", batchExchangeMaxProofBytes+1)}},
					Body:       b,
				}, b, nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body, respErr := tc.makeResp()
			rt := batchExchangeRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return resp, respErr
			})
			ctx, cancel := batchExchangeLiveContext(t, nil)
			defer cancel()

			reply, err := batchExchangeTestClient(rt).BatchExchange(ctx, batchExchangeTestRequest(tc.path))
			assertBatchExchangeDenied(t, reply, err)
			if body != nil && !body.closed {
				t.Fatal("response body was not closed")
			}
			if tc.maxReadN > 0 && body != nil && body.readN > tc.maxReadN {
				t.Fatalf("read %d bytes, limit %d", body.readN, tc.maxReadN)
			}
		})
	}
}
