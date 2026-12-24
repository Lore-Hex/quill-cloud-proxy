package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type routeBatchStore struct {
	mu      sync.Mutex
	next    int64
	objects map[string]batchapi.StoredObject
}

func newRouteBatchStore() *routeBatchStore {
	return &routeBatchStore{next: 1, objects: map[string]batchapi.StoredObject{}}
}

func (s *routeBatchStore) Get(_ context.Context, name string) (batchapi.StoredObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	object, ok := s.objects[name]
	if !ok {
		return batchapi.StoredObject{}, batchapi.ErrNotFound
	}
	object.Data = append([]byte(nil), object.Data...)
	return object, nil
}

func (s *routeBatchStore) Put(_ context.Context, name string, data []byte, condition batchapi.PutCondition) (batchapi.StoredObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, exists := s.objects[name]
	if condition.Generation == 0 && exists {
		return batchapi.StoredObject{}, batchapi.ErrPrecondition
	}
	if condition.Generation > 0 && (!exists || existing.Generation != condition.Generation) {
		return batchapi.StoredObject{}, batchapi.ErrPrecondition
	}
	object := batchapi.StoredObject{Name: name, Data: append([]byte(nil), data...), Generation: s.next}
	s.next++
	s.objects[name] = object
	return object, nil
}

func (s *routeBatchStore) Delete(_ context.Context, name string, generation int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	object, ok := s.objects[name]
	if ok && generation > 0 && object.Generation != generation {
		return batchapi.ErrPrecondition
	}
	delete(s.objects, name)
	return nil
}

func (s *routeBatchStore) List(
	_ context.Context,
	prefix string,
	limit int,
	pageToken string,
) ([]batchapi.ObjectMeta, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for name := range s.objects {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if pageToken != "" {
		start := sort.SearchStrings(names, pageToken)
		if start < len(names) && names[start] == pageToken {
			start++
		}
		names = names[start:]
	}
	nextPageToken := ""
	if limit > 0 && len(names) > limit {
		nextPageToken = names[limit-1]
		names = names[:limit]
	}
	objects := make([]batchapi.ObjectMeta, 0, len(names))
	for _, name := range names {
		objects = append(objects, batchapi.ObjectMeta{Name: name, Generation: s.objects[name].Generation})
	}
	return objects, nextPageToken, nil
}

type routeBatchProtector struct{}

func (routeBatchProtector) Seal(_ context.Context, _, _ string, plaintext []byte) ([]byte, error) {
	return append([]byte(nil), plaintext...), nil
}

func (routeBatchProtector) Open(_ context.Context, _, _ string, encoded []byte) ([]byte, error) {
	return append([]byte(nil), encoded...), nil
}

type routeBatchKeys struct{}

func (routeBatchKeys) ValidateKey(_ context.Context, bearer, _ string) error {
	if bearer != "owner-key" {
		return errors.New("invalid key")
	}
	return nil
}

func (keys routeBatchKeys) ValidateKeyInfo(ctx context.Context, bearer, route string) (*trustedrouter.KeyIdentity, error) {
	if err := keys.ValidateKey(ctx, bearer, route); err != nil {
		return nil, err
	}
	return &trustedrouter.KeyIdentity{WorkspaceID: "workspace of " + bearer}, nil
}

type routeBatchExecutor struct{}

func (routeBatchExecutor) Execute(context.Context, string, string, []byte, string) (int, string, []byte, error) {
	return 500, "", nil, errors.New("route test executor should not run")
}

func testBatchGateway(t *testing.T) *batchapi.Service {
	t.Helper()
	service, err := batchapi.New(batchapi.Options{
		Store:        newRouteBatchStore(),
		Protector:    routeBatchProtector{},
		Keys:         routeBatchKeys{},
		Executor:     routeBatchExecutor{},
		WorkerID:     "route-test",
		PollInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("batch.New: %v", err)
	}
	return service
}

func batchHTTPBody(t *testing.T, response string) []byte {
	t.Helper()
	parts := strings.SplitN(response, "\r\n\r\n", 2)
	if len(parts) != 2 {
		t.Fatalf("invalid HTTP response: %q", response)
	}
	return []byte(parts[1])
}

func chunkedBatchHTTPBody(t *testing.T, response string) []byte {
	t.Helper()
	parts := strings.SplitN(response, "\r\n\r\n", 2)
	if len(parts) != 2 {
		t.Fatalf("invalid HTTP response: %q", response)
	}
	body, err := io.ReadAll(httputil.NewChunkedReader(strings.NewReader(parts[1])))
	if err != nil {
		t.Fatalf("decode chunked response: %v", err)
	}
	return body
}

func TestMaybeServeBatchRouteCreateAndGet(t *testing.T) {
	previous := batchGateway
	batchGateway = testBatchGateway(t)
	t.Cleanup(func() { batchGateway = previous })

	body := []byte(`{"endpoint":"/v1/chat/completions","model":"test/model","requests":[{"custom_id":"one","body":{"messages":[{"role":"user","content":"hello"}]}}]}`)
	var create bytes.Buffer
	if !maybeServeBatchRoute(t.Context(), &create, http.MethodPost, "/api/beta/batches", body, "owner-key", batchapi.SealedReadHeaders{}) {
		t.Fatal("batch create route was not handled")
	}
	if !strings.Contains(create.String(), "HTTP/1.1 202 Accepted") {
		t.Fatalf("create response = %q", create.String())
	}
	var created batchapi.Batch
	if err := json.Unmarshal(batchHTTPBody(t, create.String()), &created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if !strings.HasPrefix(created.ID, "batch_") || created.Object != "batch" || created.Status != "validating" || created.CompletionWindow != "24h" || created.Results != nil || created.Usage != nil {
		t.Fatalf("created = %#v", created)
	}

	var get bytes.Buffer
	if !maybeServeBatchRoute(t.Context(), &get, http.MethodGet, "/api/beta/batches/"+created.ID, nil, "owner-key", batchapi.SealedReadHeaders{}) {
		t.Fatal("batch get route was not handled")
	}
	if !strings.Contains(get.String(), "HTTP/1.1 200 OK") {
		t.Fatalf("get response = %q", get.String())
	}
	var fetched batchapi.Batch
	if err := json.Unmarshal(batchHTTPBody(t, get.String()), &fetched); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if fetched.ID != created.ID || fetched.Status != "validating" {
		t.Fatalf("fetched = %#v", fetched)
	}
}

func TestCompletedBatchRouteStreamsValidOrderedJSON(t *testing.T) {
	previous := batchGateway
	batchGateway = testBatchGateway(t)
	t.Cleanup(func() { batchGateway = previous })
	batchGateway.Start(t.Context())

	created, apiErr := batchGateway.Create(
		t.Context(),
		"owner-key",
		[]byte(`{"endpoint":"/v1/chat/completions","model":"test/model","requests":[{"custom_id":"one","body":{"messages":[{"role":"user","content":"hello"}]}},{"custom_id":"two","body":{"messages":[{"role":"user","content":"world"}]}}]}`),
	)
	if apiErr != nil {
		t.Fatalf("create: %#v", apiErr)
	}
	// A managed job's record writes are paced a second apart
	// (internal/batch managedJobWriteGap), so even two quick items take a few
	// seconds to reach a completed record. This test checks the streamed
	// results, not how fast the job finishes.
	deadline := time.Now().Add(10 * time.Second)
	for {
		prepared, getErr := batchGateway.PrepareGet(t.Context(), "owner-key", created.ID)
		if getErr != nil {
			t.Fatalf("prepare get: %#v", getErr)
		}
		if prepared.Batch.Status == batchapi.StatusCompleted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("batch remained %q", prepared.Batch.Status)
		}
		time.Sleep(10 * time.Millisecond)
	}

	var response bytes.Buffer
	if !maybeServeBatchRoute(
		t.Context(), &response, http.MethodGet,
		"/api/beta/batches/"+created.ID, nil, "owner-key", batchapi.SealedReadHeaders{},
	) {
		t.Fatal("completed batch route was not handled")
	}
	if !strings.Contains(response.String(), "Transfer-Encoding: chunked") {
		t.Fatalf("response did not stream: %q", response.String())
	}
	var fetched batchapi.Batch
	if err := json.Unmarshal(chunkedBatchHTTPBody(t, response.String()), &fetched); err != nil {
		t.Fatalf("decode streamed batch: %v", err)
	}
	if fetched.Status != batchapi.StatusCompleted || len(fetched.Results) != 2 ||
		fetched.Results[0].CustomID != "one" || fetched.Results[1].CustomID != "two" {
		t.Fatalf("fetched = %#v", fetched)
	}
}

func TestMaybeServeBatchRouteReturnsStableErrors(t *testing.T) {
	previous := batchGateway
	t.Cleanup(func() { batchGateway = previous })

	tests := []struct {
		name    string
		service *batchapi.Service
		method  string
		path    string
		body    []byte
		status  string
		code    string
	}{
		{"disabled", nil, http.MethodPost, "/api/beta/batches", []byte(`{}`), "503 Service Unavailable", "batch_unavailable"},
		{"bad method", testBatchGateway(t), http.MethodGet, "/api/beta/batches", nil, "404 Not Found", "not_found"},
		{"bad order", testBatchGateway(t), http.MethodPost, "/api/beta/batches", []byte(`{"requests":[],"endpoint":"/v1/messages","model":"m"}`), "400 Bad Request", "bad_request"},
		{"nested path", testBatchGateway(t), http.MethodGet, "/api/beta/batches/batch_x/extra", nil, "404 Not Found", "not_found"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			batchGateway = test.service
			var response bytes.Buffer
			if !maybeServeBatchRoute(t.Context(), &response, test.method, test.path, test.body, "owner-key", batchapi.SealedReadHeaders{}) {
				t.Fatal("route was not handled")
			}
			if !strings.Contains(response.String(), "HTTP/1.1 "+test.status) || !bytes.Contains(batchHTTPBody(t, response.String()), []byte(`"code":"`+test.code+`"`)) {
				t.Fatalf("response = %q", response.String())
			}
		})
	}
}

func TestBatchEnclaveExecutorUsesOrdinaryAuthorizeInvokeAndSettlePath(t *testing.T) {
	bearer := "private-batch-bearer"
	lookupHash := trustedrouter.LookupHash(bearer)
	prompt := "private batch prompt"
	idempotencyKey := "tr-batch:batch_0123456789abcdef0123456789abcdef:0"
	var authorizeCalls int
	var settleCalls int
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatalf("read control-plane request: %v", err)
		}
		if bytes.Contains(body, []byte(bearer)) || bytes.Contains(body, []byte(prompt)) {
			t.Fatalf("control plane received batch content: %s", body)
		}
		switch request.URL.Path {
		case "/internal/gateway/authorize":
			authorizeCalls++
			if !bytes.Contains(body, []byte(`"api_key_lookup_hash":"`+lookupHash+`"`)) {
				t.Fatalf("authorize did not receive persisted lookup hash: %s", body)
			}
			if !bytes.Contains(body, []byte(`"idempotency_key":"`+idempotencyKey+`"`)) {
				t.Fatalf("authorize did not receive item idempotency key: %s", body)
			}
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_batch","workspace_id":"ws_1","api_key_hash":"key_1","model":"test/model","endpoint_id":"test/model@test/prepaid","provider":"test","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/settle":
			settleCalls++
			_, _ = fmt.Fprint(w, `{"data":{"settled":true,"generation_id":"gen_batch","cost_microdollars":9,"model":"test/model","provider":"test","region":"us-central1"}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", request.URL.Path)
		}
	}))
	defer controlPlane.Close()

	executor := &batchEnclaveExecutor{
		registry: auth.New(nil),
		backend:  &fakeStreamingLLM{},
		gateway:  trustedrouter.New(controlPlane.URL, "internal-token", controlPlane.Client()),
	}
	body := []byte(`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"` + prompt + `"}],"max_tokens":32}`)
	status, _, responseBody, err := executor.Execute(
		t.Context(), lookupHash, "/v1/chat/completions", body, idempotencyKey,
	)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if status != http.StatusOK || !bytes.Contains(responseBody, []byte("Hello world")) {
		t.Fatalf("status=%d body=%s", status, responseBody)
	}
	if authorizeCalls != 1 || settleCalls != 1 {
		t.Fatalf("authorize=%d settle=%d", authorizeCalls, settleCalls)
	}
}

// To today's create a seal block is what any unknown field is. From anyone
// but the test workspace that is the answer with the create switch at "test"
// as at "off". At "accept" the sealed create answers, and says something
// else, unless the seal block comes after the requests, where no sealed
// create has it. This gateway knows no test workspace, and its route gives
// what its switch says.
func TestASealBlockIsAnUnknownFieldBelowAccept(t *testing.T) {
	previous := batchGateway
	batchGateway = testBatchGateway(t)
	t.Cleanup(func() { batchGateway = previous })

	cases := []struct {
		name   string
		body   []byte
		sealed bool
	}{
		{"seal first", []byte(`{"seal":{},"endpoint":"/v1/chat/completions","model":"test/model","requests":[]}`), true},
		{"seal middle", []byte(`{"endpoint":"/v1/chat/completions","model":"test/model","seal":{},"requests":[]}`), true},
		{"seal last", []byte(`{"endpoint":"/v1/chat/completions","model":"test/model","requests":[{"custom_id":"one","body":{"messages":[{"role":"user","content":"hello"}]}}],"seal":{}}`), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, apiErr := batchGateway.Create(t.Context(), "owner-key", tc.body)
			if apiErr == nil {
				t.Fatal("Create accepted a body with seal")
			}
			var today bytes.Buffer
			writeBatchError(&today, apiErr)
			respBody := batchHTTPBody(t, today.String())
			for _, fragment := range []string{`unknown field \"seal\"`, `"param":"seal"`, `"code":"bad_request"`} {
				if !bytes.Contains(respBody, []byte(fragment)) {
					t.Errorf("response body %s missing %s", respBody, fragment)
				}
			}
			byMode := map[string]string{"off": today.String(), "test": today.String(), "accept": today.String()}
			for _, mode := range []string{"test", "accept"} {
				var got bytes.Buffer
				if answered := serveSealedCreate(t.Context(), &got, mode, "owner-key", tc.body); answered != tc.sealed {
					t.Fatalf("under %s: answered = %v, want %v", mode, answered, tc.sealed)
				}
				if !tc.sealed {
					if got.Len() != 0 {
						t.Fatalf("under %s: wrote %q and left the create to the route", mode, got.String())
					}
					continue
				}
				if same := got.String() == today.String(); same != (mode == "test") {
					t.Errorf("under %s: %q, today's answer = %v", mode, got.String(), same)
				}
				byMode[mode] = got.String()
			}
			var route bytes.Buffer
			if !maybeServeBatchRoute(t.Context(), &route, http.MethodPost, "/api/beta/batches", tc.body, "owner-key", batchapi.SealedReadHeaders{}) {
				t.Fatal("route was not handled")
			}
			if want := byMode[sealedCreateMode]; route.String() != want {
				t.Errorf("the route at %q:\n got %q\nwant %q", sealedCreateMode, route.String(), want)
			}
		})
	}
}

// Today's create answers a batch whose embeddings pass their total in the
// clear, byte for byte as it always has. The request at which the total
// passed the limit, which the sealed create names in its sealed detail, is
// in no answer of today's.
func TestBatchRouteEmbeddingsTotalAnswerIsTodays(t *testing.T) {
	previous := batchGateway
	batchGateway = testBatchGateway(t)
	t.Cleanup(func() { batchGateway = previous })

	inputs := func(n int) string { return `["a"` + strings.Repeat(`,"a"`, n-1) + `]` }
	body := []byte(`{"endpoint":"/v1/embeddings","model":"test/model","requests":[` +
		`{"custom_id":"first","body":{"input":` + inputs(50000) + `}},` +
		`{"custom_id":"second","body":{"input":` + inputs(1) + `}}]}`)
	var got bytes.Buffer
	if !maybeServeBatchRoute(t.Context(), &got, http.MethodPost, "/api/beta/batches", body, "owner-key", batchapi.SealedReadHeaders{}) {
		t.Fatal("route was not handled")
	}
	const want = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 166\r\nConnection: close\r\n\r\n" +
		`{"error":{"code":"batch_too_large","message":"batch embeddings cannot exceed 50000 total inputs","param":"requests","source":"router","type":"invalid_request_error"}}`
	if got.String() != want {
		t.Fatalf("answer = %q, want %q", got.String(), want)
	}
}

func TestServeSealedCreateModes(t *testing.T) {
	previous := batchGateway
	batchGateway = testBatchGateway(t)
	t.Cleanup(func() { batchGateway = previous })

	sealedBody := []byte(`{"seal":{}}`)
	plainBody := []byte(`{"endpoint":"/v1/chat/completions","model":"test/model","requests":[]}`)

	for _, tc := range []struct {
		name string
		mode string
		body []byte
	}{
		{"off with seal", "off", sealedBody},
		{"no mode with seal", "", sealedBody},
		{"unknown mode with seal", "unknown", sealedBody},
		{"mode in capitals with seal", "TEST", sealedBody},
		{"test without seal", "test", plainBody},
		{"accept without seal", "accept", plainBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if serveSealedCreate(t.Context(), &buf, tc.mode, "owner-key", tc.body) {
				t.Fatalf("serveSealedCreate returned true, wrote %q", buf.String())
			}
			if buf.Len() != 0 {
				t.Fatalf("serveSealedCreate wrote %q while returning false", buf.String())
			}
		})
	}

	t.Run("accept with malformed sealed body uses sealed entry point", func(t *testing.T) {
		var buf bytes.Buffer
		if !serveSealedCreate(t.Context(), &buf, "accept", "owner-key", sealedBody) {
			t.Fatal("serveSealedCreate returned false for accept with seal")
		}
		if !strings.HasPrefix(buf.String(), "HTTP/1.1 400 Bad Request\r\n") {
			t.Fatalf("response = %q, want 400", buf.String())
		}
		respBody := batchHTTPBody(t, buf.String())
		if !bytes.Contains(respBody, []byte(`"code":"bad_request"`)) {
			t.Fatalf("body = %s, want bad_request", respBody)
		}
		if bytes.Contains(respBody, []byte("unknown field")) {
			t.Fatalf("body = %s, answered by unsealed parser instead of sealed entry point", respBody)
		}
	})
}

func TestWriteSealedAnswer(t *testing.T) {
	t.Run("raw body with status", func(t *testing.T) {
		var buf bytes.Buffer
		wantBody := []byte(`{"id":"batch_0123456789abcdef0123456789abcdef","sealed":true}`)
		writeSealedAnswer(&buf, batchapi.SealedAnswer{Status: http.StatusAccepted, Body: wantBody})
		if !strings.HasPrefix(buf.String(), "HTTP/1.1 202 Accepted\r\n") {
			t.Fatalf("response = %q, want 202", buf.String())
		}
		if !bytes.Equal(batchHTTPBody(t, buf.String()), wantBody) {
			t.Fatalf("body = %q, want %q", batchHTTPBody(t, buf.String()), wantBody)
		}
	})

	t.Run("error with Retry-After", func(t *testing.T) {
		var buf bytes.Buffer
		writeSealedAnswer(&buf, batchapi.SealedAnswer{Err: &batchapi.APIError{
			Status:     http.StatusServiceUnavailable,
			Message:    "sealing_key_unavailable",
			Type:       "server_error",
			Code:       "sealing_key_unavailable",
			RetryAfter: 5,
		}})
		if !strings.HasPrefix(buf.String(), "HTTP/1.1 503 Service Unavailable\r\n") {
			t.Fatalf("response = %q, want 503", buf.String())
		}
		if !strings.Contains(buf.String(), "Retry-After: 5\r\n") {
			t.Fatalf("response = %q, missing Retry-After: 5", buf.String())
		}
		if !bytes.Contains(batchHTTPBody(t, buf.String()), []byte(`"code":"sealing_key_unavailable"`)) {
			t.Fatalf("body = %s, want sealing_key_unavailable", batchHTTPBody(t, buf.String()))
		}
	})
}

func TestSealedFanOutModel(t *testing.T) {
	if !sealedFanOutModel(polyphemusModel) {
		t.Errorf("sealedFanOutModel(%q) = false, want true", polyphemusModel)
	}
	if !sealedFanOutModel(trustedRouterAdvisorModel) {
		t.Errorf("sealedFanOutModel(%q) = false, want true", trustedRouterAdvisorModel)
	}
	if sealedFanOutModel("openai/gpt-4o-mini") {
		t.Error("sealedFanOutModel(openai/gpt-4o-mini) = true, want false")
	}
}

// The request path rewrites a model's alias before it chooses a route, so the
// create refuses every spelling of a model that the path sends to a route
// which fans out. deidentifyDirectModels reads the model as that path does,
// so the two must agree on every spelling of every model the package names.
func TestSealedFanOutModelReadsEveryAliasAsTheRequestPathDoes(t *testing.T) {
	fset := token.NewFileSet()
	packages, err := parser.ParseDir(fset, ".", func(info fs.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, pkg := range packages {
		for _, file := range pkg.Files {
			ast.Inspect(file, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if value, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(value, "trustedrouter/") && !strings.ContainsAny(value, " \t\n") {
						names[value] = true
					}
				}
				return true
			})
		}
	}
	names[polyphemusModel] = true
	fanOut := 0
	for name := range names {
		rest := strings.TrimPrefix(name, "trustedrouter/")
		for _, spelling := range []string{name, "nyte/" + rest, strings.ToUpper(name[:1]) + name[1:]} {
			want := !deidentifyDirectModels(&types.OpenAIChatRequest{Model: spelling})
			if got := sealedFanOutModel(spelling); got != want {
				t.Errorf("sealedFanOutModel(%q) = %v, the request path reads it as a route that fans out: %v", spelling, got, want)
			}
			if want {
				fanOut++
			}
		}
	}
	for _, name := range []string{polyphemusModel, trustedRouterAdvisorModel, trustedRouterSubagentModel, trustedRouterSynthModel} {
		alias := "nyte/" + strings.TrimPrefix(name, "trustedrouter/")
		if !sealedFanOutModel(alias) {
			t.Errorf("sealedFanOutModel(%q) = false, want true", alias)
		}
	}
	if fanOut < 3*4 {
		t.Fatalf("only %d spellings fan out; the names were not found", fanOut)
	}
}
