package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// admissionControlPlane answers key validation as the control plane does,
// through the gateway's own client. The bearer "owner" is valid, and every
// other bearer is refused. The answer to the valid key holds members beside
// the key's hash. While down is set it answers 503, and while broken is set
// a request fails before any answer. A create asks it once: a second request
// before takeCalls is answered 503, as if the control plane had since become
// unavailable.
type admissionControlPlane struct {
	mu           sync.Mutex
	members      string
	down, broken bool
	calls        []string
}

func (cp *admissionControlPlane) RoundTrip(request *http.Request) (*http.Response, error) {
	var sent struct {
		LookupHash string `json:"api_key_lookup_hash"`
		RouteType  string `json:"route_type"`
	}
	if err := json.NewDecoder(request.Body).Decode(&sent); err != nil {
		return nil, err
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.calls = append(cp.calls, request.URL.Path+" "+sent.RouteType)
	status, answer := http.StatusOK, `{"data":{"api_key_hash":"key_test"`+cp.members+`}}`
	switch {
	case cp.broken:
		return nil, errors.New("connection reset")
	case cp.down || len(cp.calls) > 1:
		status, answer = http.StatusServiceUnavailable, `{"error":{"message":"control plane unavailable","type":"service_unavailable"}}`
	case sent.LookupHash != trustedrouter.LookupHash("owner"):
		status, answer = http.StatusUnauthorized, `{"error":{"message":"Invalid API key","type":"invalid_api_key"}}`
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(answer)),
		Request:    request,
	}, nil
}

// requireOneValidation fails unless the control plane was asked, since the
// last look, to validate one key for a batch and nothing else.
func (cp *admissionControlPlane) requireOneValidation(t *testing.T) {
	t.Helper()
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if want := []string{"/internal/gateway/validate batch"}; !slices.Equal(cp.calls, want) {
		t.Fatalf("control plane calls = %v, want %v", cp.calls, want)
	}
	cp.calls = nil
}

const admissionTestWorkspace = "11111111-1111-4111-8111-111111111111"

// newAdmissionFixture is a sealed fixture whose service validates keys
// against an admissionControlPlane and knows admissionTestWorkspace as the
// test workspace.
func newAdmissionFixture(t *testing.T, members string) (*sealedFixture, *admissionControlPlane) {
	t.Helper()
	f := newSealedFixture(t)
	cp := &admissionControlPlane{members: members}
	f.service.keys = trustedrouter.New("http://127.0.0.1:18080", "internal", &http.Client{Transport: cp})
	f.service.sealedTestWorkspace = func(id string) bool { return id == admissionTestWorkspace }
	return f, cp
}

// admissionTrace is what a create asked of the store, the keyrings and the
// peers, and the lines it wrote.
type admissionTrace struct {
	stored                                  int
	lookups, contexts, requests, signatures int
	asked, wraps, unwraps, macs             int
	peers                                   int64
	lines                                   int
}

func traceAdmission(f *sealedFixture) admissionTrace {
	var tr admissionTrace
	f.store.mu.Lock()
	tr.stored = len(f.store.gets) + len(f.store.puts) + len(f.store.lists) + len(f.store.deletes)
	f.store.mu.Unlock()
	tr.lookups, tr.contexts, tr.requests, tr.signatures = f.sealed.counts()
	tr.asked, tr.wraps, tr.unwraps, tr.macs = f.keys.counts()
	tr.peers = f.asks.Load()
	tr.lines = len(f.logLines())
	return tr
}

// Under "test" the create of the test workspace is the sealed create, after
// one validation: the job is written and answered with a receipt, and the
// same body sent again is answered as under "accept".
func TestCreateUnderTestTakesTheTestWorkspace(t *testing.T) {
	f, cp := newAdmissionFixture(t, `,"workspace_id":"`+admissionTestWorkspace+`"`)
	body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())

	first := f.service.CreateUnderTest(t.Context(), "owner", body)
	cp.requireOneValidation(t)
	if first.Batch != nil || first.Err != nil || first.Sealed == nil || first.Sealed.Err != nil || first.Sealed.Status != http.StatusAccepted {
		t.Fatalf("CreateUnderTest = %+v, want the sealed create's 202", first)
	}
	if _, err := sealedfmt.CheckHandedOn(first.Sealed.Body, batchInfo, f.sealed.signingPublicKey()); err != nil {
		t.Fatalf("CheckHandedOn: %v", err)
	}
	want := []string{activeJobName(batchInfo.ID), inputObjectName(batchInfo.ID), manifestObjectName(batchInfo.ID)}
	slices.Sort(want)
	if got := nonHolderStoreNames(f.store); !slices.Equal(got, want) {
		t.Fatalf("stored objects = %v, want %v", got, want)
	}

	again := f.service.CreateUnderTest(t.Context(), "owner", body)
	cp.requireOneValidation(t)
	accepted := f.service.CreateSealedAnswer(t.Context(), "owner", body)
	cp.requireOneValidation(t)
	if again.Sealed == nil || again.Sealed.Status != http.StatusOK || !again.Sealed.Held() ||
		accepted.Status != http.StatusOK || !bytes.Equal(again.Sealed.Body, accepted.Body) {
		t.Fatalf("sent again: under test %+v, under accept %+v, want the same 200", again, accepted)
	}

	malformed := f.service.CreateUnderTest(t.Context(), "owner", []byte(`{"seal":{}}`))
	cp.requireOneValidation(t)
	if malformed.Sealed == nil || malformed.Sealed.Err == nil || *malformed.Sealed.Err != *sealedFormError() {
		t.Fatalf("a malformed create = %+v, want the sealed create's error", malformed)
	}
	if !slices.Contains(f.logLines(), "batch.sealed_refused stage=form") {
		t.Fatalf("logs = %v, want the sealed create's line", f.logLines())
	}
}

// Under "accept" the workspace that a key belongs to decides nothing: a
// well-formed create is written and answered with a receipt, and the same
// body sent again is answered without a second job.
func TestCreateSealedAnswerTakesEveryWorkspace(t *testing.T) {
	for name, members := range map[string]string{
		"another workspace": `,"workspace_id":"22222222-2222-4222-8222-222222222222"`,
		"no workspace":      "",
	} {
		t.Run(name, func(t *testing.T) {
			f, cp := newAdmissionFixture(t, members)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			want := []string{activeJobName(batchInfo.ID), inputObjectName(batchInfo.ID), manifestObjectName(batchInfo.ID)}
			slices.Sort(want)
			for _, status := range []int{http.StatusAccepted, http.StatusOK} {
				answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
				cp.requireOneValidation(t)
				if answer.Err != nil || answer.Status != status || !answer.Held() {
					t.Fatalf("CreateSealedAnswer = %+v, want %d", answer, status)
				}
				if _, err := sealedfmt.CheckHandedOn(answer.Body, batchInfo, f.sealed.signingPublicKey()); err != nil {
					t.Fatalf("CheckHandedOn of the %d: %v", status, err)
				}
				if got := nonHolderStoreNames(f.store); !slices.Equal(got, want) {
					t.Fatalf("stored objects after the %d = %v, want %v", status, got, want)
				}
			}
		})
	}
}

// Under "test" everyone else's create with a seal block is today's create,
// after its one validation: it answers with today's error, asks nothing of
// the store, the keyrings or the peers, and writes no line. A validation
// that fails is answered as today, even for the test workspace.
func TestCreateUnderTestAnswersEveryoneElseAsToday(t *testing.T) {
	testWorkspace := `,"workspace_id":"` + admissionTestWorkspace + `"`
	for _, tc := range []struct {
		name         string
		members      string
		bearer       string
		down, broken bool
		noRule       bool
		status       int
		code         string
	}{
		{name: "another workspace", members: `,"workspace_id":"22222222-2222-4222-8222-222222222222"`, status: 400, code: "bad_request"},
		{name: "no workspace", status: 400, code: "bad_request"},
		{name: "null workspace", members: `,"workspace_id":null`, status: 400, code: "bad_request"},
		{name: "empty workspace", members: `,"workspace_id":""`, status: 400, code: "bad_request"},
		{name: "space after the id", members: `,"workspace_id":"` + admissionTestWorkspace + ` "`, status: 400, code: "bad_request"},
		{name: "the id as the key's hash", members: `,"api_key_hash":"` + admissionTestWorkspace + `"`, status: 400, code: "bad_request"},
		{name: "no rule for the test workspace", members: testWorkspace, noRule: true, status: 400, code: "bad_request"},
		{name: "workspace is not a string", members: `,"workspace_id":["` + admissionTestWorkspace + `"]`, status: 503, code: "control_plane_unavailable"},
		{name: "refused key", members: testWorkspace, bearer: "stranger", status: 401, code: "invalid_api_key"},
		{name: "control plane fails", members: testWorkspace, down: true, status: 503, code: "service_unavailable"},
		{name: "control plane cannot be reached", members: testWorkspace, broken: true, status: 503, code: "control_plane_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, cp := newAdmissionFixture(t, tc.members)
			cp.down, cp.broken = tc.down, tc.broken
			if tc.noRule {
				f.service.sealedTestWorkspace = nil
			}
			bearer := tc.bearer
			if bearer == "" {
				bearer = "owner"
			}
			body, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			before := traceAdmission(f)
			answer := f.service.CreateUnderTest(t.Context(), bearer, body)
			cp.requireOneValidation(t)
			if after := traceAdmission(f); after != before {
				t.Fatalf("the create asked or wrote something: before %+v, after %+v", before, after)
			}
			_, today := f.service.Create(t.Context(), bearer, body)
			cp.requireOneValidation(t)
			if today == nil || today.Status != tc.status || today.Code != tc.code {
				t.Fatalf("today's create = %+v, want %d %s", today, tc.status, tc.code)
			}
			if answer.Sealed != nil || answer.Batch != nil || answer.Err == nil || *answer.Err != *today {
				t.Fatalf("CreateUnderTest = %+v, want today's %+v", answer, today)
			}
		})
	}
}

// noIdentityKeys validates every key and does not say whose it is.
type noIdentityKeys struct{ allowKeys }

func (noIdentityKeys) ValidateKeyInfo(context.Context, string, string) (*trustedrouter.KeyIdentity, error) {
	return nil, nil
}

// A validation that names nobody is nobody's in particular: today's create.
func TestCreateUnderTestWithoutAnIdentity(t *testing.T) {
	f, _ := newAdmissionFixture(t, "")
	f.service.keys = noIdentityKeys{allowKeys{"owner": true}}
	body, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	before := traceAdmission(f)
	answer := f.service.CreateUnderTest(t.Context(), "owner", body)
	if after := traceAdmission(f); after != before {
		t.Fatalf("the create asked or wrote something: before %+v, after %+v", before, after)
	}
	_, today := f.service.Create(t.Context(), "owner", body)
	if today == nil || today.Status != http.StatusBadRequest {
		t.Fatalf("today's create = %+v, want its 400", today)
	}
	if answer.Sealed != nil || answer.Batch != nil || answer.Err == nil || *answer.Err != *today {
		t.Fatalf("CreateUnderTest = %+v, want today's %+v", answer, today)
	}
}

// A service that has stopped answers as today's create does, before any
// validation.
func TestCreateUnderTestAfterStop(t *testing.T) {
	f, cp := newAdmissionFixture(t, `,"workspace_id":"`+admissionTestWorkspace+`"`)
	if !f.service.Stop(t.Context()) {
		t.Fatal("Stop did not complete")
	}
	answer := f.service.CreateUnderTest(t.Context(), "owner", []byte(`{"seal":{}}`))
	if answer.Sealed != nil || answer.Batch != nil || answer.Err == nil || *answer.Err != *stoppedAPIError() {
		t.Fatalf("CreateUnderTest = %+v, want the stopped service's error", answer)
	}
	if len(cp.calls) != 0 {
		t.Fatalf("control plane calls = %v, want none", cp.calls)
	}
}
