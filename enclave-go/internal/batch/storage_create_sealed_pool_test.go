package batch

import (
	"bytes"
	"crypto/hpke"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The sealed create with a pool block (docs/design/sealed-pool-orders.md,
// "What is taken" and "The switch"): from whom one is taken, what it may say,
// in which order it is refused, and what a refusal shows.

// sealedPoolTestBlock is a pool object of which a sealed create takes every
// value, for an order of two hours.
const sealedPoolTestBlock = `{"max_price":"85%","finish_within":"2h","on_deadline":"cancel"}`

// sealedPoolTestModel is a model that a Pool job can have.
const sealedPoolTestModel = "trustedrouter/professional"

// sealedPoolCreateFixture is a gateway that takes sealed creates and has the
// Pool's clients, which count their calls.
type sealedPoolCreateFixture struct {
	*sealedFixture
	orders   *fakeAuctionOrders
	grants   *fakeAuctionGrants
	executor *fakeAuctionGrantExecutor
}

// withThePool gives a sealed fixture the Pool's clients and puts its switch
// for sealed creates with a pool block at mode.
func withThePool(t *testing.T, f *sealedFixture, mode string) *sealedPoolCreateFixture {
	t.Helper()
	p := &sealedPoolCreateFixture{
		sealedFixture: f, orders: &fakeAuctionOrders{}, grants: &fakeAuctionGrants{}, executor: &fakeAuctionGrantExecutor{},
	}
	options, err := normalizeAuctionOptions(&AuctionOptions{
		Orders: p.orders, Grants: p.grants, Executor: p.executor, Route: trustedrouter.ConfidentialAuctionRoute,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.service.auction = options
	f.service.auctionWorker = newAuctionWorkerState(1)
	f.service.sealedPoolCreate = mode
	return p
}

func newSealedPoolCreateFixture(t *testing.T, mode string) *sealedPoolCreateFixture {
	t.Helper()
	return withThePool(t, newSealedFixture(t), mode)
}

// poolTermsOf are the terms that a client's header has for a pool object.
func poolTermsOf(t *testing.T, block string) *sealedfmt.PoolTerms {
	t.Helper()
	terms, err := sealedfmt.PoolTermsFromCreate([]byte(block))
	if err != nil {
		t.Fatalf("pool object %s: %v", block, err)
	}
	return &terms
}

// makePoolSealedCreate is a sealed create with the given pool object, as a
// client makes it.
func makePoolSealedCreate(t *testing.T, ring *fakeSealedKeyring, endpoint, model, block string, requests [][]byte) ([]byte, sealedfmt.Batch, hpke.PrivateKey) {
	t.Helper()
	return makeSealedCreate(t, ring, endpoint, model, []byte(block), poolTermsOf(t, block), requests, nil)
}

func makeDefaultPoolSealedCreate(t *testing.T, ring *fakeSealedKeyring) ([]byte, sealedfmt.Batch, hpke.PrivateKey) {
	t.Helper()
	return makePoolSealedCreate(t, ring, "/v1/chat/completions", sealedPoolTestModel, sealedPoolTestBlock, defaultSealedRequests())
}

// requireNothingAsked fails if the create that ran since before asked
// anything of the store, the keyrings, the peers or the Pool's clients. It may
// have written lines: the caller looks at those.
func (f *sealedPoolCreateFixture) requireNothingAsked(t *testing.T, before admissionTrace) {
	t.Helper()
	after := traceAdmission(f.sealedFixture)
	after.lines = before.lines
	if after != before {
		t.Fatalf("the create asked for something: before %+v, after %+v", before, after)
	}
	f.requireNoPoolCall(t)
}

func (f *sealedPoolCreateFixture) requireNoPoolCall(t *testing.T) {
	t.Helper()
	f.orders.mu.Lock()
	defer f.orders.mu.Unlock()
	f.grants.mu.Lock()
	defer f.grants.mu.Unlock()
	if n := len(f.orders.registerReqs) + len(f.orders.statusReqs) + len(f.orders.cancelReqs) +
		len(f.grants.readyReqs) + len(f.grants.claimReqs) + len(f.grants.settleReqs); n != 0 {
		t.Fatalf("the create made %d calls to the Pool", n)
	}
}

const (
	sealedPoolGateRefusal = `{"message":"a sealed create cannot carry a pool block","type":"invalid_request_error","param":"pool","code":"sealed_pool_unavailable"}`
)

// errorJSON is an answer's error as its members stand in the answer.
func errorJSON(t *testing.T, apiErr *APIError) string {
	t.Helper()
	if apiErr == nil {
		return "no error"
	}
	text, err := json.Marshal(struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Param   string `json:"param"`
		Code    string `json:"code"`
	}{apiErr.Message, apiErr.Type, apiErr.Param, apiErr.Code})
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// Who may send a sealed create with a pool block, for every position of the
// switch for sealed creates and of the Pool's own. A caller whom the first
// leaves out is answered as today, whatever the Pool's says; one whom only the
// Pool's leaves out gets the refusal of the first launch, to the byte. Both
// ask one validation of the key and the same rule for the test workspace.
func TestSealedPoolCreateGate(t *testing.T) {
	const (
		asToday = "today's create"
		refused = "refused"
		taken   = "taken"
	)
	testWorkspace := `,"workspace_id":"` + admissionTestWorkspace + `"`
	otherWorkspace := `,"workspace_id":"22222222-2222-4222-8222-222222222222"`
	for _, tc := range []struct {
		create  string // the switch for sealed creates
		pool    string
		members string
		noRule  bool
		want    string
	}{
		{create: "test", pool: "off", members: testWorkspace, want: refused},
		{create: "test", pool: "off", members: otherWorkspace, want: asToday},
		{create: "test", pool: "test", members: testWorkspace, want: taken},
		{create: "test", pool: "test", members: otherWorkspace, want: asToday},
		{create: "test", pool: "accept", members: testWorkspace, want: taken},
		{create: "test", pool: "accept", members: otherWorkspace, want: asToday},
		{create: "test", pool: "accept", members: testWorkspace, noRule: true, want: asToday},
		{create: "accept", pool: "off", members: testWorkspace, want: refused},
		{create: "accept", pool: "off", members: otherWorkspace, want: refused},
		{create: "accept", pool: "test", members: testWorkspace, want: taken},
		{create: "accept", pool: "test", members: otherWorkspace, want: refused},
		{create: "accept", pool: "test", members: testWorkspace, noRule: true, want: refused},
		{create: "accept", pool: "test", want: refused},
		{create: "accept", pool: "test", members: `,"workspace_id":"` + admissionTestWorkspace + ` "`, want: refused},
		{create: "accept", pool: "accept", members: testWorkspace, want: taken},
		{create: "accept", pool: "accept", members: otherWorkspace, want: taken},
		// Any other value is off.
		{create: "accept", pool: "", members: testWorkspace, want: refused},
		{create: "accept", pool: "Accept", members: testWorkspace, want: refused},
		{create: "accept", pool: "on", members: testWorkspace, want: refused},
	} {
		t.Run(fmt.Sprintf("create %s, pool %q, members %s, no rule %v", tc.create, tc.pool, tc.members, tc.noRule), func(t *testing.T) {
			sealed, cp := newAdmissionFixture(t, tc.members)
			f := withThePool(t, sealed, tc.pool)
			if tc.noRule {
				f.service.sealedTestWorkspace = nil
			}
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			create := func() (*SealedAnswer, *APIError) {
				if tc.create == "test" {
					answer := f.service.CreateUnderTest(t.Context(), "owner", body)
					return answer.Sealed, answer.Err
				}
				answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
				return &answer, answer.Err
			}
			before := traceAdmission(f.sealedFixture)
			answer, apiErr := create()
			cp.requireOneValidation(t)
			switch tc.want {
			case taken:
				if answer == nil || answer.Err != nil || answer.Status != http.StatusAccepted {
					t.Fatalf("answer = %+v, want 202", answer)
				}
				if _, stored := f.store.objects[auctionActiveJobName(batchInfo.ID)]; !stored {
					t.Fatalf("no record: %v", nonHolderStoreNames(f.store))
				}
				// Moved back, the switch refuses the same create sent again too.
				f.service.sealedPoolCreate = "off"
				before = traceAdmission(f.sealedFixture)
				again, _ := create()
				cp.requireOneValidation(t)
				if again == nil || again.Err == nil || again.Err.Status != http.StatusBadRequest || errorJSON(t, again.Err) != sealedPoolGateRefusal {
					t.Fatalf("sent again with the switch off = %+v, want the refusal", again)
				}
				f.requireNothingAsked(t, before)
			case refused:
				if answer == nil || answer.Err == nil || answer.Err.Status != http.StatusBadRequest || errorJSON(t, answer.Err) != sealedPoolGateRefusal || answer.Unheld != nil {
					t.Fatalf("answer = %+v, want the refusal", answer)
				}
				f.requireNothingAsked(t, before)
				if lines := f.logLines(); len(lines) != 1 || lines[0] != "batch.sealed_refused stage=clear" {
					t.Fatalf("logs = %v, want the line of the clear stage", lines)
				}
			case asToday:
				_, today := f.service.Create(t.Context(), "owner", body)
				cp.requireOneValidation(t)
				if answer != nil || apiErr == nil || today == nil || *apiErr != *today || today.Message != `unknown field "seal"` {
					t.Fatalf("answer = %+v, %+v, want today's %+v", answer, apiErr, today)
				}
				f.requireNothingAsked(t, before)
				if lines := f.logLines(); len(lines) != 0 {
					t.Fatalf("logs = %v, want none", lines)
				}
			}
		})
	}
}

// A validation that names nobody is of nobody in particular: "test" takes no
// create with a pool block from it, and "accept" takes one from every caller.
func TestSealedPoolCreateGateWithoutAnIdentity(t *testing.T) {
	for mode, status := range map[string]int{"test": 0, "accept": http.StatusAccepted} {
		f := newSealedPoolCreateFixture(t, mode)
		f.service.keys = noIdentityKeys{allowKeys{"owner": true}}
		f.service.sealedTestWorkspace = func(string) bool { return true }
		body, _, _ := makeDefaultPoolSealedCreate(t, f.sealed)
		answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
		if answer.Status != status || (status == 0) != (errorJSON(t, answer.Err) == sealedPoolGateRefusal) {
			t.Errorf("%s: answer = %+v, want status %d", mode, answer, status)
		}
	}
}

// The Pool's switch is asked about a create with a pool block that is in the
// sealed form, and about no other. The one question of a gateway whose sealed
// creates are at "test" comes before it.
func TestSealedPoolCreateSwitchIsAskedOnlyForAPoolBlock(t *testing.T) {
	f := newSealedPoolCreateFixture(t, "test")
	asked := 0
	f.service.sealedTestWorkspace = func(string) bool { asked++; return true }
	pool, _, _ := makeDefaultPoolSealedCreate(t, f.sealed)
	managed, _, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", "model-a", nil, nil, defaultSealedRequests(), nil)
	for name, tc := range map[string]struct {
		body []byte
		// want is how often it is asked by the create that takes everybody.
		want, status int
	}{
		"a pool block":                {pool, 1, http.StatusAccepted},
		"a managed job":               {managed, 0, http.StatusAccepted},
		"a pool block, not in form":   {bytes.Replace(pool, []byte(`"pool":{`), []byte(`"pool":{"grade":"x",`), 1), 0, 0},
		"a managed job, not in form":  {bytes.Replace(managed, []byte(`"model":`), []byte(`"grade":"x","model":`), 1), 0, 0},
		"nothing that can be decoded": {[]byte("{"), 0, 0},
	} {
		asked = 0
		if answer := f.service.CreateSealedAnswer(t.Context(), "owner", tc.body); answer.Status != tc.status || asked != tc.want {
			t.Errorf("%s: status %d, asked %d times, want %d and %d; %s", name, answer.Status, asked, tc.status, tc.want, errorJSON(t, answer.Err))
		}
		asked = 0
		if answer := f.service.CreateUnderTest(t.Context(), "owner", tc.body); answer.Sealed == nil || asked != 1+tc.want {
			t.Errorf("%s: under test it was asked %d times, want %d", name, asked, 1+tc.want)
		}
	}
}

// The order of the refusals of a create with a pool block: the sealed form,
// the Pool's gate, the form of the pool object and of each of its members, the
// first of the three members whose value is not taken, the endpoint and the
// model, and the input's size. Whatever comes first is the answer, and none of
// them asks anything of the store, the keyrings or the Pool.
func TestSealedPoolCreateOrder(t *testing.T) {
	const (
		chat     = "/v1/chat/completions"
		unpooled = "sealed_pool_unavailable"
	)
	for _, tc := range []struct {
		name            string
		mode            string
		endpoint, model string
		pool            string
		code, param     string
		message         string
		stage           string
	}{
		// The sealed form comes before the gate, for a pool object too.
		{name: "a member that no pool object has, with the switch off", mode: "off", pool: `{"max_price":"85%","finish_within":"2h","extra":"x"}`,
			code: "bad_request", message: "the sealed create is not in its form", stage: "form"},
		{name: "a missing member", pool: `{"finish_within":"2h","on_deadline":"cancel"}`,
			code: "bad_request", message: "the sealed create is not in its form", stage: "form"},
		{name: "a member that is not a string", pool: `{"max_price":85,"finish_within":"2h","on_deadline":"cancel"}`,
			code: "bad_request", message: "the sealed create is not in its form", stage: "form"},
		// The gate comes before the pool object's own form.
		{name: "a price without a percent sign, with the switch off", mode: "off", pool: `{"max_price":"85","finish_within":"2h","on_deadline":"cancel"}`,
			code: unpooled, param: "pool", message: "a sealed create cannot carry a pool block"},
		// The form of every member comes before the values that are not taken.
		{name: "a price without a percent sign", pool: `{"max_price":"85","finish_within":"4d","on_deadline":"spot","min_privacy":"open"}`,
			code: "bad_request", param: "pool.max_price"},
		{name: "a life under a minute", pool: `{"max_price":"85%","finish_within":"59s","on_deadline":"spot"}`,
			code: "bad_request", param: "pool.finish_within"},
		{name: "a life of over 28 days", pool: `{"max_price":"85%","finish_within":"29d","on_deadline":"spot"}`,
			code: "bad_request", param: "pool.finish_within"},
		{name: "a rule at the deadline that there is not", pool: `{"max_price":"85%","finish_within":"4d","on_deadline":"later","min_privacy":"open"}`,
			code: "bad_request", param: "pool.on_deadline"},
		{name: "a privacy that there is not", pool: `{"max_price":"85%","finish_within":"instant","on_deadline":"spot","min_privacy":"secret"}`,
			code: "bad_request", param: "pool.min_privacy"},
		// Then the first of the three values that is not taken.
		{name: "all three are not taken", pool: `{"max_price":"85%","finish_within":"4d","on_deadline":"spot","min_privacy":"open"}`,
			code: unpooled, param: "pool.finish_within", message: `a sealed pool batch takes a pool.finish_within of 60 seconds to 3 days, and not "instant"`},
		{name: "in another order", pool: `{"min_privacy":"open","on_deadline":"spot","finish_within":"4d","max_price":"85%"}`,
			code: unpooled, param: "pool.finish_within"},
		{name: "a second over three days", pool: `{"max_price":"85%","finish_within":"259201s","on_deadline":"cancel"}`,
			code: unpooled, param: "pool.finish_within"},
		{name: "instant", pool: `{"max_price":"85%","finish_within":"instant","on_deadline":"spot"}`,
			code: unpooled, param: "pool.finish_within"},
		// An ordinary create refuses this pair by the rule about both members.
		{name: "instant with cancel", pool: `{"max_price":"85%","finish_within":"instant","on_deadline":"cancel"}`,
			code: unpooled, param: "pool.finish_within"},
		{name: "the rest on the spot, open", pool: `{"max_price":"85%","finish_within":"3d","on_deadline":"spot","min_privacy":"open"}`,
			code: unpooled, param: "pool.on_deadline", message: `a sealed pool batch needs pool.on_deadline "cancel": left out it means "spot", which is not available`},
		{name: "nothing said about the deadline", pool: `{"max_price":"85%","finish_within":"3d"}`,
			code: unpooled, param: "pool.on_deadline"},
		{name: "open", pool: `{"max_price":"85%","finish_within":"3d","on_deadline":"cancel","min_privacy":"open"}`,
			code: unpooled, param: "pool.min_privacy", message: `a sealed pool batch takes only "confidential" as pool.min_privacy`},
		// Then the endpoint and the model, as an ordinary Pool create has them.
		{name: "a value that is not taken for an endpoint that is not", endpoint: "/v1/embeddings", pool: `{"max_price":"85%","finish_within":"3d"}`,
			code: unpooled, param: "pool.on_deadline"},
		{name: "embeddings of a model that is not a grade", endpoint: "/v1/embeddings", model: "openai/gpt-4o-mini", pool: sealedPoolTestBlock,
			code: "unsupported_endpoint", param: "endpoint"},
		{name: "a model that is not a grade", model: "openai/gpt-4o-mini", pool: sealedPoolTestBlock,
			code: "bad_request", param: "model"},
		{name: "a grade with a space", model: " professional", pool: sealedPoolTestBlock,
			code: "bad_request", param: "model"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode, endpoint, model, stage := tc.mode, tc.endpoint, tc.model, tc.stage
			if mode == "" {
				mode = "accept"
			}
			if endpoint == "" {
				endpoint = chat
			}
			if model == "" {
				model = sealedPoolTestModel
			}
			if stage == "" {
				stage = "clear"
			}
			f := newSealedPoolCreateFixture(t, mode)
			terms, err := sealedfmt.PoolTermsFromCreate([]byte(tc.pool))
			if (err != nil) != (stage == "form") {
				t.Fatalf("the client's reading of the pool object: %v", err)
			}
			if err != nil {
				terms = *poolTermsOf(t, sealedPoolTestBlock)
			}
			body, _, _ := makeSealedCreate(t, f.sealed, endpoint, model, []byte(sealedPoolTestBlock), &terms, defaultSealedRequests(), nil)
			body = bytes.Replace(body, []byte(sealedPoolTestBlock), []byte(tc.pool), 1)
			before := traceAdmission(f.sealedFixture)
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if answer.Err == nil || answer.Err.Status != http.StatusBadRequest || answer.Err.Code != tc.code || answer.Err.Param != tc.param ||
				(tc.message != "" && answer.Err.Message != tc.message) || answer.Err.Type != "invalid_request_error" {
				t.Fatalf("answer = %s, want 400 %s for %q: %q", errorJSON(t, answer.Err), tc.code, tc.param, tc.message)
			}
			if answer.Err.Code == "bad_request" && strings.HasPrefix(tc.param, "pool.") {
				// What an ordinary create refuses is answered with its words.
				if _, today := parseAuctionPoolBlock(json.RawMessage(tc.pool)); today == nil || *answer.Err != *today {
					t.Fatalf("answer = %s, want an ordinary create's %s", errorJSON(t, answer.Err), errorJSON(t, today))
				}
			}
			f.requireNothingAsked(t, before)
			if lines := f.logLines(); len(lines) != 1 || lines[0] != "batch.sealed_refused stage="+stage {
				t.Fatalf("logs = %v, want the line of stage %s", lines, stage)
			}
		})
	}
}

// The endpoint and the model of a Pool job are answered with an ordinary Pool
// create's words.
func TestSealedPoolCreateHeaderTextIsTodays(t *testing.T) {
	for _, tc := range []struct{ endpoint, model string }{
		{"/v1/embeddings", sealedPoolTestModel}, {"/v1/other", sealedPoolTestModel}, {"/v1/chat/completions", "openai/gpt-4o-mini"},
		{"/v1/chat/completions", "trustedrouter/fast"},
	} {
		f := newSealedPoolCreateFixture(t, "accept")
		body, _, _ := makePoolSealedCreate(t, f.sealed, tc.endpoint, tc.model, sealedPoolTestBlock, defaultSealedRequests())
		answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
		_, today := parseCreate(fmt.Appendf(nil, `{"endpoint":%q,"model":%q,"pool":%s,"requests":[{"custom_id":"a","body":{}}]}`, tc.endpoint, tc.model, sealedPoolTestBlock), true)
		if today == nil || answer.Err == nil || *answer.Err != *today {
			t.Errorf("%s %s: answer = %s, want an ordinary create's %s", tc.endpoint, tc.model, errorJSON(t, answer.Err), errorJSON(t, today))
		}
	}
}

// A model that fans out is refused for a Pool job as for every sealed one.
func TestSealedPoolCreateRefusesAFanOutModel(t *testing.T) {
	f := withThePool(t, newSealedFixtureConfigured(t, sealedFixtureConfig{fanOut: func(string) bool { return true }}), "accept")
	body, _, _ := makeDefaultPoolSealedCreate(t, f.sealed)
	before := traceAdmission(f.sealedFixture)
	answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
	if answer.Err == nil || answer.Err.Code != "sealed_model_unavailable" || answer.Err.Param != "model" {
		t.Fatalf("answer = %s, want sealed_model_unavailable", errorJSON(t, answer.Err))
	}
	f.requireNothingAsked(t, before)
}

// A gateway without the Pool's clients takes a create with a pool block from
// nobody, wherever the switch stands, and says so as when the switch does not
// take the caller: also to a repeat of a create that was taken, and before it
// looks at what the pool block says.
func TestSealedPoolCreateWithoutThePool(t *testing.T) {
	f := newSealedPoolCreateFixture(t, "accept")
	taken, _, _ := makeDefaultPoolSealedCreate(t, f.sealed)
	if answer := f.service.CreateSealedAnswer(t.Context(), "owner", taken); answer.Err != nil || answer.Status != http.StatusAccepted {
		t.Fatalf("with the Pool: %d %s, want 202", answer.Status, errorJSON(t, answer.Err))
	}
	f.service.auction, f.service.auctionWorker = nil, nil
	body, _, _ := makeDefaultPoolSealedCreate(t, f.sealed)
	badForm, _, _ := makePoolSealedCreate(t, f.sealed, "/v1/chat/completions", sealedPoolTestModel, `{"max_price":"0%","finish_within":"2h","on_deadline":"cancel"}`, defaultSealedRequests())
	managed, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	for _, mode := range []string{"off", "test", "accept"} {
		f.service.sealedPoolCreate = mode
		for name, body := range map[string][]byte{"a new create": body, "a repeat of one that was taken": taken, "one whose pool block is not valid": badForm} {
			before := traceAdmission(f.sealedFixture)
			if answer := f.service.CreateSealedAnswer(t.Context(), "owner", body); errorJSON(t, answer.Err) != sealedPoolGateRefusal {
				t.Fatalf("switch %q, %s: %d %s, want %s", mode, name, answer.Status, errorJSON(t, answer.Err), sealedPoolGateRefusal)
			}
			f.requireNothingAsked(t, before)
		}
	}
	// The Pool's clients are the Pool's alone: the other sealed create goes on.
	if answer := f.service.CreateSealedAnswer(t.Context(), "owner", managed); answer.Err != nil || answer.Status != http.StatusAccepted {
		t.Fatalf("a managed create without the Pool: %d %s, want 202", answer.Status, errorJSON(t, answer.Err))
	}
}

// Every value that a sealed create may give makes a job with these terms, for
// every endpoint and grade of the Pool.
func TestSealedPoolCreateTakes(t *testing.T) {
	for _, tc := range []struct {
		endpoint, model, pool string
		bps, seconds          int64
	}{
		{"/v1/chat/completions", "advanced", `{"max_price":"85%","finish_within":"60s","on_deadline":"cancel"}`, 8500, 60},
		{"/v1/responses", "professional", `{"max_price":"0.01%","finish_within":"1m","on_deadline":"cancel","min_privacy":"confidential"}`, 1, 60},
		{"/v1/messages", "efficient", `{"max_price":"10000%","finish_within":"72h","on_deadline":"cancel"}`, 1_000_000, 259200},
		{"/v1/chat/completions", "trustedrouter/advanced", `{"max_price":"112.5%","finish_within":"3d","on_deadline":"cancel"}`, 11250, 259200},
		{"/v1/chat/completions", "trustedrouter/efficient", `{"on_deadline":"cancel","finish_within":"259200s","max_price":"085%"}`, 8500, 259200},
	} {
		t.Run(tc.model+" "+tc.pool, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makePoolSealedCreate(t, f.sealed, tc.endpoint, tc.model, tc.pool, defaultSealedRequests())
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if answer.Err != nil || answer.Status != http.StatusAccepted {
				t.Fatalf("answer = %d %s, want 202", answer.Status, errorJSON(t, answer.Err))
			}
			terms := batchInfo.Header.Pool
			want := format3.PoolTerms{
				OrderID: strings.TrimPrefix(batchInfo.ID, "batch_"), Grade: strings.TrimPrefix(tc.model, "trustedrouter/"),
				LimitBPS: tc.bps, LifetimeSeconds: tc.seconds, OnDeadline: "cancel", MinPrivacy: "confidential",
				MaxPrice: terms.MaxPrice, FinishWithin: terms.FinishWithin,
			}
			aj := loadStoredSealedPoolJob(t, f.sealedFixture, batchInfo.ID)
			if got := aj.storage.job.manifest.Pool; got == nil || *got != want {
				t.Fatalf("the manifest's terms = %+v, want %+v", got, want)
			}
			if h := aj.storage.job; h.endBound != aj.CreatedAt+tc.seconds+25*3600 || h.manifest.DeadlineBound != aj.CreatedAt+tc.seconds+3600 {
				t.Fatalf("created %d: deadline %d, end %d", aj.CreatedAt, h.manifest.DeadlineBound, h.endBound)
			}
			f.requireNoPoolCall(t)
		})
	}
}

// loadStoredSealedPoolJob opens the active record of a sealed Pool job as a
// repeated create does.
func loadStoredSealedPoolJob(t *testing.T, f *sealedFixture, id string) auctionJob {
	t.Helper()
	stored, err := f.store.Get(t.Context(), auctionActiveJobName(id))
	if err != nil {
		t.Fatal(err)
	}
	aj, err := f.service.loadSealedPoolJob(t.Context(), stored)
	if err != nil {
		t.Fatal(err)
	}
	return aj
}

// A sealed create takes a pool object that an ordinary create takes exactly
// when its terms are those that every gateway runs and finishes a sealed Pool
// job with. So no job is accepted that no worker takes.
func TestSealedPoolCreateTakesWhatIsServed(t *testing.T) {
	taken, refused := 0, 0
	for _, life := range []string{"60s", "1m", "90m", "71h", "72h", "3d", "259200s", "259201s", "4321m", "73h", "4d", "28d", "instant"} {
		for _, deadline := range []string{"", `,"on_deadline":"spot"`, `,"on_deadline":"cancel"`} {
			for _, privacy := range []string{"", `,"min_privacy":"confidential"`, `,"min_privacy":"open"`} {
				block := `{"max_price":"85%","finish_within":"` + life + `"` + deadline + privacy + `}`
				cfg, _ := readAuctionPoolBlock(json.RawMessage(block), nil)
				if cfg == nil {
					t.Fatalf("%s is not a pool object", block)
				}
				served := sealedPoolTerms(&format3.PoolTerms{
					LifetimeSeconds: int64(cfg.LifetimeSeconds), OnDeadline: cfg.OnDeadline, MinPrivacy: cfg.MinPrivacy, Instant: cfg.Instant,
				})
				got, apiErr := parseSealedPoolBlock([]byte(block))
				if (got != nil) != served || (apiErr == nil) != served {
					t.Errorf("%s: taken = %v (%s), served = %v", block, got != nil, errorJSON(t, apiErr), served)
				}
				// The header says the same as the pool object that it is made from.
				header := sealedfmt.Header{Model: sealedPoolTestModel, Pool: poolTermsOf(t, block)}
				if _, ok := sealedPoolHeaderTerms("batch_pool_"+strings.Repeat("1", 32), header); ok != served {
					t.Errorf("%s: a header with these terms is taken = %v, served = %v", block, ok, served)
				}
				if served {
					taken++
				} else {
					refused++
				}
			}
		}
	}
	if taken != 7*2 || refused != 13*9-7*2 {
		t.Fatalf("%d taken and %d refused", taken, refused)
	}
}

// An ordinary create checks its pool object as before: the rule about two
// members is asked between on_deadline and min_privacy.
func TestOrdinaryPoolBlockKeepsItsOrder(t *testing.T) {
	for block, want := range map[string]string{
		`{"max_price":"85%","finish_within":"instant","on_deadline":"cancel","min_privacy":"secret"}`: "pool.on_deadline",
		`{"max_price":"85%","finish_within":"instant","on_deadline":"spot","min_privacy":"secret"}`:   "pool.min_privacy",
		`{"max_price":"85%","finish_within":"instant","on_deadline":"later","min_privacy":"secret"}`:  "pool.on_deadline",
	} {
		_, apiErr := parseAuctionPoolBlock(json.RawMessage(block))
		if apiErr == nil || apiErr.Param != want || apiErr.Code != "bad_request" {
			t.Errorf("%s = %s, want bad_request for %s", block, errorJSON(t, apiErr), want)
		}
	}
	if cfg, apiErr := parseAuctionPoolBlock(json.RawMessage(`{"max_price":"85%","finish_within":"instant"}`)); apiErr != nil || !cfg.Instant || cfg.OnDeadline != "spot" {
		t.Fatalf("instant = %+v, %s, want it taken", cfg, errorJSON(t, apiErr))
	}
}

// The sum of the input bounds and the sum of the output caps may each reach
// 2^53 and not pass it, and no sum overflows on the way.
func TestSealedPoolSumPassesAt(t *testing.T) {
	const most = 1 << 53
	type bounds = []trustedrouter.AuctionRequestBound
	for _, tc := range []struct {
		name   string
		bounds bounds
		at     int
		passed bool
	}{
		{"none", nil, 0, false},
		{"both at the limit", bounds{{most, most}}, 0, false},
		{"both at the limit in two", bounds{{most - 1, 1}, {1, most - 1}}, 0, false},
		{"input one over", bounds{{most + 1, 1}}, 0, true},
		{"caps one over", bounds{{1, most + 1}}, 0, true},
		{"input one over in the second", bounds{{most, 1}, {1, 1}}, 1, true},
		{"caps one over in the third", bounds{{1, most - 1}, {1, 1}, {1, 1}}, 2, true},
		{"two whose caps add up to nothing in 64 bits", bounds{{1, math.MaxInt64}, {1, math.MaxInt64}}, 0, true},
		{"many large ones", bounds{{1, most / 2}, {1, most / 2}, {1, math.MaxInt64}, {1, math.MaxInt64}}, 2, true},
	} {
		if at, passed := sealedPoolSumPassesAt(tc.bounds); at != tc.at || passed != tc.passed {
			t.Errorf("%s: at %d, passed %v, want %d, %v", tc.name, at, passed, tc.at, tc.passed)
		}
	}
	if maxSealedPoolSum != most || !strings.HasSuffix(sealedPoolSumMessage, " 9007199254740992") {
		t.Fatalf("limit %d, message %q", maxSealedPoolSum, sealedPoolSumMessage)
	}
}

// openSealedDetail opens the sealed detail of a rejected create as its client
// does.
func openSealedDetail(t *testing.T, f *sealedFixture, answer []byte, batchInfo sealedfmt.Batch, resultKey hpke.PrivateKey) sealedfmt.DetailPlaintext {
	t.Helper()
	detail, err := sealedfmt.DetailFromAnswer(answer)
	if err != nil {
		t.Fatalf("DetailFromAnswer(%s): %v", answer, err)
	}
	shown, err := sealedfmt.OpenValidationDetail(detail, batchInfo, resultKey, f.sealed.signingPublicKey())
	if err != nil {
		t.Fatalf("OpenValidationDetail: %v", err)
	}
	return shown
}

// cappedRequests are requests whose output caps are the given ones.
func cappedRequests(caps ...string) [][]byte {
	requests := make([][]byte, len(caps))
	for i, limit := range caps {
		requests[i] = fmt.Appendf(nil, `{"custom_id":"req-%d","body":{"messages":[{"role":"user","content":"hi"}],"max_tokens":%s}}`, i, limit)
	}
	return requests
}

// Through a whole create: caps that add up to 2^53 are taken, and one more is
// a request that is not valid, named by its index and answered in the sealed
// detail alone. An earlier request that is not valid is named before it, and a
// later one after it, a request that does not decode among them.
func TestSealedPoolCreateSumOfTheCaps(t *testing.T) {
	const half = "4503599627370496"
	for _, tc := range []struct {
		name     string
		requests [][]byte
		index    int64
		rule     string
	}{
		{name: "2^53", requests: cappedRequests(half, "4503599627370495", "1")},
		{name: "one more", requests: cappedRequests(half, half, "1", "1"), index: 2, rule: "batch_too_large"},
		{name: "one request of the largest number", requests: cappedRequests("9223372036854775807"), index: 0, rule: "batch_too_large"},
		{name: "before one that is not valid", requests: cappedRequests(half, half, "1", "0"), index: 2, rule: "batch_too_large"},
		{name: "after one that is not valid", requests: cappedRequests("0", half, half, "1"), index: 0, rule: "bad_request"},
		{name: "before one that does not decode", requests: append(cappedRequests(half, half, "1"), []byte("not json")), index: 2, rule: "batch_too_large"},
		{name: "after one that does not decode", requests: slices.Insert(cappedRequests(half, half, "1"), 0, []byte("not json")), index: 0, rule: "bad_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, resultKey := makePoolSealedCreate(t, f.sealed, "/v1/chat/completions", sealedPoolTestModel, sealedPoolTestBlock, tc.requests)
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if tc.rule == "" {
				if answer.Err != nil || answer.Status != http.StatusAccepted {
					t.Fatalf("answer = %d %s, want 202", answer.Status, errorJSON(t, answer.Err))
				}
				return
			}
			if answer.Err != nil || answer.Status != http.StatusBadRequest {
				t.Fatalf("answer = %d %s, want a sealed rejection", answer.Status, errorJSON(t, answer.Err))
			}
			shown := openSealedDetail(t, f.sealedFixture, answer.Body, batchInfo, resultKey)
			if shown.Index != tc.index || shown.Rule != tc.rule || (tc.rule == "batch_too_large" && shown.Message != sealedPoolSumMessage) {
				t.Fatalf("detail = %+v, want %s at %d", shown, tc.rule, tc.index)
			}
			if bytes.Contains(answer.Body, []byte(tc.rule)) || len(nonHolderStoreNames(f.store)) != 0 {
				t.Fatalf("answer %s, stored %v", answer.Body, nonHolderStoreNames(f.store))
			}
		})
	}
}

// A request that an ordinary Pool create refuses is refused with the same code
// and words, in the sealed detail alone: the answer, the lines and the store
// say nothing of it.
func TestSealedPoolCreateRequestTextIsTodays(t *testing.T) {
	const marker = "SEALEDMARKER9a7c"
	const okay = `{"custom_id":"first","body":{"messages":[{"role":"user","content":"hello"}]}}`
	for name, item := range map[string]string{
		"a provider":               `{"custom_id":"id-` + marker + `","body":{"messages":[],"provider":{"order":["` + marker + `"]}}}`,
		"a key with a capital":     `{"custom_id":"id-` + marker + `","body":{"messages":[],"` + marker + `":1}}`,
		"a safety identifier":      `{"custom_id":"id-` + marker + `","body":{"messages":[],"safety_identifier":"` + marker + `"}}`,
		"two choices":              `{"custom_id":"id-` + marker + `","body":{"messages":[],"n":2}}`,
		"a stored answer":          `{"custom_id":"id-` + marker + `","body":{"messages":[],"store":true}}`,
		"an image":                 `{"custom_id":"id-` + marker + `","body":{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + marker + `"}}]}]}}`,
		"a tool of another kind":   `{"custom_id":"id-` + marker + `","body":{"messages":[],"tools":[{"type":"` + marker + `"}]}}`,
		"no output":                `{"custom_id":"id-` + marker + `","body":{"messages":[],"max_tokens":0}}`,
		"two caps":                 `{"custom_id":"id-` + marker + `","body":{"messages":[],"max_tokens":5,"max_output_tokens":6}}`,
		"another model":            `{"custom_id":"id-` + marker + `","body":{"model":"` + marker + `","messages":[]}}`,
		"streaming":                `{"custom_id":"id-` + marker + `","body":{"messages":[],"stream":true}}`,
		"the first's custom_id":    `{"custom_id":"first","body":{"messages":[{"role":"user","content":"` + marker + `"}]}}`,
		"no body":                  `{"custom_id":"id-` + marker + `"}`,
		"a member that is unknown": `{"custom_id":"id-` + marker + `","body":{},"extra":1}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, today := parseCreate([]byte(`{"endpoint":"/v1/chat/completions","model":"`+sealedPoolTestModel+`","pool":`+sealedPoolTestBlock+`,"requests":[`+okay+`,`+item+`]}`), true)
			if today == nil {
				t.Fatal("an ordinary create takes the request")
			}
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, resultKey := makePoolSealedCreate(t, f.sealed, "/v1/chat/completions", sealedPoolTestModel, sealedPoolTestBlock, [][]byte{[]byte(okay), []byte(item)})
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if answer.Err != nil || answer.Status != http.StatusBadRequest {
				t.Fatalf("answer = %d %s, want a sealed rejection", answer.Status, errorJSON(t, answer.Err))
			}
			shown := openSealedDetail(t, f.sealedFixture, answer.Body, batchInfo, resultKey)
			if shown.Index != 1 || shown.Rule != today.Code || shown.Message != today.Message {
				t.Fatalf("detail = %+v, want index 1 and an ordinary create's %s", shown, errorJSON(t, today))
			}
			if !bytes.HasPrefix(answer.Body, []byte(`{"error":{"code":"sealed_request_rejected","detail":{`)) {
				t.Fatalf("answer = %s", answer.Body)
			}
			for _, said := range []string{marker, today.Code, today.Message} {
				if bytes.Contains(answer.Body, []byte(said)) || strings.Contains(strings.Join(f.logLines(), "\n"), said) {
					t.Errorf("%q is said in the clear: %s, %v", said, answer.Body, f.logLines())
				}
			}
			if stored := nonHolderStoreNames(f.store); len(stored) != 0 {
				t.Errorf("a rejected create stored %v", stored)
			}
			f.requireNoPoolCall(t)
		})
	}
}

// The bound that a create with a pool block is held to before anything is
// opened covers every input that it could store: with and without a cap, for
// every endpoint, whatever the texts hold.
func TestSealedPoolInputBoundHolds(t *testing.T) {
	maker := &sealedRequestMaker{random: rand.New(rand.NewPCG(7, 41))} // #nosec G404 -- fixed test inputs, not a secret.
	owner := trustedrouter.LookupHash("owner")
	endpoints := []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"}
	caps := []string{"", "", `,"max_tokens":1`, `,"max_tokens":9223372036854775807`}
	taken := 0
	var closest float64
	for trial := range 2000 {
		endpoint, model := endpoints[trial%len(endpoints)], []string{"efficient", "trustedrouter/professional"}[trial%2]
		opened := make([][]byte, 1+maker.random.IntN(5))
		req := CreateRequest{Endpoint: endpoint, Model: model, pool: &auctionPoolConfig{MinPrivacy: "confidential"}}
		for i := range opened {
			// Long texts bring an input near to the six bytes for one of the bound,
			// and short ones show what each request adds of its own.
			text := maker.text(maker.random.IntN(30)) + strings.Repeat("<", maker.random.IntN(2)*maker.random.IntN(4000))
			opened[i] = []byte(`{"custom_id":"` + maker.text(maker.random.IntN(3)) + `-` + fmt.Sprint(i) + `","body":{"input":"` + text + `"` + caps[maker.random.IntN(len(caps))] + `}}`)
			item, err := decodeSealedItem(opened[i])
			if err != nil {
				t.Fatalf("trial %d: %q: %v", trial, opened[i], err)
			}
			req.Requests = append(req.Requests, item)
		}
		if apiErr := validateCreate(&req); apiErr != nil {
			continue
		}
		stored, err := marshalSealedInput(owner, req)
		if err != nil {
			t.Fatal(err)
		}
		taken++
		bound := sealedPoolInputBound(owner, endpoint, model, opened)
		if int64(len(stored)) > bound {
			t.Fatalf("trial %d: an input of %d bytes over the bound %d: %s", trial, len(stored), bound, stored)
		}
		closest = max(closest, float64(len(stored))/float64(bound))
	}
	if taken < 1000 || closest < 0.9 {
		t.Fatalf("%d inputs taken, the closest at %.2f of its bound", taken, closest)
	}
	// What each request adds of its own, a cap and two numbers, is counted.
	const least = len(`,"max_tokens":4096`) + len(`[9223372036854775807,9223372036854775807],`)
	many := make([][]byte, 1000)
	if got := sealedPoolInputBound(owner, endpoints[0], "efficient", many) - sealedInputBound(owner, "efficient", many); got < int64(1000*least) {
		t.Fatalf("1000 requests add %d bytes, want at least %d", got, 1000*least)
	}
}

// A Pool job's model is a short word, so no create that fits its own limit gets
// near the limit of the stored input, not even one with the most requests. The
// check of the input's size stays for the day on which one of the two moves.
func TestSealedPoolCreateInputFitsItsLimit(t *testing.T) {
	sealed := make([][]byte, sealedfmt.MaxRequests)
	for i := range sealed {
		sealed[i] = make([]byte, sealedfmt.MaxCreateBytes/len(sealed)+1)
	}
	bound := sealedPoolInputBound(trustedrouter.LookupHash("owner"), "/v1/responses", "trustedrouter/professional", sealed)
	if bound > maxBatchPlaintextBytes || bound < 6*sealedfmt.MaxCreateBytes {
		t.Fatalf("the largest create could store %d bytes, and the limit is %d", bound, maxBatchPlaintextBytes)
	}
}
