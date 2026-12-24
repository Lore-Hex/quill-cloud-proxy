package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The batch route for sealed Pool jobs (docs/design/sealed-pool-orders.md): the
// create for every position of the two switches ("The switch"), and the read of
// a finished job ("Reading").

// The two refusals of such a create as the gateway writes them. The first is
// what the Pool's switch answers, and what every such create was answered
// before there was one. The second is today's create's, which knows no seal
// block.
const (
	sealedPoolRefusalWire = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 162\r\nConnection: close\r\n\r\n" +
		`{"error":{"code":"sealed_pool_unavailable","message":"a sealed create cannot carry a pool block","param":"pool","source":"router","type":"invalid_request_error"}}`
	sealUnknownWire = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 131\r\nConnection: close\r\n\r\n" +
		`{"error":{"code":"bad_request","message":"unknown field \"seal\"","param":"seal","source":"router","type":"invalid_request_error"}}`
)

const sealedPoolRouteBlock = `{"max_price":"85%","finish_within":"2h","on_deadline":"cancel"}`

// sealedRouteCreate is a sealed create as a client sends it, with what the
// client keeps for its reads.
type sealedRouteCreate struct {
	body      []byte
	batch     sealedfmt.Batch
	resultKey hpke.PrivateKey
}

// makeSealedRouteCreate makes a sealed create of count requests, with this pool
// object unless it is empty.
func makeSealedRouteCreate(t *testing.T, bearer, model, pool string, count int) sealedRouteCreate {
	t.Helper()
	var keys [2]hpke.PrivateKey
	for i := range keys {
		var err error
		if keys[i], err = hpke.DHKEM(ecdh.X25519()).GenerateKey(); err != nil {
			t.Fatal(err)
		}
	}
	sealing, result := keys[0].PublicKey().Bytes(), keys[1].PublicKey().Bytes()
	keyID := sha256.Sum256(append([]byte(sealedfmt.SuiteX25519), sealing...))
	header := sealedfmt.Header{
		Suite: sealedfmt.SuiteX25519, KeyID: hex.EncodeToString(keyID[:16]), Endpoint: "/v1/chat/completions", Model: model,
		Count: int64(count), Owner: trustedrouter.LookupHash(bearer), ResultSuite: sealedfmt.SuiteX25519, ResultKey: result,
	}
	plain := make([][]byte, count)
	for i := range plain {
		plain[i] = fmt.Appendf(nil, `{"custom_id":"item-%d","body":{"messages":[]}}`, i)
	}
	var object []byte
	if pool != "" {
		terms, err := sealedfmt.PoolTermsFromCreate([]byte(pool))
		if err != nil {
			t.Fatal(err)
		}
		header.Pool, object = &terms, []byte(pool)
	}
	enc, requests, err := sealedfmt.SealCreate(header, sealing, plain)
	if err != nil {
		t.Fatal(err)
	}
	headerBytes, err := header.Encode()
	if err != nil {
		t.Fatal(err)
	}
	batch, err := sealedfmt.NewBatch(headerBytes, enc)
	if err != nil {
		t.Fatal(err)
	}
	body, err := sealedfmt.EncodeCreate(header.Endpoint, header.Model, sealedfmt.SealBlock{
		Suite: header.Suite, KeyID: header.KeyID, Enc: enc, SealID: header.SealID,
		ResultSuite: header.ResultSuite, ResultKey: header.ResultKey, Count: header.Count,
	}, object, requests)
	if err != nil {
		t.Fatal(err)
	}
	return sealedRouteCreate{body: body, batch: batch, resultKey: keys[1]}
}

// poolThatIsNotAsked are the Pool's clients of a gateway whose create must not
// call them: every call stops the test.
type poolThatIsNotAsked struct {
	batchapi.AuctionOrderClient
	batchapi.AuctionGrantClient
	batchapi.AuctionGrantExecutor
}

// serveSealedPoolGateway makes a batch service whose keys are of this
// workspace the gateway's, with the Pool's switch at mode. It holds no keys to
// open a sealed create with, so one that is let in is answered so.
func serveSealedPoolGateway(t *testing.T, workspace, mode string) *batchapi.Service {
	t.Helper()
	pool := poolThatIsNotAsked{}
	service, err := batchapi.New(batchapi.Options{
		Store: newRouteBatchStore(), Protector: routeBatchProtector{}, Keys: workspaceKeys{workspace},
		Executor: routeBatchExecutor{}, WorkerID: "route-test", PollInterval: time.Hour,
		Auction: &batchapi.AuctionOptions{Orders: pool, Grants: pool, Executor: pool, Route: trustedrouter.ConfidentialAuctionRoute},

		SealedFanOutModel:   sealedFanOutModel,
		SealedTestWorkspace: func(id string) bool { return id == "the test workspace" },
		SealedPoolCreate:    mode,
	})
	if err != nil {
		t.Fatal(err)
	}
	batchGateway = service
	return service
}

// The switch for sealed creates is asked first: whom it leaves out is answered
// as today, wherever the Pool's switch stands. Whom only the Pool's leaves out
// gets the refusal that every such create got before, to the byte. Anyone else
// gets as far as a managed create does.
func TestServeSealedPoolCreate(t *testing.T) {
	previous := batchGateway
	t.Cleanup(func() { batchGateway = previous })
	body := makeSealedRouteCreate(t, "owner-key", "trustedrouter/professional", sealedPoolRouteBlock, 1).body
	managed := makeSealedRouteCreate(t, "owner-key", "openai/gpt-4o-mini", "", 1).body
	taken := 0
	for _, create := range []string{"off", "test", "accept"} {
		for _, pool := range []string{"off", "test", "accept", "", "on", "TEST"} {
			for _, workspace := range []string{"the test workspace", "another workspace", ""} {
				service := serveSealedPoolGateway(t, workspace, pool)
				var got, today, asManaged bytes.Buffer
				answered := serveSealedCreate(t.Context(), &got, create, "owner-key", body)
				if create == "off" {
					if answered || got.Len() != 0 {
						t.Errorf("create %q, pool %q, %q: answered %q", create, pool, workspace, got.String())
					}
					continue
				}
				created, apiErr := service.Create(t.Context(), "owner-key", body)
				writeCreatedBatch(&today, created, apiErr)
				if today.String() != sealUnknownWire {
					t.Fatalf("today's create answers %q", today.String())
				}
				ofTheTest := workspace == "the test workspace"
				want := sealedPoolRefusalWire
				switch {
				case create == "test" && !ofTheTest:
					want = sealUnknownWire
				case pool == "accept", pool == "test" && ofTheTest:
					taken++
					serveSealedCreate(t.Context(), &asManaged, create, "owner-key", managed)
					want = asManaged.String()
					if !strings.HasPrefix(want, "HTTP/1.1 503 ") || !strings.Contains(want, `"code":"sealing_key_unavailable"`) {
						t.Fatalf("a managed create is answered %q", want)
					}
				}
				if !answered || got.String() != want {
					t.Errorf("create %q, pool %q, %q:\n got %q\nwant %q", create, pool, workspace, got.String(), want)
				}
			}
		}
	}
	// Under "test" the test workspace at "test" and "accept"; under "accept"
	// the test workspace at "test", and all three at "accept".
	if taken != 6 {
		t.Fatalf("%d combinations take one, want 6", taken)
	}

	if sealedCreateMode != "accept" || sealedPoolCreateMode != "accept" {
		t.Fatalf("the switches are at %q and %q: what the route of this build answers has changed", sealedCreateMode, sealedPoolCreateMode)
	}
	for _, caller := range []struct {
		workspace string
		taken     bool
	}{{"the test workspace", true}, {"another workspace", true}} {
		serveSealedPoolGateway(t, caller.workspace, sealedPoolCreateMode)
		route := func(body []byte) string {
			var answer bytes.Buffer
			if !maybeServeBatchRoute(t.Context(), &answer, http.MethodPost, "/api/beta/batches", body, "owner-key", batchapi.SealedReadHeaders{}) {
				t.Fatal("the route does not take a create")
			}
			return answer.String()
		}
		want := sealedPoolRefusalWire
		if caller.taken {
			// As far as a managed create gets on a gateway without the keys.
			if want = route(managed); !strings.Contains(want, `"code":"sealing_key_unavailable"`) {
				t.Fatalf("the route answers a managed create with %q", want)
			}
		}
		if got := route(body); got != want {
			t.Errorf("the route answers %q with %q, want %q", caller.workspace, got, want)
		}
	}
}

// The grades of the Pool are not models that fan out, so the rule that refuses
// those refuses no Pool job that an ordinary create would take.
func TestSealedPoolCreateTakesEveryGrade(t *testing.T) {
	previous := batchGateway
	t.Cleanup(func() { batchGateway = previous })
	serveSealedPoolGateway(t, "the test workspace", "accept")
	for _, grade := range []string{"advanced", "professional", "efficient"} {
		for _, model := range []string{grade, "trustedrouter/" + grade} {
			if sealedFanOutModel(model) {
				t.Errorf("%s is taken for a model that fans out", model)
			}
			var got bytes.Buffer
			serveSealedCreate(t.Context(), &got, "accept", "owner-key", makeSealedRouteCreate(t, "owner-key", model, sealedPoolRouteBlock, 1).body)
			if !strings.Contains(got.String(), `"code":"sealing_key_unavailable"`) {
				t.Errorf("%s: answered %q", model, got.String())
			}
		}
	}
	var got bytes.Buffer
	serveSealedCreate(t.Context(), &got, "accept", "owner-key", makeSealedRouteCreate(t, "owner-key", polyphemusModel, sealedPoolRouteBlock, 1).body)
	if strings.Contains(got.String(), "sealing_key_unavailable") || !strings.HasPrefix(got.String(), "HTTP/1.1 400 ") {
		t.Errorf("a model that fans out: answered %q", got.String())
	}
}

// The route writes a finished sealed Pool job as it writes a managed one, and
// the client's checks accept it: each item's answer is of the run that the
// summary names. No switch has a say in it, and nor has the Pool. This gateway
// takes no sealed create with a pool block, has none of the Pool's clients and
// holds no keys.
func TestServeSealedReadOfAPoolJob(t *testing.T) {
	previous := batchGateway
	t.Cleanup(func() { batchGateway = previous })
	store := newRouteBatchStore()
	service, err := batchapi.New(batchapi.Options{
		Store: store, Protector: routeBatchProtector{}, Keys: routeBatchKeys{}, Executor: routeBatchExecutor{},
		WorkerID: "route-test", PollInterval: time.Hour, SealedPoolCreate: "off",
	})
	if err != nil {
		t.Fatal(err)
	}
	batchGateway = service

	runs := []string{"7-2", "12-1", "7-2"}
	create := makeSealedRouteCreate(t, "owner-key", "trustedrouter/professional", sealedPoolRouteBlock, len(runs))
	id, header := create.batch.ID, create.batch.Header
	signingPublic, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(message []byte) ([]byte, error) { return ed25519.Sign(signingKey, message), nil }
	var epoch format3.EpochID
	copy(epoch[:], "route-read-epoch")
	put := func(name string, nameErr error, data []byte, dataErr error) {
		t.Helper()
		if nameErr != nil || dataErr != nil {
			t.Fatal(nameErr, dataErr)
		}
		if _, err := store.Put(t.Context(), name, data, batchapi.PutCondition{}); err != nil {
			t.Fatal(err)
		}
	}
	for i, run := range runs {
		answer, err := sealedfmt.SealAnswer(header.ResultSuite, header.ResultKey, id, create.batch.HeaderHash, int64(i), header.Count,
			run, fmt.Appendf(nil, `{"custom_id":"item-%d"}`, i), sign)
		if err != nil {
			t.Fatal(err)
		}
		stored, dataErr := answer.EncodeStored(format3.Artifact{Epoch: epoch, Ciphertext: make([]byte, format3.TagSize+8)})
		name, nameErr := sealedfmt.AnswerName(id, int64(i), run)
		put(name, nameErr, stored, dataErr)
	}
	now := time.Now().Unix()
	summary, dataErr := sealedfmt.MakeSummary(sealedfmt.Summary{
		BatchID: id, HeaderHash: create.batch.HeaderHash, Epoch: epoch,
		Status: sealedfmt.StatusCompleted, Count: header.Count, Completed: header.Count,
		CreatedAt: now - 7200, FinalizedAt: now - 1800, EndedAt: now - 3600,
		Kept: []sealedfmt.Kept{{Run: "7-2", Items: "0,2"}, {Run: "12-1", Items: "1"}},
	}, sign)
	name, nameErr := sealedfmt.SummaryName(id)
	put(name, nameErr, summary, dataErr)

	var wire bytes.Buffer
	value, enc := create.batch.ReadHeaders()
	if !maybeServeBatchRoute(t.Context(), &wire, http.MethodGet, "/api/beta/batches/"+id, nil, "owner-key",
		batchapi.SealedReadHeaders{Header: value, Enc: enc, Sent: true}) {
		t.Fatal("the batch route did not serve the read")
	}
	response, err := http.ReadResponse(bufio.NewReader(&wire), nil)
	if err != nil {
		t.Fatalf("the answer is not an HTTP response: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("answer = %d %s, %v", response.StatusCode, body, err)
	}
	final, answers, err := sealedfmt.ReadResponseParts(body)
	if err != nil {
		t.Fatalf("a client reads %s: %v", body, err)
	}
	opened, err := sealedfmt.CheckFinished(final, answers, create.batch, epoch, create.resultKey, signingPublic)
	if err != nil || len(opened) != len(runs) {
		t.Fatalf("the client's checks: %d answers, %v", len(opened), err)
	}
	for i, answer := range opened {
		if want := fmt.Sprintf(`{"custom_id":"item-%d"}`, i); answer.Run != runs[i] || string(answer.Plaintext) != want {
			t.Errorf("answer %d is %s of run %s, want %s of run %s", i, answer.Plaintext, answer.Run, want, runs[i])
		}
	}
}

// The batch service learns the Pool's switch in one place: main hands it the
// constant, by its name, when it builds the service. Nothing else names the
// constant or the option.
func TestSealedPoolCreateSwitchHandedOver(t *testing.T) {
	requireAuctionGrantReferences(t, []auctionGrantReference{
		{name: "sealedPoolCreateMode", file: "cmd/enclave/main.go", function: "main"},
		{name: "sealedPoolCreateMode", file: "cmd/enclave/sealed_create_config.go", function: "package level"},
		{name: "SealedPoolCreate", file: "cmd/enclave/main.go", function: "main"},
		{name: "SealedPoolCreate", file: "internal/batch/service.go", function: "New"},
		{name: "SealedPoolCreate", file: "internal/batch/service.go", function: "package level"},
	}, "sealedPoolCreateMode", "SealedPoolCreate")
	source, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	options, handed := 0, 0
	ast.Inspect(source, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if kind, ok := literal.Type.(*ast.SelectorExpr); !ok || kind.Sel.Name != "Options" {
			return true
		}
		options++
		for _, element := range literal.Elts {
			pair, ok := element.(*ast.KeyValueExpr)
			if !ok {
				t.Error("the batch service's options are built without field names")
				continue
			}
			if key, ok := pair.Key.(*ast.Ident); ok && key.Name == "SealedPoolCreate" {
				if value, ok := pair.Value.(*ast.Ident); ok && value.Name == "sealedPoolCreateMode" {
					handed++
				}
			}
		}
		return true
	})
	if options != 1 || handed != 1 {
		t.Fatalf("main.go builds batchapi.Options %d times and hands sealedPoolCreateMode over %d times, want once each", options, handed)
	}
}

// A sealed Pool job's work is started by the create that wrote its record, in
// one place. Everything else that begins work on such a job finds it.
func TestSealedPoolJobIsStartedByItsCreate(t *testing.T) {
	var calls []string
	for _, reference := range auctionGrantReferences(t, "startSealedPoolJob") {
		if reference.function != "startSealedPoolJob" {
			calls = append(calls, reference.String())
		}
	}
	want := "startSealedPoolJob in internal/batch/storage_create_sealed.go (createSealedPermitted)"
	if len(calls) != 1 || calls[0] != want {
		t.Fatalf("startSealedPoolJob is called from %q, want %q", calls, want)
	}

	// It is handed the record that this create wrote and the job in it. A
	// create that found the job has no such record (sealedJob.stored).
	file, err := parser.ParseFile(token.NewFileSet(), "../../internal/batch/storage_create_sealed.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var starts []string
	ast.Inspect(file, func(node ast.Node) bool {
		branch, ok := node.(*ast.IfStmt)
		if !ok || types.ExprString(branch.Cond) != `created.pool != nil && created.stored.Name != ""` {
			return true
		}
		ast.Inspect(branch.Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok && strings.HasSuffix(types.ExprString(call.Fun), ".startSealedPoolJob") {
				starts = append(starts, types.ExprString(call))
			}
			return true
		})
		return false
	})
	if len(starts) != 1 || starts[0] != "s.startSealedPoolJob(created.stored, *created.pool)" {
		t.Fatalf("a create that wrote the record calls %q", starts)
	}
}
