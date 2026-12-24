package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The accepted create of a sealed Pool job (docs/design/sealed-pool-orders.md,
// "Accepted by its record, as every sealed job"): what it stores and answers,
// what a repeat is answered in every state of the job, and what becomes of an
// attempt that stopped on its way.

var errPoolStoreStopped = errors.New("store: connection reset")

// sealedPoolJobOf is the first record of the job that a create of batchInfo at
// createdAt makes.
func sealedPoolJobOf(t *testing.T, batchInfo sealedfmt.Batch, createdAt int64) auctionJob {
	t.Helper()
	h := batchInfo.Header
	block, err := json.Marshal(map[string]string{
		"max_price": h.Pool.MaxPrice, "finish_within": h.Pool.FinishWithin, "on_deadline": h.Pool.OnDeadline, "min_privacy": h.Pool.MinPrivacy,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, apiErr := parseAuctionPoolBlock(block)
	if apiErr != nil {
		t.Fatalf("%s: %s", block, errorJSON(t, apiErr))
	}
	req := CreateRequest{Endpoint: h.Endpoint, Model: h.Model, Requests: make([]Request, h.Count), pool: cfg}
	return newSealedPoolJob(batchInfo.ID, h.Owner, req, time.Unix(createdAt, 0))
}

func sealOfCreate(batchInfo sealedfmt.Batch) sealedfmt.ManifestSeal {
	return sealedfmt.ManifestSeal{
		HeaderHash: batchInfo.HeaderHash, ResultSuite: batchInfo.Header.ResultSuite, ResultKey: batchInfo.Header.ResultKey,
	}
}

// putSealedPoolManifest stores the manifest of the job aj under the fixture's
// epoch, as changed, and returns the job's context.
func putSealedPoolManifest(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch, aj auctionJob, change func(*sealedfmt.Manifest)) *heldJob {
	t.Helper()
	m := sealedPoolManifest(aj, heldTestEpoch, sealOfCreate(batchInfo))
	if change != nil {
		change(&m)
	}
	name := auctionManifestObjectName(aj.ID)
	data, h, err := f.service.storage.protector.sealSealedManifest(m, name)
	if err != nil {
		t.Fatal(err)
	}
	putUnseen(f.store, name, data)
	return h
}

// putSealedPoolRecord stores aj under name in the context h, and returns the
// stored bytes.
func putSealedPoolRecord(t *testing.T, f *sealedFixture, h *heldJob, name string, aj auctionJob) []byte {
	t.Helper()
	plain, err := json.Marshal(aj)
	if err != nil {
		t.Fatal(err)
	}
	data, err := f.service.storage.protector.sealRecord(h, name, plain)
	if err != nil {
		t.Fatal(err)
	}
	putUnseen(f.store, name, data)
	return data
}

// storedPoolInput is the opened input of a sealed Pool job.
func storedPoolInput(t *testing.T, f *sealedFixture, id string) []byte {
	t.Helper()
	aj := loadStoredSealedPoolJob(t, f, id)
	name := auctionInputObjectName(id)
	input, ok := f.store.object(name)
	if !ok {
		t.Fatal("no input")
	}
	plain, err := f.service.storage.protector.open(t.Context(), aj.storage.job, name, input.data)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

// answeredBatch checks the receipt of an answer to a create as its client does
// and returns the answer's batch object.
func answeredBatch(t *testing.T, f *sealedFixture, body []byte, batchInfo sealedfmt.Batch) (Batch, [sealedfmt.SignatureSize]byte) {
	t.Helper()
	receipt, err := sealedfmt.CheckHandedOn(body, batchInfo, f.sealed.signingPublicKey())
	if err != nil {
		t.Fatalf("CheckHandedOn(%s): %v", body, err)
	}
	var b Batch
	if err := json.Unmarshal(body, &b); err != nil {
		t.Fatal(err)
	}
	return b, receipt
}

func createdLines(f *sealedFixture) []string {
	var created []string
	for _, line := range f.logLines() {
		if strings.HasPrefix(line, "batch.sealed_created ") {
			created = append(created, line)
		}
	}
	return created
}

// A sealed create with a pool block stores a manifest, an input and a record
// under the Pool's names, answers 202 with an ordinary Pool job's batch object
// and a receipt, and calls nothing of the Pool: the order is registered by the
// job's work. The same create sent again is answered 200 with the same receipt
// and stores nothing.
func TestSealedPoolCreateNewJobAndRepeat(t *testing.T) {
	f := newSealedPoolCreateFixture(t, "accept")
	body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
	clearStoreActivity(f.store)

	first := f.service.CreateSealedAnswer(t.Context(), "owner", body)
	if first.Err != nil || first.Status != http.StatusAccepted || first.Unheld != nil {
		t.Fatalf("answer = %d %s, want 202", first.Status, errorJSON(t, first.Err))
	}
	if len(f.service.wake) != 0 {
		t.Fatal("the worker of managed jobs was woken for a Pool job")
	}
	_, receipt := answeredBatch(t, f.sealedFixture, first.Body, batchInfo)
	id, order := batchInfo.ID, strings.TrimPrefix(batchInfo.ID, "batch_")
	want := `{"id":"` + id + `","object":"batch","endpoint":"/v1/chat/completions","model":"trustedrouter/professional",` +
		`"completion_window":"2h","status":"validating","created_at":1800000000,"finalized_at":null,` +
		`"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,` +
		`"pool":{"max_price":"85%","finish_within":"2h","on_deadline":"cancel","min_privacy":"confidential","order_id":"` + order + `"},` +
		`"sealed":true,"seal":{`
	if !bytes.HasPrefix(first.Body, []byte(want)) {
		t.Fatalf("answer = %s\nwant %s...", first.Body, want)
	}
	// An ordinary Pool job of the same terms shows the same.
	ordinary := sealedPoolJobOf(t, batchInfo, 1800000000)
	ordinary.Sealed, ordinary.EndBound = false, nil
	asOrdinary, err := json.Marshal(ordinary.publicBatch())
	if err != nil || !bytes.HasPrefix(first.Body, append(asOrdinary[:len(asOrdinary)-1:len(asOrdinary)-1], `,"sealed":true,"seal":{`...)) {
		t.Fatalf("answer = %s\nan ordinary Pool job shows %s, %v", first.Body, asOrdinary, err)
	}

	names := []string{auctionActiveJobName(id), auctionInputObjectName(id), auctionManifestObjectName(id)}
	slices.Sort(names)
	if got := nonHolderStoreNames(f.store); !slices.Equal(got, names) {
		t.Fatalf("stored %v, want %v", got, names)
	}
	// The record comes last. Each object is written once, and only where there
	// is none.
	wantPuts := []string{auctionManifestObjectName(id), auctionInputObjectName(id), auctionActiveJobName(id)}
	if !slices.Equal(f.store.puts, wantPuts) || !slices.Equal(f.store.conditions, []int64{0, 0, 0}) {
		t.Fatalf("writes %v under %v, want %v under 0", f.store.puts, f.store.conditions, wantPuts)
	}
	aj := loadStoredSealedPoolJob(t, f.sealedFixture, id)
	h := aj.storage.job
	if !aj.Sealed || aj.State != auctionStateRegistering || aj.Status != StatusValidating || aj.Ending != nil ||
		aj.CreatedAt != 1800000000 || aj.ExpiresAt != 1800000000+7200 || aj.EndBound == nil || *aj.EndBound != 1800000000+7200+25*3600 ||
		h.schema != sealedfmt.RecordSchema || h.epoch != heldTestEpoch || h.seal.HeaderHash != batchInfo.HeaderHash ||
		!bytes.Equal(h.seal.ResultKey, batchInfo.Header.ResultKey) || !sealedPoolContext(h) {
		t.Fatalf("record = %+v\ncontext = %+v", aj, h)
	}
	// An input bound is the length of the request's body as it is stored.
	wantInput := `{"api_key_lookup_hash":"` + trustedrouter.LookupHash("owner") + `","requests":[` +
		`{"custom_id":"req-0","body":{"max_tokens":4096,"messages":[{"role":"user","content":"zero"}],"model":"trustedrouter/professional"}},` +
		`{"custom_id":"req-1","body":{"max_tokens":4096,"messages":[{"role":"user","content":"one"}],"model":"trustedrouter/professional"}}],` +
		`"bounds":[[102,4096],[101,4096]]}`
	if got := storedPoolInput(t, f.sealedFixture, id); string(got) != wantInput {
		t.Fatalf("input = %s\nwant %s", got, wantInput)
	}
	line := `batch.sealed_created id="` + id + `" epoch=` + heldTestEpoch.String() + ` count=2 kind=pool`
	if got := f.logLines(); !slices.Equal(got, []string{line}) {
		t.Fatalf("logs = %q, want %q", got, line)
	}

	clearStoreActivity(f.store)
	again := f.service.CreateSealedAnswer(t.Context(), "owner", body)
	if again.Err != nil || again.Status != http.StatusOK || !again.Held() || again.Unheld == nil {
		t.Fatalf("sent again: %d %s, want a 200 that needs its permission", again.Status, errorJSON(t, again.Err))
	}
	if !bytes.Equal(again.Body, first.Body) {
		t.Fatalf("sent again: %s\nwant %s", again.Body, first.Body)
	}
	if _, second := answeredBatch(t, f.sealedFixture, again.Body, batchInfo); second != receipt {
		t.Fatal("sent again: another receipt")
	}
	if len(f.store.puts)+len(f.store.deletes) != 0 || !slices.Equal(f.logLines(), []string{line}) {
		t.Fatalf("sent again: writes %v, deletes %v, logs %q", f.store.puts, f.store.deletes, f.logLines())
	}
	f.requireNoPoolCall(t)
}

// The input of a sealed Pool job is an ordinary Pool job's for the same
// requests, byte for byte: the same normalized bodies and the same bounds, for
// every endpoint.
func TestSealedPoolCreateStoresAnOrdinaryJobsInput(t *testing.T) {
	requests := []string{
		`{"custom_id":"a","body":{"messages":[{"role":"user","content":"<b> & \"c\" "}]}}`,
		`{ "custom_id" : "b", "body" : { "max_tokens" : 7, "messages" : [ ] , "temperature":0.50 } }`,
		`{"body":{"model":"professional","tools":[{"type":"function","function":{"name":"f"}}],"stream":false},"custom_id":"c"}`,
	}
	for _, endpoint := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
		t.Run(endpoint, func(t *testing.T) {
			store := newRecordingObjectStore(nil)
			now := time.Unix(1800000000, 0).UTC()
			orders := &fakeAuctionOrders{registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return &trustedrouter.AuctionOrderRegisterResult{OrderID: req.OrderID, Status: "new", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), WorkspaceID: "ws"}, nil
			}}
			ordinary := newTestAuctionService(t, store, orders, func() time.Time { return now }, nil)
			ordinary.keys = allowKeys{"owner": true}
			batch, apiErr := ordinary.Create(t.Context(), "owner", []byte(`{"endpoint":"`+endpoint+`","model":"professional","pool":`+sealedPoolTestBlock+`,"requests":[`+strings.Join(requests, ",")+`]}`))
			if apiErr != nil {
				t.Fatalf("an ordinary create: %s", errorJSON(t, apiErr))
			}
			stored, err := store.Get(t.Context(), auctionInputObjectName(batch.ID))
			if err != nil {
				t.Fatal(err)
			}
			opened, err := ordinary.protector.Open(t.Context(), batch.ID, "input", stored.Data)
			if err != nil {
				t.Fatal(err)
			}

			f := newSealedPoolCreateFixture(t, "accept")
			plain := make([][]byte, len(requests))
			for i, request := range requests {
				plain[i] = []byte(request)
			}
			body, batchInfo, _ := makePoolSealedCreate(t, f.sealed, endpoint, "professional", sealedPoolTestBlock, plain)
			if answer := f.service.CreateSealedAnswer(t.Context(), "owner", body); answer.Err != nil || answer.Status != http.StatusAccepted {
				t.Fatalf("answer = %d %s", answer.Status, errorJSON(t, answer.Err))
			}
			if got := storedPoolInput(t, f.sealedFixture, batchInfo.ID); !bytes.Equal(got, opened) || !bytes.Contains(got, []byte(`"bounds":[[`)) {
				t.Fatalf("a sealed job's input:\n%s\nan ordinary job's:\n%s", got, opened)
			}
		})
	}
}

// writeSealedCreate returns what the work on a Pool job starts from, which the
// create hands to startSealedPoolJob after an acknowledged write: the job with
// its checked context, and the record exactly as it is stored.
func TestSealedPoolCreateHandsTheJobOver(t *testing.T) {
	f := newSealedPoolCreateFixture(t, "accept")
	_, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
	cfg, apiErr := parseSealedPoolBlock([]byte(sealedPoolTestBlock))
	if apiErr != nil {
		t.Fatal(errorJSON(t, apiErr))
	}
	req := CreateRequest{Endpoint: batchInfo.Header.Endpoint, Model: batchInfo.Header.Model, pool: cfg}
	for i := range batchInfo.Header.Count {
		req.Requests = append(req.Requests, Request{CustomID: fmt.Sprint(i), Body: json.RawMessage(`{"messages":[]}`)})
	}
	if apiErr := validateCreate(&req); apiErr != nil {
		t.Fatal(errorJSON(t, apiErr))
	}
	payload, err := marshalSealedInput(batchInfo.Header.Owner, req)
	if err != nil {
		t.Fatal(err)
	}
	epochs := sealedAnswerEpochs{create: heldTestEpoch}
	created, wrote, apiErr, _ := f.service.writeSealedCreate(t.Context(), batchInfo, &epochs, 1800000000, req, payload)
	if apiErr != nil || !wrote || created.pool == nil {
		t.Fatalf("created = %+v, wrote %v, %s", created, wrote, errorJSON(t, apiErr))
	}
	name := auctionActiveJobName(batchInfo.ID)
	object, _ := f.store.object(name)
	if created.stored.Name != name || created.stored.Generation != object.generation || !bytes.Equal(created.stored.Data, object.data) {
		t.Fatalf("the record handed over is %q at %d, stored at %d", created.stored.Name, created.stored.Generation, object.generation)
	}
	aj := *created.pool
	if !sealedPoolJob(aj) || aj.ID != batchInfo.ID || aj.State != auctionStateRegistering || aj.storage.protector != f.service.storage.protector {
		t.Fatalf("the job handed over = %+v", aj)
	}
	loaded, err := f.service.loadSealedPoolJob(t.Context(), created.stored)
	if err != nil {
		t.Fatal(err)
	}
	loaded.storage, aj.storage = nil, nil
	if got, want := fmt.Sprintf("%+v", mustJSON(t, aj)), fmt.Sprintf("%+v", mustJSON(t, loaded)); got != want {
		t.Fatalf("the job handed over is %s, and stored is %s", got, want)
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	text, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// A create that stopped at any of its writes, whether the write was made or
// not, leaves nothing that a later one cannot go on from. The same create sent
// again makes the one job there is: with the time and the bounds of the
// manifest that stands, and with nothing written twice.
func TestSealedPoolCreateAfterAStopAtEveryWrite(t *testing.T) {
	const first, second = int64(1800000000), int64(1800000090)
	for _, tc := range []struct {
		name string
		at   func(jobNames) string
		// made says that the write was made and only its answer was lost.
		made bool
		err  error
		// status and code are the answer of the create that stopped.
		status int
		code   string
		// names says that the answer names the batch, as for a write whose
		// outcome is not known.
		names bool
		// again is the status of the same create sent again, and created the
		// time of the job.
		again   int
		created int64
		// puts are the writes of the create sent again.
		puts func(jobNames) []string
	}{
		{name: "before the manifest", at: func(n jobNames) string { return n.manifest }, err: errPoolStoreStopped,
			status: 503, code: "batch_unavailable", again: 202, created: second,
			puts: func(n jobNames) []string { return []string{n.manifest, n.input, n.active} }},
		{name: "after the manifest", at: func(n jobNames) string { return n.manifest }, made: true, err: errPoolStoreStopped,
			status: 503, code: "batch_unavailable", again: 202, created: first,
			puts: func(n jobNames) []string { return []string{n.input, n.active} }},
		{name: "before the input", at: func(n jobNames) string { return n.input }, err: errPoolStoreStopped,
			status: 503, code: "batch_unavailable", again: 202, created: first,
			puts: func(n jobNames) []string { return []string{n.input, n.active} }},
		{name: "after the input", at: func(n jobNames) string { return n.input }, made: true, err: errPoolStoreStopped,
			status: 503, code: "batch_unavailable", again: 202, created: first,
			puts: func(n jobNames) []string { return []string{n.active} }},
		{name: "the record is refused", at: func(n jobNames) string { return n.active }, err: refusedGCSPut{errors.New("403")},
			status: 503, code: "batch_unavailable", again: 202, created: first,
			puts: func(n jobNames) []string { return []string{n.active} }},
		{name: "before the record", at: func(n jobNames) string { return n.active }, err: errPoolStoreStopped,
			status: 503, code: "batch_unavailable", names: true, again: 202, created: first,
			puts: func(n jobNames) []string { return []string{n.active} }},
		// A write that is confirmed by reading is a job that exists: 200.
		{name: "after the record", at: func(n jobNames) string { return n.active }, made: true, err: errPoolStoreStopped,
			status: 200, again: 200, created: first,
			puts: func(jobNames) []string { return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			names := jobNamesOf(batchInfo.ID)
			stop := func(name string) error {
				if name == tc.at(names) {
					return tc.err
				}
				return nil
			}
			if tc.made {
				f.store.afterPut = stop
			} else {
				f.store.beforePut = stop
			}
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if tc.status == http.StatusOK {
				if answer.Err != nil || answer.Status != http.StatusOK || !answer.Held() {
					t.Fatalf("the create that stopped: %d %s, want 200", answer.Status, errorJSON(t, answer.Err))
				}
				answeredBatch(t, f.sealedFixture, answer.Body, batchInfo)
			} else if answer.Err == nil || answer.Err.Status != tc.status || answer.Err.Code != tc.code || strings.Contains(answer.Err.Message, batchInfo.ID) != tc.names {
				t.Fatalf("the create that stopped: %d %s, want %d %s, the batch named %v", answer.Status, errorJSON(t, answer.Err), tc.status, tc.code, tc.names)
			}
			// Only an acknowledged write has the line.
			if lines := createdLines(f.sealedFixture); len(lines) != 0 {
				t.Fatalf("lines of the create that stopped: %q", lines)
			}
			f.store.beforePut, f.store.afterPut = nil, nil
			f.clocks.advance(90 * time.Second)
			clearStoreActivity(f.store)

			answer = f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if answer.Err != nil || answer.Status != tc.again {
				t.Fatalf("sent again: %d %s, want %d", answer.Status, errorJSON(t, answer.Err), tc.again)
			}
			shown, _ := answeredBatch(t, f.sealedFixture, answer.Body, batchInfo)
			if shown.CreatedAt != tc.created || shown.Status != StatusValidating {
				t.Fatalf("sent again: created %d, %s, want %d", shown.CreatedAt, shown.Status, tc.created)
			}
			var puts []string
			for _, name := range f.store.puts {
				if !strings.Contains(name, "/holders/") {
					puts = append(puts, name)
				}
			}
			if want := tc.puts(names); !slices.Equal(puts, want) || len(f.store.deletes) != 0 {
				t.Fatalf("sent again: writes %v, deletes %v, want writes %v", puts, f.store.deletes, want)
			}
			if lines := createdLines(f.sealedFixture); (len(lines) == 1) != (tc.again == http.StatusAccepted) {
				t.Fatalf("sent again: lines %q", lines)
			}
			aj := loadStoredSealedPoolJob(t, f.sealedFixture, batchInfo.ID)
			if h := aj.storage.job; aj.CreatedAt != tc.created || h.manifest.CreatedAt != tc.created ||
				aj.ExpiresAt != tc.created+7200 || *aj.EndBound != tc.created+7200+25*3600 || h.endBound != *aj.EndBound {
				t.Fatalf("the job: record %+v, manifest %+v", aj, h.manifest)
			}
			if got := storedPoolInput(t, f.sealedFixture, batchInfo.ID); !bytes.Contains(got, []byte(`"bounds":[[102,4096],[101,4096]]`)) {
				t.Fatalf("the job's input: %s", got)
			}
			// And once more, at the end of every way: the job that there is.
			if last := f.service.CreateSealedAnswer(t.Context(), "owner", body); last.Err != nil || last.Status != http.StatusOK || !bytes.Equal(last.Body, answer.Body) {
				t.Fatalf("sent a third time: %d %s %s", last.Status, errorJSON(t, last.Err), last.Body)
			}
			f.requireNoPoolCall(t)
		})
	}
}

// The same create sent twice at once makes one job, wherever the second one
// overtakes the first: the one whose write of the record was acknowledged is
// answered 202, and the other 200, both for that one job and with the same
// receipt.
func TestSealedPoolCreateTwiceAtOnce(t *testing.T) {
	for step, at := range map[string]func(jobNames) string{
		"before the manifest": func(n jobNames) string { return n.manifest },
		"before the input":    func(n jobNames) string { return n.input },
		"before the record":   func(n jobNames) string { return n.active },
	} {
		t.Run(step, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			names := jobNamesOf(batchInfo.ID)
			var inner SealedAnswer
			ran := false
			f.store.beforePut = func(name string) error {
				if name == at(names) && !ran {
					ran = true
					f.clocks.advance(time.Second)
					inner = f.service.CreateSealedAnswer(t.Context(), "owner", body)
				}
				return nil
			}
			outer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if !ran || inner.Err != nil || inner.Status != http.StatusAccepted {
				t.Fatalf("the one that overtook: %d %s, want 202", inner.Status, errorJSON(t, inner.Err))
			}
			if outer.Err != nil || outer.Status != http.StatusOK {
				t.Fatalf("the one that was overtaken: %d %s, want 200", outer.Status, errorJSON(t, outer.Err))
			}
			_, one := answeredBatch(t, f.sealedFixture, inner.Body, batchInfo)
			_, two := answeredBatch(t, f.sealedFixture, outer.Body, batchInfo)
			if one != two || !bytes.Equal(inner.Body, outer.Body) {
				t.Fatalf("two jobs:\n%s\n%s", inner.Body, outer.Body)
			}
			if lines := createdLines(f.sealedFixture); len(lines) != 1 {
				t.Fatalf("lines %q, want one", lines)
			}
			if got := nonHolderStoreNames(f.store); len(got) != 3 {
				t.Fatalf("stored %v", got)
			}
			loadStoredSealedPoolJob(t, f.sealedFixture, batchInfo.ID)
		})
	}

	t.Run("freely", func(t *testing.T) {
		for range 20 {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			answers := make([]SealedAnswer, 4)
			var all sync.WaitGroup
			start := make(chan struct{})
			for i := range answers {
				all.Add(1)
				go func() {
					defer all.Done()
					<-start
					answers[i] = f.service.CreateSealedAnswer(context.Background(), "owner", body)
				}()
			}
			close(start)
			all.Wait()
			accepted := 0
			for _, answer := range answers {
				if answer.Err != nil || (answer.Status != http.StatusAccepted && answer.Status != http.StatusOK) {
					t.Fatalf("answer = %d %s", answer.Status, errorJSON(t, answer.Err))
				}
				if answer.Status == http.StatusAccepted {
					accepted++
				}
				if !bytes.Equal(answer.Body, answers[0].Body) {
					t.Fatalf("two jobs:\n%s\n%s", answer.Body, answers[0].Body)
				}
			}
			if accepted != 1 || len(createdLines(f.sealedFixture)) != 1 {
				t.Fatalf("%d answers of 202, lines %q", accepted, createdLines(f.sealedFixture))
			}
			loadStoredSealedPoolJob(t, f.sealedFixture, batchInfo.ID)
		}
	})
}

// An input that an earlier attempt left is the job's only if it opens for the
// job, is the owner's, and has one request and one bound of two numbers for
// each that the header counts. Any other is replaced, at the generation that
// was read.
func TestSealedPoolCreateInputThatStands(t *testing.T) {
	owner := trustedrouter.LookupHash("owner")
	item := func(id string) Request { return Request{CustomID: id, Body: json.RawMessage(`{"max_tokens":5}`)} }
	two := []Request{item("a"), item("b")}
	bound := trustedrouter.AuctionRequestBound{16, 5}
	withBounds := func(bounds string) json.RawMessage {
		return json.RawMessage(`{"api_key_lookup_hash":"` + owner + `","requests":[{"custom_id":"a","body":{}},{"custom_id":"b","body":{}}],"bounds":` + bounds + `}`)
	}
	for _, tc := range []struct {
		name   string
		input  any
		stands bool
	}{
		{"the job's", auctionEncryptedPayload{owner, two, []trustedrouter.AuctionRequestBound{bound, bound}}, true},
		{"no bounds", encryptedPayload{APIKeyLookupHash: owner, Requests: two}, false},
		{"an empty list of bounds", auctionEncryptedPayload{owner, two, []trustedrouter.AuctionRequestBound{}}, false},
		{"one bound too few", auctionEncryptedPayload{owner, two, []trustedrouter.AuctionRequestBound{bound}}, false},
		{"one bound too many", auctionEncryptedPayload{owner, two, []trustedrouter.AuctionRequestBound{bound, bound, bound}}, false},
		{"one request too few", auctionEncryptedPayload{owner, two[:1], []trustedrouter.AuctionRequestBound{bound, bound}}, false},
		{"one request more, with its bound", auctionEncryptedPayload{owner, append(slices.Clone(two), item("c")), []trustedrouter.AuctionRequestBound{bound, bound, bound}}, false},
		{"another owner's", auctionEncryptedPayload{trustedrouter.LookupHash("other"), two, []trustedrouter.AuctionRequestBound{bound, bound}}, false},
		{"one bound with both numbers, as text", withBounds(`[[16,5],[16,5]]`), true},
		{"a number too few in a bound", withBounds(`[[16],[16,5]]`), false},
		{"a number too many in a bound", withBounds(`[[16,5],[16,5,1]]`), false},
		{"a bound without a number", withBounds(`[[16,5],[]]`), false},
		{"null for the first number of a bound", withBounds(`[[null,5],[16,5]]`), false},
		{"null for the second number of a bound", withBounds(`[[16,null],[16,5]]`), false},
		{"no bound at all in one place", withBounds(`[[16,5],null]`), false},
		{"bounds that are no list", withBounds(`"none"`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			h := putSealedPoolManifest(t, f.sealedFixture, batchInfo, sealedPoolJobOf(t, batchInfo, 1800000000-30), nil)
			name := auctionInputObjectName(batchInfo.ID)
			left, err := f.service.storage.protector.seal(h, name, []byte(mustJSON(t, tc.input)))
			if err != nil {
				t.Fatal(err)
			}
			generation := putUnseen(f.store, name, left)
			clearStoreActivity(f.store)
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if answer.Err != nil || answer.Status != http.StatusAccepted {
				t.Fatalf("answer = %d %s, want 202", answer.Status, errorJSON(t, answer.Err))
			}
			at := slices.Index(f.store.puts, name)
			if (at < 0) != tc.stands || (at >= 0 && f.store.conditions[at] != generation) {
				t.Fatalf("writes %v under %v, the input that was left at %d stands = %v", f.store.puts, f.store.conditions, generation, tc.stands)
			}
			var got auctionEncryptedPayload
			if err := json.Unmarshal(storedPoolInput(t, f.sealedFixture, batchInfo.ID), &got); err != nil {
				t.Fatal(err)
			}
			if got.APIKeyLookupHash != owner || len(got.Requests) != 2 || len(got.Bounds) != 2 || (got.Requests[0].CustomID == "a") != tc.stands {
				t.Fatalf("the job's input = %+v", got)
			}
		})
	}
}

// A job or a manifest that stands under the id is the create's only if it says
// what the create's header says, its Pool terms among it. A job of another
// header is a conflict; one of this header that says something else, or a
// manifest without a record that does, is stored state that is not valid.
// Nothing is written beside it.
func TestSealedPoolCreateStoredJobMustBeTheCreates(t *testing.T) {
	otherSuite, otherKey := anotherResultSeal(t, sealedfmt.SuiteXWing)
	for _, tc := range []struct {
		name     string
		change   func(*auctionJob)
		manifest func(*sealedfmt.Manifest)
		conflict bool
		same     bool
	}{
		{name: "the create's own", same: true},
		{name: "another header", manifest: func(m *sealedfmt.Manifest) { m.Seal.HeaderHash[0] ^= 0xff }, conflict: true},
		{name: "another price", change: func(aj *auctionJob) { aj.MaxPrice, aj.LimitBPS, aj.Pool.MaxPrice = "86%", 8600, "86%" }},
		{name: "the same price in other words", change: func(aj *auctionJob) { aj.MaxPrice, aj.Pool.MaxPrice = "85.0%", "85.0%" }},
		{name: "another life", change: func(aj *auctionJob) {
			aj.FinishWithin, aj.CompletionWindow, aj.Pool.FinishWithin = "3h", "3h", "3h"
			aj.LifetimeSeconds, aj.ExpiresAt = 10800, aj.CreatedAt+10800
			*aj.EndBound += 3600
		}},
		{name: "the same life in other words", change: func(aj *auctionJob) {
			aj.FinishWithin, aj.CompletionWindow, aj.Pool.FinishWithin = "120m", "120m", "120m"
		}},
		{name: "another grade", change: func(aj *auctionJob) { aj.Grade, aj.Model = "efficient", "trustedrouter/efficient" }},
		{name: "another endpoint", change: func(aj *auctionJob) { aj.Endpoint = "/v1/messages" }},
		{name: "another count", change: func(aj *auctionJob) { aj.RequestCounts.Total = 3 }},
		{name: "another owner", change: func(aj *auctionJob) { aj.OwnerLookupHash = trustedrouter.LookupHash("other") }},
		{name: "another result key", manifest: func(m *sealedfmt.Manifest) { m.Seal.ResultSuite, m.Seal.ResultKey = otherSuite, otherKey }},
	} {
		for _, record := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, with a record %v", tc.name, record), func(t *testing.T) {
				f := newSealedPoolCreateFixture(t, "accept")
				body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
				aj := sealedPoolJobOf(t, batchInfo, 1800000000-30)
				if tc.change != nil {
					tc.change(&aj)
				}
				h := putSealedPoolManifest(t, f.sealedFixture, batchInfo, aj, tc.manifest)
				if record {
					data := putSealedPoolRecord(t, f.sealedFixture, h, auctionActiveJobName(aj.ID), aj)
					if _, err := f.service.loadSealedPoolJob(t.Context(), StoredObject{Name: auctionActiveJobName(aj.ID), Data: data}); err != nil {
						t.Fatalf("the stored job does not load by itself: %v", err)
					}
				}
				clearStoreActivity(f.store)
				answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
				if tc.same {
					want := map[bool]int{true: http.StatusOK, false: http.StatusAccepted}[record]
					if answer.Err != nil || answer.Status != want {
						t.Fatalf("answer = %d %s, want %d", answer.Status, errorJSON(t, answer.Err), want)
					}
					return
				}
				status, code := http.StatusInternalServerError, "batch_state_invalid"
				if tc.conflict && record {
					status, code = http.StatusConflict, "batch_id_conflict"
				}
				if answer.Err == nil || answer.Err.Status != status || answer.Err.Code != code {
					t.Fatalf("answer = %d %s, want %d %s", answer.Status, errorJSON(t, answer.Err), status, code)
				}
				if len(f.store.puts)+len(f.store.deletes) != 0 {
					t.Fatalf("writes %v, deletes %v", f.store.puts, f.store.deletes)
				}
				// A manifest that is not taken up has the line of a failed check.
				want := []string{"batch.sealed_refused stage=stored"}
				if !record {
					want = slices.Insert(want, 0, fmt.Sprintf(`batch.custody_invalid level=error id=%q epoch=%s check=2`, aj.ID, heldTestEpoch))
				}
				if got := f.logLines(); !slices.Equal(got, want) {
					t.Fatalf("logs = %q, want %q", got, want)
				}
			})
		}
	}
}

// Any other job under the id of a sealed Pool create is a conflict: one of
// today's format, one of schema 1, and one of schema 2 that is not sealed.
func TestSealedPoolCreateIDConflict(t *testing.T) {
	for _, name := range []string{"today's format", "schema 1", "schema 2, not sealed"} {
		t.Run(name, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			aj := sealedPoolJobOf(t, batchInfo, 1800000000)
			aj.Sealed = false
			activeName, manifestName := auctionActiveJobName(aj.ID), auctionManifestObjectName(aj.ID)
			p := f.service.storage.protector
			sealed := sealedPoolManifest(aj, heldTestEpoch, sealOfCreate(batchInfo))
			switch name {
			case "today's format":
				aj.EndBound = nil
				putUnseen(f.store, activeName, []byte(mustJSON(t, aj)))
			case "schema 1":
				aj.EndBound = nil
				stored, h, err := p.sealManifest(sealed.Common(), manifestName)
				if err != nil {
					t.Fatal(err)
				}
				putUnseen(f.store, manifestName, stored)
				putSealedPoolRecord(t, f.sealedFixture, h, activeName, aj)
			default:
				sealed.Sealed, sealed.Seal = false, nil
				stored, h := sealSchema2Manifest(t, p, sealed, manifestName)
				putUnseen(f.store, manifestName, stored)
				putSealedPoolRecord(t, f.sealedFixture, h, activeName, aj)
			}
			clearStoreActivity(f.store)
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if answer.Err == nil || answer.Err.Status != http.StatusConflict || answer.Err.Code != "batch_id_conflict" {
				t.Fatalf("answer = %d %s, want 409 batch_id_conflict", answer.Status, errorJSON(t, answer.Err))
			}
			if len(f.store.puts)+len(f.store.deletes) != 0 {
				t.Fatalf("writes %v, deletes %v", f.store.puts, f.store.deletes)
			}
		})
	}
}

// sealedPoolStates are the states that a sealed Pool job goes through before
// its summary exists, by what its record says, with what a caller sees.
func sealedPoolStates() []struct {
	name     string
	change   func(*auctionJob)
	finished bool
	status   string
	counts   RequestCounts
} {
	registered := func(aj *auctionJob) {
		sealedPoolRegistered(aj)
		aj.Status = StatusInProgress
	}
	one := []auctionKeptResults{{Run: "5-1", Items: "1"}}
	ending := func(status string) *sealedPoolEnding {
		return &sealedPoolEnding{Status: status, Code: "batch_item_not_run"}
	}
	return []struct {
		name     string
		change   func(*auctionJob)
		finished bool
		status   string
		counts   RequestCounts
	}{
		{name: "registering", status: StatusValidating, counts: RequestCounts{Total: 2}},
		{name: "registered", change: registered, status: StatusInProgress, counts: RequestCounts{Total: 2}},
		{name: "one item kept", change: func(aj *auctionJob) {
			registered(aj)
			aj.KeptResults, aj.RequestCounts.Completed = one, 1
		}, status: StatusInProgress, counts: RequestCounts{Total: 2, Completed: 1}},
		{name: "ending before it was registered", change: func(aj *auctionJob) {
			aj.Status, aj.Ending = StatusFinalizing, ending(StatusExpired)
		}, status: StatusFinalizing, counts: RequestCounts{Total: 2}},
		{name: "ending", change: func(aj *auctionJob) {
			registered(aj)
			aj.Status, aj.Ending = StatusFinalizing, ending(StatusExpired)
			aj.KeptResults, aj.RequestCounts.Completed = one, 1
		}, status: StatusFinalizing, counts: RequestCounts{Total: 2, Completed: 1}},
		// No record of a sealed Pool job says so before its summary exists. One
		// that did would not make the job a finished one.
		{name: "an active record that says expired", change: func(aj *auctionJob) {
			at := aj.CreatedAt + 60
			registered(aj)
			aj.Status, aj.FinalizedAt = StatusExpired, &at
		}, status: StatusFinalizing, counts: RequestCounts{Total: 2}},
		{name: "a finished record, of a job that was never registered", change: func(aj *auctionJob) {
			at := aj.CreatedAt + 60
			aj.Status, aj.FinalizedAt, aj.RequestCounts.Failed, aj.Usage = StatusFailed, &at, 2, &Usage{}
		}, finished: true, status: StatusFailed, counts: RequestCounts{Total: 2, Failed: 2}},
	}
}

// A create sent again is answered with the job as its record shows it, in
// every state, with the first create's receipt. It writes nothing and opens
// nothing.
func TestSealedPoolCreateSentAgainInEveryState(t *testing.T) {
	for _, tc := range sealedPoolStates() {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			first := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if first.Err != nil || first.Status != http.StatusAccepted {
				t.Fatalf("answer = %d %s", first.Status, errorJSON(t, first.Err))
			}
			original, receipt := answeredBatch(t, f.sealedFixture, first.Body, batchInfo)
			aj := loadStoredSealedPoolJob(t, f.sealedFixture, batchInfo.ID)
			if tc.change != nil {
				tc.change(&aj)
			}
			name := auctionActiveJobName(aj.ID)
			if tc.finished {
				f.store.mu.Lock()
				delete(f.store.objects, name)
				f.store.mu.Unlock()
				name = auctionTerminalJobName(aj.ID)
			}
			putSealedPoolRecord(t, f.sealedFixture, aj.storage.job, name, aj)
			clearStoreActivity(f.store)
			f.clearLogs()
			_, contexts, requests, signatures := f.sealed.counts()

			again := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if again.Err != nil || again.Status != http.StatusOK || !again.Held() {
				t.Fatalf("sent again: %d %s", again.Status, errorJSON(t, again.Err))
			}
			shown, second := answeredBatch(t, f.sealedFixture, again.Body, batchInfo)
			if second != receipt {
				t.Fatal("another receipt")
			}
			want := original
			want.Status, want.RequestCounts, want.Usage, want.FinalizedAt = tc.status, tc.counts, aj.Usage, nil
			if tc.finished {
				want.FinalizedAt = aj.FinalizedAt
			}
			if got := mustJSON(t, shown); got != mustJSON(t, want) || shown.Pool == nil || shown.CompletionWindow != "2h" {
				t.Fatalf("sent again: %s\nwant %s", got, mustJSON(t, want))
			}
			if strings.Contains(string(again.Body), "batch_item_not_run") || strings.Contains(string(again.Body), "workspace") {
				t.Fatalf("the answer shows more than an ordinary Pool job's: %s", again.Body)
			}
			_, c, r, s := f.sealed.counts()
			if len(f.store.puts)+len(f.store.deletes) != 0 || len(f.logLines()) != 0 || c != contexts || r != requests || s != signatures+1 {
				t.Fatalf("sent again: writes %v, lines %q, %d opened, %d signed", f.store.puts, f.logLines(), r-requests, s-signatures)
			}
			f.requireNoPoolCall(t)
		})
	}
}

// A create that reads back what it wrote hands the work what an acknowledged
// write would have: the record as it is stored, and the job. A job that is over
// by then has no work left, and comes without its record.
func TestSealedPoolCreateConfirmedByReadingHandsTheJobOver(t *testing.T) {
	for _, state := range sealedPoolStates() {
		if state.change != nil && !state.finished {
			continue
		}
		t.Run(state.name, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			if answer := f.service.CreateSealedAnswer(t.Context(), "owner", body); answer.Err != nil || answer.Status != http.StatusAccepted {
				t.Fatalf("answer = %d %s", answer.Status, errorJSON(t, answer.Err))
			}
			active := auctionActiveJobName(batchInfo.ID)
			if state.finished {
				aj := loadStoredSealedPoolJob(t, f.sealedFixture, batchInfo.ID)
				state.change(&aj)
				f.store.mu.Lock()
				delete(f.store.objects, active)
				f.store.mu.Unlock()
				putSealedPoolRecord(t, f.sealedFixture, aj.storage.job, auctionTerminalJobName(aj.ID), aj)
			}
			epochs := sealedAnswerEpochs{create: heldTestEpoch}
			job, ok := f.service.confirmSealedCreate(t.Context(), batchInfo.ID, &epochs, batchInfo.Header, batchInfo.HeaderHash)
			if !ok || job.pool == nil || job.pool.ID != batchInfo.ID || job.Status != state.status {
				t.Fatalf("read back = %+v, %t", job, ok)
			}
			if state.finished {
				if job.stored.Name != "" {
					t.Fatalf("a finished job comes with the record %q", job.stored.Name)
				}
				return
			}
			object, _ := f.store.object(active)
			if job.stored.Name != active || job.stored.Generation != object.generation || !bytes.Equal(job.stored.Data, object.data) {
				t.Fatalf("the record is %q at %d, stored at %d", job.stored.Name, job.stored.Generation, object.generation)
			}
		})
	}
}

// signedPoolSummary is the signed summary of the job that a create of
// batchInfo made, with one run for each of its two items.
func signedPoolSummary(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch, change func(*sealedfmt.Summary)) []byte {
	t.Helper()
	return signedRetrySummary(t, f, batchInfo, func(s *sealedfmt.Summary) {
		s.Kept = []sealedfmt.Kept{{Run: "5-1", Items: "1"}, {Run: "9-2", Items: "0"}}
		slices.SortFunc(s.Kept, func(a, b sealedfmt.Kept) int { return strings.Compare(a.Items, b.Items) })
		if change != nil {
			change(s)
		}
	})
}

// After the end a create sent again is answered from the summary: its status,
// counts, times and totals, with the pool block and the window of the create's
// own header, and the first create's receipt. That is so when nothing but the
// summary is left, beside a lost marker, and long after the time for which the
// answers are served: a repeat asks whether the job was accepted.
func TestSealedPoolCreateSentAgainAfterTheSummary(t *testing.T) {
	for _, state := range []string{"beside the record", "nothing else is left", "beside a lost marker", "after the answers' time"} {
		t.Run(state, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			first := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if first.Err != nil || first.Status != http.StatusAccepted {
				t.Fatalf("answer = %d %s", first.Status, errorJSON(t, first.Err))
			}
			original, receipt := answeredBatch(t, f.sealedFixture, first.Body, batchInfo)
			putUnseen(f.store, summaryNameOf(t, batchInfo.ID), signedPoolSummary(t, f.sealedFixture, batchInfo, func(s *sealedfmt.Summary) {
				if state == "after the answers' time" {
					s.CreatedAt, s.EndedAt, s.FinalizedAt = 1700000000, 1700000060, 1700000060
				}
			}))
			if state != "beside the record" {
				f.store.mu.Lock()
				for _, name := range []string{auctionActiveJobName(batchInfo.ID), auctionInputObjectName(batchInfo.ID), auctionManifestObjectName(batchInfo.ID)} {
					delete(f.store.objects, name)
				}
				f.store.mu.Unlock()
			}
			if state == "beside a lost marker" {
				putLostMarker(t, f.sealedFixture, batchInfo.ID)
			}
			clearStoreActivity(f.store)
			again := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if again.Err != nil || again.Status != http.StatusOK || !again.Held() || again.Unheld == nil {
				t.Fatalf("sent again: %d %s", again.Status, errorJSON(t, again.Err))
			}
			shown, second := answeredBatch(t, f.sealedFixture, again.Body, batchInfo)
			want := original
			want.Status, want.RequestCounts = StatusCompleted, RequestCounts{Total: 2, Completed: 1, Failed: 1}
			want.Usage = &Usage{PromptTokens: 8, CompletionTokens: 5, TotalTokens: 13, Cost: 0.000123, IsBYOK: true}
			created, finalized := int64(1800000000-60), int64(1800000000)
			if state == "after the answers' time" {
				created, finalized = 1700000000, 1700000060
			}
			want.CreatedAt, want.FinalizedAt = created, &finalized
			if got := mustJSON(t, shown); got != mustJSON(t, want) || second != receipt || shown.Pool == nil {
				t.Fatalf("sent again: %s\nwant %s\nthe same receipt: %v", got, mustJSON(t, want), second == receipt)
			}
			if !slices.Equal(storeGets(f.store), []string{summaryNameOf(t, batchInfo.ID)}) || len(f.store.puts)+len(f.store.deletes) != 0 {
				t.Fatalf("sent again: reads %v, writes %v", f.store.gets, f.store.puts)
			}
		})
	}
}

// A summary answers for a create only if its list names one answer for every
// item. A list that leaves an item out or names one that there is not is
// stored state that is not valid, and nothing is signed for it.
func TestSealedPoolCreateSentAgainChecksTheKeptList(t *testing.T) {
	for name, kept := range map[string][]sealedfmt.Kept{
		"an item is missing":       {{Run: "5-1", Items: "0"}},
		"the first is missing":     {{Run: "5-1", Items: "1"}},
		"an item that there isn't": {{Run: "5-1", Items: "0-2"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			putUnseen(f.store, summaryNameOf(t, batchInfo.ID), signedPoolSummary(t, f.sealedFixture, batchInfo, func(s *sealedfmt.Summary) { s.Kept = kept }))
			_, _, _, signatures := f.sealed.counts()
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if answer.Err == nil || answer.Err.Status != http.StatusInternalServerError || answer.Err.Code != "batch_state_invalid" {
				t.Fatalf("answer = %d %s, want 500 batch_state_invalid", answer.Status, errorJSON(t, answer.Err))
			}
			if _, _, _, s := f.sealed.counts(); s != signatures {
				t.Fatalf("%d signatures for it", s-signatures)
			}
			if names := nonHolderStoreNames(f.store); len(names) != 1 {
				t.Fatalf("stored %v", names)
			}
		})
	}
}

// A job that another gateway finishes while a create is on its way is never
// made again: the create looks for the summary before it starts, before it
// writes the record and after it, and answers from the one that it finds.
func TestSealedPoolCreateBesideAJobThatFinishes(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   func(jobNames) string
		// after says that the summary appears after that object's write.
		after    bool
		recorded bool
	}{
		{name: "while the manifest is written", at: func(n jobNames) string { return n.manifest }},
		{name: "once the input is written", at: func(n jobNames) string { return n.input }, after: true},
		{name: "once the record is written", at: func(n jobNames) string { return n.active }, after: true, recorded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			summary := signedPoolSummary(t, f.sealedFixture, batchInfo, nil)
			names := jobNamesOf(batchInfo.ID)
			hook := func(name string) error {
				if name == tc.at(names) {
					putUnseen(f.store, summaryNameOf(t, batchInfo.ID), summary)
				}
				return nil
			}
			if tc.after {
				f.store.afterPut = hook
			} else {
				f.store.beforePut = hook
			}
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if answer.Err != nil || answer.Status != http.StatusOK {
				t.Fatalf("answer = %d %s, want 200", answer.Status, errorJSON(t, answer.Err))
			}
			if shown, _ := answeredBatch(t, f.sealedFixture, answer.Body, batchInfo); shown.Status != StatusCompleted || shown.Pool == nil {
				t.Fatalf("answer = %s", answer.Body)
			}
			if _, recorded := f.store.object(names.active); recorded != tc.recorded {
				t.Fatalf("a record was written: %v, want %v", recorded, tc.recorded)
			}
			// Only the finisher cleans up, and no job was started.
			if lines := createdLines(f.sealedFixture); len(lines) != 0 || len(f.store.deletes) != 0 {
				t.Fatalf("lines %q, deletes %v", lines, f.store.deletes)
			}
		})
	}
}

// A job that was given up, with a marker and no summary, is answered to its
// owner's create as the managed one is.
func TestSealedPoolCreateOfALostJob(t *testing.T) {
	f := newSealedPoolCreateFixture(t, "accept")
	body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
	putLostMarker(t, f.sealedFixture, batchInfo.ID)
	answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
	if answer.Err == nil || answer.Err.Status != http.StatusGone || answer.Err.Code != "sealing_key_lost" {
		t.Fatalf("answer = %d %s, want 410 sealing_key_lost", answer.Status, errorJSON(t, answer.Err))
	}
}

// The hard end of a sealed Pool job, 25 hours after its order's life, has to be
// seven days before the epoch's keys may no longer be used. The life counts:
// under the same epoch a shorter order and a managed job are still taken.
func TestSealedPoolCreateHardEndBeforeTheEpochs(t *testing.T) {
	const day = 24 * 60 * 60
	threeDays := `{"max_price":"85%","finish_within":"3d","on_deadline":"cancel"}`
	f := newSealedPoolCreateFixture(t, "accept")
	setEnd := func(after int64) {
		f.sealed.setEpoch(func(e *HeldEpoch) { e.OpenNotAfter = f.clocks.clocks().Custody().Unix() + after })
	}
	setEnd(3*day + 25*3600 + 7*day)
	body, _, _ := makePoolSealedCreate(t, f.sealed, "/v1/chat/completions", sealedPoolTestModel, threeDays, defaultSealedRequests())
	if answer := f.service.CreateSealedAnswer(t.Context(), "owner", body); answer.Err != nil || answer.Status != http.StatusAccepted {
		t.Fatalf("seven days before: %d %s, want 202", answer.Status, errorJSON(t, answer.Err))
	}
	setEnd(3*day + 25*3600 + 7*day - 1)
	// The job that exists is answered; a new one is refused, signed, unopened.
	if answer := f.service.CreateSealedAnswer(t.Context(), "owner", body); answer.Err != nil || answer.Status != http.StatusOK {
		t.Fatalf("the job that exists: %d %s, want 200", answer.Status, errorJSON(t, answer.Err))
	}
	late, lateInfo, _ := makePoolSealedCreate(t, f.sealed, "/v1/chat/completions", sealedPoolTestModel, threeDays, defaultSealedRequests())
	_, contexts, _, _ := f.sealed.counts()
	answer := f.service.CreateSealedAnswer(t.Context(), "owner", late)
	if answer.Err != nil || answer.Status != http.StatusConflict {
		t.Fatalf("a second less: %d %s, want a signed refusal", answer.Status, errorJSON(t, answer.Err))
	}
	refusal, err := sealedfmt.RefusalFromAnswer(answer.Body)
	if err != nil {
		t.Fatal(err)
	}
	if reason, err := sealedfmt.CheckRefusal(refusal, lateInfo, f.sealed.signingPublicKey()); err != nil || reason != sealedfmt.ReasonHardEndBeyondEpoch {
		t.Fatalf("refusal = %q, %v", reason, err)
	}
	if _, c, _, _ := f.sealed.counts(); c != contexts {
		t.Fatal("the requests of a refused create were opened")
	}
	shorter, _, _ := makePoolSealedCreate(t, f.sealed, "/v1/chat/completions", sealedPoolTestModel, `{"max_price":"85%","finish_within":"71h","on_deadline":"cancel"}`, defaultSealedRequests())
	managed, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	for name, body := range map[string][]byte{"an order of 71 hours": shorter, "a managed job": managed} {
		if answer := f.service.CreateSealedAnswer(t.Context(), "owner", body); answer.Err != nil || answer.Status != http.StatusAccepted {
			t.Fatalf("%s: %d %s, want 202", name, answer.Status, errorJSON(t, answer.Err))
		}
	}
}

// The names of a job's objects follow from its id alone.
func TestJobNamesOf(t *testing.T) {
	pool, managed := "batch_pool_"+strings.Repeat("1", 32), "batch_"+strings.Repeat("1", 32)
	const root = "trustedrouter-batches/v1/"
	want := jobNames{
		manifest: root + "auction/artifacts/" + pool + "/manifest.enc", input: root + "auction/artifacts/" + pool + "/input.enc",
		active: root + "auction/active/" + pool + ".json", finished: root + "auction/jobs/" + pool + ".json",
	}
	if got := jobNamesOf(pool); got != want {
		t.Errorf("a Pool job's names = %+v, want %+v", got, want)
	}
	want = jobNames{
		manifest: root + "artifacts/" + managed + "/manifest.enc", input: root + "artifacts/" + managed + "/input.enc",
		active: root + "active/" + managed + ".json", finished: root + "jobs/" + managed + ".json",
	}
	if got := jobNamesOf(managed); got != want {
		t.Errorf("a managed job's names = %+v, want %+v", got, want)
	}
	if format3.ValidBatchID(format3.KindManaged, pool) || format3.ValidBatchID(format3.KindPool, managed) {
		t.Error("an id of one kind passes for the other's")
	}
}
