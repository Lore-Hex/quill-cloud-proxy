package batch

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// What the two creates store that the sealed create of a Pool job shares its
// code with, written out: the sealed create of a managed job and the ordinary
// create of a Pool job. The expected texts are what both stored before there
// were sealed Pool jobs (docs/design/sealed-pool-orders.md), and nothing about
// them may change with those.

func requireText(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s:\n got %s\nwant %s", what, got, want)
	}
}

func TestManagedSealedCreateStoresTheSameBytes(t *testing.T) {
	f := newSealedFixture(t)
	body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	clearStoreActivity(f.store)
	status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
	if apiErr != nil || status != http.StatusAccepted {
		t.Fatalf("CreateSealed = %d, %+v, want 202", status, apiErr)
	}

	id, owner := batchInfo.ID, trustedrouter.LookupHash("owner")
	active := "trustedrouter-batches/v1/active/" + id + ".json"
	input := "trustedrouter-batches/v1/artifacts/" + id + "/input.enc"
	manifest := "trustedrouter-batches/v1/artifacts/" + id + "/manifest.enc"
	if want := []string{manifest, input, active}; !slices.Equal(f.store.puts, want) {
		t.Fatalf("writes %v, want %v", f.store.puts, want)
	}
	stored := func(name string) []byte {
		object, ok := f.store.object(name)
		if !ok {
			t.Fatalf("no %s", name)
		}
		return object.data
	}
	protector := f.service.storage.protector
	opened, err := protector.openStoredManifest(t.Context(), id, manifest, heldTestEpoch, stored(manifest))
	if err != nil {
		t.Fatal(err)
	}
	requireText(t, "manifest", string(opened), `{"v":2,"batch_id":"`+id+`","kind":"managed","sealed":true,"owner":"`+owner+`",`+
		`"endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini","count":2,"created_at":1800000000,`+
		`"deadline_bound":1800086400,"epoch":"e102030405060708090a0b0c0d0e0f10","end_bound":1800090000,`+
		`"seal":{"header_hash":"`+hex.EncodeToString(batchInfo.HeaderHash[:])+`","result_suite":"x25519-hkdf-sha256-aes-256-gcm",`+
		`"result_key":"`+base64.StdEncoding.EncodeToString(batchInfo.Header.ResultKey)+`"}}`)
	job, record, err := protector.openJob(t.Context(), id, active, manifest, stored(active),
		func(context.Context) ([]byte, error) { return stored(manifest), nil })
	if err != nil {
		t.Fatal(err)
	}
	shown := `{"id":"` + id + `","object":"batch","endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini",` +
		`"completion_window":"24h","status":"validating","created_at":1800000000,"finalized_at":null,` +
		`"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,`
	requireText(t, "record", string(record), shown+`"owner_lookup_hash":"`+owner+`","input_object":"`+input+`",`+
		`"expires_at":1800086400,"sealed":true,"end_bound":1800090000}`)
	opened, err = protector.open(t.Context(), job, input, stored(input))
	if err != nil {
		t.Fatal(err)
	}
	requireText(t, "input", string(opened), `{"api_key_lookup_hash":"`+owner+`","requests":[`+
		`{"custom_id":"req-0","body":{"messages":[{"role":"user","content":"zero"}],"model":"openai/gpt-4o-mini"}},`+
		`{"custom_id":"req-1","body":{"messages":[{"role":"user","content":"one"}],"model":"openai/gpt-4o-mini"}}]}`)

	if !strings.HasPrefix(string(answer), shown+`"sealed":true,"seal":{`) {
		t.Errorf("answer:\n got %s\nwant %s...", answer, shown)
	}
	requireText(t, "log lines", strings.Join(f.logLines(), "\n"),
		`batch.sealed_created id="`+id+`" epoch=e102030405060708090a0b0c0d0e0f10 count=2 kind=managed`)
}

func TestOrdinaryPoolCreateStoresTheSameBytes(t *testing.T) {
	store := newRecordingObjectStore(nil)
	var lines []string
	var registering, registration string
	orders := &fakeAuctionOrders{}
	orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		record, err := store.inner.Get(ctx, "trustedrouter-batches/v1/auction/active/"+req.BatchID+".json")
		if err != nil {
			return nil, err
		}
		sent, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		registering, registration = string(record.Data), string(sent)
		return &trustedrouter.AuctionOrderRegisterResult{
			OrderID: req.OrderID, Status: "new", CeilingPrice: 3500, HoldMicrodollars: 120000,
			ExpiresAt: "2026-08-04T16:00:00Z", Created: true, WorkspaceID: "ws_buyer_1",
		}, nil
	}
	service := newTestAuctionService(t, store, orders, func() time.Time { return time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC) },
		func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) })
	created, apiErr := service.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
	if apiErr != nil {
		t.Fatalf("Create: %+v", apiErr)
	}

	id, owner := created.ID, trustedrouter.LookupHash("sk-tr-owner")
	order := "pool_" + strings.TrimPrefix(id, "batch_pool_")
	active := "trustedrouter-batches/v1/auction/active/" + id + ".json"
	input := "trustedrouter-batches/v1/auction/artifacts/" + id + "/input.enc"
	var puts []string
	for _, op := range store.snapshotOps() {
		if op.op == "put" {
			puts = append(puts, op.name)
		}
	}
	if want := []string{input, active, active}; !slices.Equal(puts, want) {
		t.Fatalf("writes %v, want %v", puts, want)
	}
	// This service's protector stores the plaintext.
	objects := store.snapshotObjects()
	requireText(t, "input", string(objects[input]), `{"api_key_lookup_hash":"`+owner+`","requests":[`+
		`{"custom_id":"secret-custom-0","body":{"max_tokens":4096,"messages":[{"role":"user","content":"secret-prompt-alpha"}],"model":"professional"}},`+
		`{"custom_id":"secret-custom-1","body":{"max_tokens":512,"messages":[{"role":"user","content":"secret-prompt-beta"}],"model":"professional"}}],`+
		`"bounds":[[103,4096],[101,512]]}`)
	shown := func(status string) string {
		return `{"id":"` + id + `","object":"batch","endpoint":"/v1/chat/completions","model":"professional",` +
			`"completion_window":"4h","status":"` + status + `","created_at":1785844800,"finalized_at":null,` +
			`"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,` +
			`"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"` + order + `"}`
	}
	members := `,"owner_lookup_hash":"` + owner + `","input_object":"` + input + `","expires_at":1785859200,` +
		`"order_id":"` + order + `","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,` +
		`"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h",`
	requireText(t, "record before the registration", registering, shown("validating")+members+`"state":"registering"}`)
	requireText(t, "record after it", string(objects[active]), shown("in_progress")+members+
		`"workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2"}`)
	requireText(t, "registration", registration, `{"order_id":"`+order+`","batch_id":"`+id+`","api_key_lookup_hash":"`+owner+`",`+
		`"grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","requests":[[103,4096],[101,512]]}`)
	answer, err := json.Marshal(created)
	if err != nil {
		t.Fatal(err)
	}
	requireText(t, "answer", string(answer), shown("in_progress")+`}`)
	requireText(t, "log lines", strings.Join(lines, "\n"),
		`batch.auction_created id="`+id+`" order_id="`+order+`" endpoint="/v1/chat/completions" grade="professional" request_count=2`)
}
