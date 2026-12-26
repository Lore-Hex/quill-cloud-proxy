package batch

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func defaultSealedRequests() [][]byte {
	return [][]byte{
		[]byte(`{"custom_id":"req-0","body":{"messages":[{"role":"user","content":"zero"}]}}`),
		[]byte(`{"custom_id":"req-1","body":{"messages":[{"role":"user","content":"one"}]}}`),
	}
}

func makeSealedCreate(
	t *testing.T,
	ring *fakeSealedKeyring,
	endpoint, model string,
	pool []byte,
	poolTerms *sealedfmt.PoolTerms,
	requests [][]byte,
	mutateHeader func(*sealedfmt.Header),
) ([]byte, sealedfmt.Batch, hpke.PrivateKey) {
	t.Helper()
	resultKey, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	h := sealedfmt.Header{
		Suite:       sealedfmt.SuiteX25519,
		KeyID:       ring.sealingKeyID(),
		Endpoint:    endpoint,
		Model:       model,
		Count:       int64(len(requests)),
		Owner:       trustedrouter.LookupHash("owner"),
		ResultSuite: sealedfmt.SuiteX25519,
		ResultKey:   resultKey.PublicKey().Bytes(),
		Pool:        poolTerms,
	}
	copy(h.SealID[:], "0123456789abcdef")
	if mutateHeader != nil {
		mutateHeader(&h)
	}
	headerBytes, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	enc, ciphertexts, err := sealedfmt.SealCreate(h, ring.sealingPublicKey(), requests)
	if err != nil {
		t.Fatal(err)
	}
	block := sealedfmt.SealBlock{
		Suite:       h.Suite,
		KeyID:       h.KeyID,
		Enc:         enc,
		SealID:      h.SealID,
		ResultSuite: h.ResultSuite,
		ResultKey:   h.ResultKey,
		Count:       h.Count,
	}
	body, err := sealedfmt.EncodeCreate(h.Endpoint, h.Model, block, pool, ciphertexts)
	if err != nil {
		t.Fatal(err)
	}
	batchInfo, err := sealedfmt.NewBatch(headerBytes, enc)
	if err != nil {
		t.Fatal(err)
	}
	return body, batchInfo, resultKey
}

// anotherResultSeal is the result suite and key of a stored job that is
// sealed to another result key than the create's: another X25519 key, or a
// key of the other suite.
func anotherResultSeal(t *testing.T, suite string) (string, []byte) {
	t.Helper()
	kem := hpke.DHKEM(ecdh.X25519())
	if suite == sealedfmt.SuiteXWing {
		kem = hpke.MLKEM768X25519()
	}
	key, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return suite, key.PublicKey().Bytes()
}

func makeDefaultSealedCreate(t *testing.T, ring *fakeSealedKeyring, requests [][]byte) ([]byte, sealedfmt.Batch, hpke.PrivateKey) {
	t.Helper()
	return makeSealedCreate(t, ring, "/v1/chat/completions", "openai/gpt-4o-mini", nil, nil, requests, nil)
}

func nonHolderStoreNames(store *fakeTimedStore) []string {
	store.mu.Lock()
	defer store.mu.Unlock()
	var names []string
	for name := range store.objects {
		if !strings.HasPrefix(name, "trustedrouter-batches/v1/holders/") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func clearStoreActivity(store *fakeTimedStore) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.puts = nil
	store.conditions = nil
	store.gets = nil
	store.lists = nil
	store.deletes = nil
}

// sealedCreateManifest is the manifest that the create of batchInfo, made
// by the bearer "owner" at createdAt, stores under the fixture's epoch.
func sealedCreateManifest(batchInfo sealedfmt.Batch, createdAt int64) sealedfmt.Manifest {
	return sealedfmt.Manifest{
		BatchID:       batchInfo.ID,
		Kind:          format3.KindManaged,
		Sealed:        true,
		Owner:         trustedrouter.LookupHash("owner"),
		Endpoint:      batchInfo.Header.Endpoint,
		Model:         batchInfo.Header.Model,
		Count:         batchInfo.Header.Count,
		CreatedAt:     createdAt,
		DeadlineBound: createdAt + sealedManagedDeadlineSeconds,
		Epoch:         heldTestEpoch,
		EndBound:      createdAt + sealedManagedEndSeconds,
		Seal: &sealedfmt.ManifestSeal{
			HeaderHash:  batchInfo.HeaderHash,
			ResultSuite: batchInfo.Header.ResultSuite,
			ResultKey:   batchInfo.Header.ResultKey,
		},
	}
}

// sealManifestFor seals m as the create seals its manifest, and returns it
// with the job's context.
func sealManifestFor(t *testing.T, f *sealedFixture, m sealedfmt.Manifest) ([]byte, *heldJob) {
	t.Helper()
	data, h, err := f.service.storage.protector.sealSealedManifest(m, manifestObjectName(m.BatchID))
	if err != nil {
		t.Fatal(err)
	}
	return data, h
}

// sealedJobRecord is the record of the job of manifest m, sealed under its
// context h for the name it is stored under. change, when set, changes the
// job first.
func sealedJobRecord(t *testing.T, f *sealedFixture, h *heldJob, m sealedfmt.Manifest, name string, change func(*job)) []byte {
	t.Helper()
	requests := make([]Request, m.Count)
	for i := range requests {
		requests[i] = Request{CustomID: string(rune('a' + i))}
	}
	j := newJob(m.BatchID, m.Owner, CreateRequest{Endpoint: m.Endpoint, Model: m.Model, Requests: requests}, time.Unix(m.CreatedAt, 0))
	j.Sealed = true
	j.EndBound = endBound(m.EndBound)
	if change != nil {
		change(&j)
	}
	plain, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	data, err := f.service.storage.protector.sealRecord(h, name, plain)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// putLostMarker stores the lost marker of the batch id: the job was given
// up.
func putLostMarker(t *testing.T, f *sealedFixture, id string) {
	t.Helper()
	marker := format3.Marker{
		BatchID: id,
		Epoch:   heldTestEpoch,
		Owner:   trustedrouter.LookupHash("owner"),
		Phase:   format3.PhaseMarked,
		At:      f.clocks.clocks().Custody().Unix(),
	}
	data, err := marker.Encode()
	if err != nil {
		t.Fatal(err)
	}
	putUnseen(f.store, lostMarkerName(id), data)
}

// putUnseen stores an object as another writer would: past the store's
// hooks, and not among the writes the test looks at.
func putUnseen(store *fakeTimedStore, name string, data []byte) int64 {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.next++
	store.objects[name] = fakeTimedObject{generation: store.next, stored: store.now, data: append([]byte(nil), data...)}
	return store.next
}

func TestHasSealBlock(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"seal first", `{"seal":{},"endpoint":"/v1/chat/completions","model":"m","requests":[]}`, true},
		{"seal second", `{"endpoint":"/v1/chat/completions","seal":{},"model":"m","requests":[]}`, true},
		{"seal third", `{"endpoint":"/v1/chat/completions","model":"m","seal":{},"requests":[]}`, true},
		{"seal escaped", `{"endpoint":"/v1/chat/completions","model":"m","\u0073eal":{},"requests":[]}`, true},
		{"no seal", `{"endpoint":"/v1/chat/completions","model":"m","requests":[]}`, false},
		{"seal after requests", `{"endpoint":"/v1/chat/completions","model":"m","requests":[],"seal":{}}`, false},
		{"seal inside nested object", `{"endpoint":"/v1/chat/completions","meta":{"seal":1},"requests":[]}`, false},
		{"array", `[{"seal":{}}]`, false},
		{"array of names", `["seal",{}]`, false},
		{"empty", ``, false},
		{"not json", `not json at all`, false},
		{"truncated", `{"endpoint":"/v1/chat/completions","model":`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasSealBlock([]byte(tc.body)); got != tc.want {
				t.Errorf("HasSealBlock(%q) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
}

// The refusals the step 3 design makes in the clear come before the key is
// looked up: a
// create refused for its Pool block, its endpoint, the space around its model
// or a model that fans out is refused the same way under a key this instance
// does not know, and the keyring is asked nothing.
func TestSealedCreateClearRefusalsComeFirst(t *testing.T) {
	unknownKey := func(h *sealedfmt.Header) { h.KeyID = "00000000000000000000000000000000" }
	poolTerms := &sealedfmt.PoolTerms{
		MaxPrice:     "150%",
		FinishWithin: "2d",
		OnDeadline:   sealedfmt.DefaultOnDeadline,
		MinPrivacy:   sealedfmt.DefaultMinPrivacy,
	}
	cases := []struct {
		name            string
		endpoint, model string
		pool            []byte
		terms           *sealedfmt.PoolTerms
		code, param     string
	}{
		{"pool block", "/v1/chat/completions", "openai/gpt-4o-mini", []byte(`{"max_price":"150%","finish_within":"2d"}`), poolTerms, "sealed_pool_unavailable", "pool"},
		{"unsupported endpoint", "/v1/completions", "openai/gpt-4o-mini", nil, nil, "unsupported_endpoint", "endpoint"},
		{"model with space around it", "/v1/chat/completions", " openai/gpt-4o-mini", nil, nil, "bad_request", "model"},
		{"model that fans out", "/v1/chat/completions", "trustedrouter/advisor", nil, nil, "sealed_model_unavailable", "model"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixtureConfigured(t, sealedFixtureConfig{fanOut: func(model string) bool { return model == "trustedrouter/advisor" }})
			body, _, _ := makeSealedCreate(t, f.sealed, tc.endpoint, tc.model, tc.pool, tc.terms, defaultSealedRequests(), unknownKey)
			clearStoreActivity(f.store)
			f.clearLogs()
			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr == nil || apiErr.Status != http.StatusBadRequest || apiErr.Code != tc.code || apiErr.Param != tc.param {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want 400 %s on %s", status, answer, apiErr, tc.code, tc.param)
			}
			if lookups, contexts, requests, signatures := f.sealed.counts(); lookups != 0 || contexts != 0 || requests != 0 || signatures != 0 {
				t.Fatalf("keyring asked before a clear refusal: lookups=%d contexts=%d requests=%d signatures=%d", lookups, contexts, requests, signatures)
			}
			if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
				t.Fatalf("refused create wrote or deleted: puts=%v deletes=%v", f.store.puts, f.store.deletes)
			}
			if lines := f.logLines(); len(lines) != 1 || lines[0] != "batch.sealed_refused stage=clear" {
				t.Fatalf("logs = %v, want the clear stage once", lines)
			}
		})
	}
}

func TestSealedCreateNewJobAndRepeat(t *testing.T) {
	f := newSealedFixture(t)
	clearStoreActivity(f.store)

	body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
	if apiErr != nil || status != http.StatusAccepted {
		t.Fatalf("CreateSealed = (%d, %q, %#v), want 202", status, answer, apiErr)
	}

	var rawMap map[string]any
	if err := json.Unmarshal(answer, &rawMap); err != nil {
		t.Fatalf("unmarshal answer: %v", err)
	}
	if sealedVal, ok := rawMap["sealed"].(bool); !ok || !sealedVal {
		t.Fatalf("answer sealed = %#v, want true", rawMap["sealed"])
	}
	if rawMap["results"] != nil {
		t.Fatalf("answer results = %#v, want nil", rawMap["results"])
	}
	if _, ok := rawMap["seal"].(map[string]any); !ok {
		t.Fatalf("answer seal = %#v, want object", rawMap["seal"])
	}

	var decoded Batch
	if err := json.Unmarshal(answer, &decoded); err != nil {
		t.Fatalf("unmarshal Batch: %v", err)
	}
	if decoded.ID != batchInfo.ID || decoded.Object != ObjectType || decoded.Endpoint != "/v1/chat/completions" ||
		decoded.Model != "openai/gpt-4o-mini" || decoded.CompletionWindow != CompletionWindow ||
		decoded.Status != StatusValidating || decoded.RequestCounts.Total != 2 || decoded.Results != nil {
		t.Fatalf("decoded batch = %#v", decoded)
	}

	receipt, err := sealedfmt.CheckHandedOn(answer, batchInfo, f.sealed.signingPublicKey())
	if err != nil {
		t.Fatalf("CheckHandedOn: %v", err)
	}

	wantObjects := []string{
		activeJobName(batchInfo.ID),
		inputObjectName(batchInfo.ID),
		manifestObjectName(batchInfo.ID),
	}
	slices.Sort(wantObjects)
	if gotObjects := nonHolderStoreNames(f.store); !slices.Equal(gotObjects, wantObjects) {
		t.Fatalf("stored objects = %v, want %v", gotObjects, wantObjects)
	}

	activeStored, err := f.store.Get(t.Context(), activeJobName(batchInfo.ID))
	if err != nil {
		t.Fatalf("get active record: %v", err)
	}
	loaded, err := f.service.loadSealedJob(t.Context(), activeStored)
	if err != nil {
		t.Fatalf("loadSealedJob: %v", err)
	}
	if loaded.storage == nil {
		t.Fatal("loaded sealed job has nil storage operation")
	}
	if !loaded.Sealed || loaded.storage.job.schema != sealedfmt.RecordSchema ||
		loaded.storage.job.manifest.Kind != format3.KindManaged ||
		loaded.EndBound == nil || *loaded.EndBound != loaded.CreatedAt+sealedManagedEndSeconds {
		t.Fatalf("loaded sealed job = %+v (schema=%d, kind=%s)", loaded, loaded.storage.job.schema, loaded.storage.job.manifest.Kind)
	}

	lines := f.logLines()
	wantCreated := `batch.sealed_created id="` + batchInfo.ID + `" epoch=` + heldTestEpoch.String() + ` count=2 kind=managed`
	createdCount := 0
	for _, line := range lines {
		if strings.HasPrefix(line, "batch.created ") {
			t.Errorf("unexpected batch.created log line: %s", line)
		}
		if strings.HasPrefix(line, "batch.sealed_refused ") {
			t.Errorf("unexpected batch.sealed_refused log line: %s", line)
		}
		if line == wantCreated {
			createdCount++
		}
	}
	if createdCount != 1 {
		t.Fatalf("logs = %v, want one %q", lines, wantCreated)
	}

	// Sending the same body again answers 200 with the same id and receipt,
	// writes nothing new, and writes no second batch.sealed_created line.
	clearStoreActivity(f.store)
	status2, answer2, apiErr2 := f.service.CreateSealed(t.Context(), "owner", body)
	if apiErr2 != nil || status2 != http.StatusOK {
		t.Fatalf("repeat CreateSealed = (%d, %q, %#v), want 200", status2, answer2, apiErr2)
	}
	receipt2, err := sealedfmt.CheckHandedOn(answer2, batchInfo, f.sealed.signingPublicKey())
	if err != nil {
		t.Fatalf("repeat CheckHandedOn: %v", err)
	}
	if receipt2 != receipt {
		t.Fatal("repeat receipt differs from first receipt")
	}
	if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
		t.Fatalf("repeat wrote or deleted: puts=%v deletes=%v", f.store.puts, f.store.deletes)
	}
	if gotObjects := nonHolderStoreNames(f.store); !slices.Equal(gotObjects, wantObjects) {
		t.Fatalf("stored objects after repeat = %v, want %v", gotObjects, wantObjects)
	}
	createdCount = 0
	for _, line := range f.logLines() {
		if line == wantCreated {
			createdCount++
		}
	}
	if createdCount != 1 {
		t.Fatalf("logs after repeat = %v, want single created line", f.logLines())
	}
}

func TestSealedCreateResumeIncomplete(t *testing.T) {
	t.Run("stopped after manifest", func(t *testing.T) {
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		firstTime := f.clocks.clocks().Custody().Unix()

		f.store.beforePut = func(name string) error {
			if name == inputObjectName(batchInfo.ID) {
				return errors.New("store: input write failed")
			}
			return nil
		}
		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("first attempt = %#v, want 503", apiErr)
		}
		manifestObj, ok := f.store.object(manifestObjectName(batchInfo.ID))
		if !ok {
			t.Fatal("manifest not stored on first attempt")
		}
		if _, ok := f.store.object(inputObjectName(batchInfo.ID)); ok {
			t.Fatal("input stored although hook failed")
		}

		f.store.beforePut = nil
		f.clocks.advance(5 * time.Second)
		clearStoreActivity(f.store)

		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr != nil || status != http.StatusAccepted {
			t.Fatalf("second attempt = (%d, %q, %#v), want 202", status, answer, apiErr)
		}
		if _, err := sealedfmt.CheckHandedOn(answer, batchInfo, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("CheckHandedOn: %v", err)
		}
		afterManifest, _ := f.store.object(manifestObjectName(batchInfo.ID))
		if afterManifest.generation != manifestObj.generation {
			t.Fatalf("manifest rewritten: gen %d -> %d", manifestObj.generation, afterManifest.generation)
		}
		var decoded Batch
		if err := json.Unmarshal(answer, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.CreatedAt != firstTime {
			t.Fatalf("adopted created_at = %d, want %d", decoded.CreatedAt, firstTime)
		}
		if len(f.store.deletes) != 0 {
			t.Fatalf("unexpected deletes: %v", f.store.deletes)
		}
	})

	t.Run("stopped after manifest and input", func(t *testing.T) {
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		firstTime := f.clocks.clocks().Custody().Unix()

		f.store.beforePut = func(name string) error {
			if name == activeJobName(batchInfo.ID) {
				return refusedGCSPut{errors.New("403")}
			}
			return nil
		}
		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("first attempt = %#v, want 503", apiErr)
		}
		manifestObj, ok := f.store.object(manifestObjectName(batchInfo.ID))
		if !ok {
			t.Fatal("manifest missing")
		}
		inputObj, ok := f.store.object(inputObjectName(batchInfo.ID))
		if !ok {
			t.Fatal("input missing")
		}

		f.store.beforePut = nil
		f.clocks.advance(5 * time.Second)
		clearStoreActivity(f.store)

		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr != nil || status != http.StatusAccepted {
			t.Fatalf("second attempt = (%d, %q, %#v), want 202", status, answer, apiErr)
		}
		if _, err := sealedfmt.CheckHandedOn(answer, batchInfo, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("CheckHandedOn: %v", err)
		}
		afterManifest, _ := f.store.object(manifestObjectName(batchInfo.ID))
		afterInput, _ := f.store.object(inputObjectName(batchInfo.ID))
		if afterManifest.generation != manifestObj.generation || afterInput.generation != inputObj.generation {
			t.Fatalf("manifest or input rewritten: manifest %d->%d, input %d->%d",
				manifestObj.generation, afterManifest.generation, inputObj.generation, afterInput.generation)
		}
		var decoded Batch
		if err := json.Unmarshal(answer, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.CreatedAt != firstTime {
			t.Fatalf("adopted created_at = %d, want %d", decoded.CreatedAt, firstTime)
		}
		if len(f.store.deletes) != 0 {
			t.Fatalf("unexpected deletes: %v", f.store.deletes)
		}
	})

	t.Run("unreadable input replaced at its generation", func(t *testing.T) {
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())

		f.store.beforePut = func(name string) error {
			if name == activeJobName(batchInfo.ID) {
				return refusedGCSPut{errors.New("403")}
			}
			return nil
		}
		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil {
			t.Fatal("expected first attempt to fail")
		}
		f.store.beforePut = nil

		inputObj, ok := f.store.object(inputObjectName(batchInfo.ID))
		if !ok {
			t.Fatal("input missing")
		}
		badObj, err := f.store.Put(t.Context(), inputObjectName(batchInfo.ID), []byte("corrupted"), PutCondition{Generation: inputObj.generation})
		if err != nil {
			t.Fatal(err)
		}
		clearStoreActivity(f.store)

		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr != nil || status != http.StatusAccepted {
			t.Fatalf("resume with bad input = (%d, %q, %#v), want 202", status, answer, apiErr)
		}
		if _, err := sealedfmt.CheckHandedOn(answer, batchInfo, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("CheckHandedOn: %v", err)
		}
		replaced := false
		for i, name := range f.store.puts {
			if name == inputObjectName(batchInfo.ID) {
				replaced = true
				if f.store.conditions[i] != badObj.Generation {
					t.Fatalf("input replaced with condition %d, want %d", f.store.conditions[i], badObj.Generation)
				}
			}
		}
		if !replaced {
			t.Fatalf("bad input was not replaced: puts=%v", f.store.puts)
		}
		if len(f.store.deletes) != 0 {
			t.Fatalf("unexpected deletes: %v", f.store.deletes)
		}
	})

	t.Run("an input that is not the create's is replaced at its generation", func(t *testing.T) {
		// An input that opens is the create's only if it is for the create's
		// owner and has the create's count of requests; any other is
		// replaced at the generation read, as one that does not open is.
		two := []Request{{CustomID: "a", Body: json.RawMessage(`{}`)}, {CustomID: "b", Body: json.RawMessage(`{}`)}}
		for _, tc := range []struct {
			name    string
			payload encryptedPayload
		}{
			{"another owner", encryptedPayload{APIKeyLookupHash: trustedrouter.LookupHash("other"), Requests: two}},
			{"another count", encryptedPayload{APIKeyLookupHash: trustedrouter.LookupHash("owner"), Requests: append(slices.Clone(two), Request{CustomID: "c", Body: json.RawMessage(`{}`)})}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newSealedFixture(t)
				body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				manifestName, inputName := manifestObjectName(batchInfo.ID), inputObjectName(batchInfo.ID)
				f.store.beforePut = func(name string) error {
					if name == activeJobName(batchInfo.ID) {
						return refusedGCSPut{errors.New("403")}
					}
					return nil
				}
				if _, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body); apiErr == nil {
					t.Fatal("expected first attempt to fail")
				}
				f.store.beforePut = nil

				manifestObj, ok := f.store.object(manifestName)
				if !ok {
					t.Fatal("manifest missing")
				}
				p := f.service.storage.protector
				h, err := p.openSealedManifest(context.Background(), batchInfo.ID, manifestName, heldTestEpoch, manifestObj.data)
				if err != nil {
					t.Fatal(err)
				}
				plain, err := json.Marshal(tc.payload)
				if err != nil {
					t.Fatal(err)
				}
				sealed, err := p.seal(h, inputName, plain)
				if err != nil {
					t.Fatal(err)
				}
				inputObj, ok := f.store.object(inputName)
				if !ok {
					t.Fatal("input missing")
				}
				other, err := f.store.Put(t.Context(), inputName, sealed, PutCondition{Generation: inputObj.generation})
				if err != nil {
					t.Fatal(err)
				}
				clearStoreActivity(f.store)

				status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
				if apiErr != nil || status != http.StatusAccepted {
					t.Fatalf("resume with an input of %s = (%d, %q, %#v), want 202", tc.name, status, answer, apiErr)
				}
				replaced := false
				for i, name := range f.store.puts {
					if name == inputName {
						replaced = true
						if f.store.conditions[i] != other.Generation {
							t.Fatalf("input replaced with condition %d, want %d", f.store.conditions[i], other.Generation)
						}
					}
				}
				if !replaced {
					t.Fatalf("the input of %s was taken as the create's: puts=%v", tc.name, f.store.puts)
				}
				final, _ := f.store.object(inputName)
				opened, err := p.open(context.Background(), h, inputName, final.data)
				if err != nil {
					t.Fatal(err)
				}
				var got encryptedPayload
				if err := json.Unmarshal(opened, &got); err != nil {
					t.Fatal(err)
				}
				if got.APIKeyLookupHash != trustedrouter.LookupHash("owner") || len(got.Requests) != 2 {
					t.Fatalf("stored input is for %q with %d requests, want the create's", got.APIKeyLookupHash, len(got.Requests))
				}
			})
		}
	})
}

func TestSealedCreateRecordWriteOutcomes(t *testing.T) {
	t.Run("definite refusal removes nothing", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"refused put", refusedGCSPut{errors.New("403 forbidden")}},
			{"throttled", ErrThrottled},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newSealedFixture(t)
				body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				clearStoreActivity(f.store)
				refusedAt := -1
				f.store.beforePut = func(name string) error {
					if name == activeJobName(batchInfo.ID) {
						f.store.mu.Lock()
						refusedAt = len(f.store.gets)
						f.store.mu.Unlock()
						return tc.err
					}
					return nil
				}
				_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
				if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "batch_unavailable" {
					t.Fatalf("apiErr = %#v, want 503 batch_unavailable", apiErr)
				}
				// A refused write is known not to have been applied: the
				// create reads nothing back to find out, and does not answer
				// as for a write whose outcome is not known.
				if strings.Contains(apiErr.Message, batchInfo.ID) {
					t.Fatalf("message %q names the batch id, as for a write whose outcome is not known", apiErr.Message)
				}
				f.store.mu.Lock()
				readsAfter := slices.Clone(f.store.gets[max(refusedAt, 0):])
				f.store.mu.Unlock()
				if refusedAt < 0 || len(readsAfter) != 0 {
					t.Fatalf("reads after the refused write (at %d): %v", refusedAt, readsAfter)
				}
				if len(f.store.deletes) != 0 {
					t.Fatalf("unexpected deletes: %v", f.store.deletes)
				}
				if _, ok := f.store.object(manifestObjectName(batchInfo.ID)); !ok {
					t.Fatal("manifest was removed")
				}
				if _, ok := f.store.object(inputObjectName(batchInfo.ID)); !ok {
					t.Fatal("input was removed")
				}
			})
		}
	})

	t.Run("applied with lost answer returns 200 with receipt", func(t *testing.T) {
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		clearStoreActivity(f.store)
		f.store.afterPut = func(name string) error {
			if name == activeJobName(batchInfo.ID) {
				return errors.New("store: connection reset")
			}
			return nil
		}
		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr != nil || status != http.StatusOK {
			t.Fatalf("afterPut error = (%d, %q, %#v), want 200", status, answer, apiErr)
		}
		if _, err := sealedfmt.CheckHandedOn(answer, batchInfo, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("CheckHandedOn: %v", err)
		}
		if len(f.store.deletes) != 0 {
			t.Fatalf("unexpected deletes: %v", f.store.deletes)
		}
	})

	t.Run("unapplied uncertain error returns 503 naming batch id", func(t *testing.T) {
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		clearStoreActivity(f.store)
		f.store.beforePut = func(name string) error {
			if name == activeJobName(batchInfo.ID) {
				return errors.New("store: timeout")
			}
			return nil
		}
		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "batch_unavailable" {
			t.Fatalf("apiErr = %#v, want 503 batch_unavailable", apiErr)
		}
		if !strings.Contains(apiErr.Message, batchInfo.ID) {
			t.Fatalf("message %q does not name batch id %q", apiErr.Message, batchInfo.ID)
		}
		if len(f.store.deletes) != 0 {
			t.Fatalf("unexpected deletes: %v", f.store.deletes)
		}
	})
}

// misnamingStore is a store that, once on, fails every read of one name and
// answers a read of another with the object stored under the first, named
// as the first.
type misnamingStore struct {
	*fakeTimedStore
	on       bool
	from, to string
}

func (s *misnamingStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if s.on {
		switch name {
		case s.from:
			return StoredObject{}, errors.New("store: read failed")
		case s.to:
			return s.fakeTimedStore.Get(ctx, s.from)
		}
	}
	return s.fakeTimedStore.Get(ctx, name)
}

// The create's writes beside another writer of the same id.
func TestSealedCreateBesideAnotherWriter(t *testing.T) {
	t.Run("a manifest written meanwhile is taken up", func(t *testing.T) {
		// Another create of the same batch wrote the manifest after this one
		// looked for it and before it wrote its own: the write is refused,
		// and the manifest there, the create's own but for its time, is the
		// job's.
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		manifestName := manifestObjectName(batchInfo.ID)
		earlier := f.clocks.clocks().Custody().Unix() - 30
		theirs, _ := sealManifestFor(t, f, sealedCreateManifest(batchInfo, earlier))
		f.store.beforePut = func(name string) error {
			if name == manifestName {
				if _, ok := f.store.object(manifestName); !ok {
					putUnseen(f.store, manifestName, theirs)
				}
			}
			return nil
		}

		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr != nil || status != http.StatusAccepted {
			t.Fatalf("CreateSealed = (%d, %q, %#v), want 202", status, answer, apiErr)
		}
		if _, err := sealedfmt.CheckHandedOn(answer, batchInfo, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("CheckHandedOn: %v", err)
		}
		if stored, _ := f.store.object(manifestName); !bytes.Equal(stored.data, theirs) {
			t.Fatal("the manifest written meanwhile was replaced")
		}
		var decoded Batch
		if err := json.Unmarshal(answer, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.CreatedAt != earlier {
			t.Fatalf("created_at = %d, want the stored manifest's %d", decoded.CreatedAt, earlier)
		}
	})

	t.Run("a record written meanwhile is not written over", func(t *testing.T) {
		// Another create of the same batch wrote the job's record after this
		// one wrote the input: a record is written only where there is none,
		// and the one there is the job's.
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		activeName := activeJobName(batchInfo.ID)
		m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
		_, h := sealManifestFor(t, f, m)
		theirs := sealedJobRecord(t, f, h, m, activeName, func(j *job) { j.Status = StatusInProgress })
		f.store.afterPut = func(name string) error {
			if name == inputObjectName(batchInfo.ID) {
				putUnseen(f.store, activeName, theirs)
			}
			return nil
		}

		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr != nil || status != http.StatusOK {
			t.Fatalf("CreateSealed = (%d, %q, %#v), want 200 for the job written meanwhile", status, answer, apiErr)
		}
		if _, err := sealedfmt.CheckHandedOn(answer, batchInfo, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("CheckHandedOn: %v", err)
		}
		if stored, _ := f.store.object(activeName); !bytes.Equal(stored.data, theirs) {
			t.Fatal("the record written meanwhile was written over")
		}
		var decoded Batch
		if err := json.Unmarshal(answer, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Status != StatusInProgress {
			t.Fatalf("status = %q, want the stored record's %q", decoded.Status, StatusInProgress)
		}
	})

	otherSuite, otherKey := anotherResultSeal(t, sealedfmt.SuiteX25519)
	for _, tc := range []struct {
		name   string
		change func(m *sealedfmt.Manifest)
	}{
		{"a job of another header", func(m *sealedfmt.Manifest) { m.Seal.HeaderHash[0] ^= 0xff }},
		{"a job of the create's header with another count", func(m *sealedfmt.Manifest) { m.Count = 3 }},
		{"a job of the create's header with another result key", func(m *sealedfmt.Manifest) {
			m.Seal.ResultSuite, m.Seal.ResultKey = otherSuite, otherKey
		}},
	} {
		t.Run("the confirmation does not take "+tc.name, func(t *testing.T) {
			// The record write failed and was not applied, and meanwhile the
			// manifest and the record under the id became another job's.
			// That job is not the create's, and confirms nothing.
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			activeName := activeJobName(batchInfo.ID)
			m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
			tc.change(&m)
			theirManifest, h := sealManifestFor(t, f, m)
			theirRecord := sealedJobRecord(t, f, h, m, activeName, nil)
			f.store.beforePut = func(name string) error {
				if name != activeName {
					return nil
				}
				putUnseen(f.store, manifestObjectName(batchInfo.ID), theirManifest)
				putUnseen(f.store, activeName, theirRecord)
				return errors.New("store: timeout")
			}

			_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || !strings.Contains(apiErr.Message, batchInfo.ID) {
				t.Fatalf("apiErr = %#v, want 503 naming the batch id", apiErr)
			}
		})
	}

	t.Run("the confirmation takes an object only under the name it read", func(t *testing.T) {
		// The record was written and its answer lost. The store then fails
		// the read of the active name and answers the read of the terminal
		// name with the active record: an answer under another name than
		// the one read confirms nothing.
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		activeName := activeJobName(batchInfo.ID)
		store := &misnamingStore{fakeTimedStore: f.store, from: activeName, to: terminalJobName(batchInfo.ID)}
		f.service.store = store
		f.store.afterPut = func(name string) error {
			if name == activeName {
				store.on = true
				return errors.New("store: connection reset")
			}
			return nil
		}

		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || !strings.Contains(apiErr.Message, batchInfo.ID) {
			t.Fatalf("apiErr = %#v, want 503 naming the batch id", apiErr)
		}
	})

	t.Run("an epoch no longer usable once the record is sealed writes no record", func(t *testing.T) {
		// The permission is asked again just before the record is written:
		// once the record is sealed, an epoch this instance may no longer
		// use writes no record.
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		f.store.afterPut = func(name string) error {
			if name == inputObjectName(batchInfo.ID) {
				// The next operation with the held key is the record's MAC.
				f.keys.afterOp = func() { f.keys.setUsable(heldTestEpoch, false) }
			}
			return nil
		}

		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "sealing_key_unavailable" {
			t.Fatalf("apiErr = %#v, want 503 sealing_key_unavailable", apiErr)
		}
		if _, ok := f.store.object(activeJobName(batchInfo.ID)); ok {
			t.Fatal("a record was written for an epoch this instance may no longer use")
		}
	})
}

func TestSealedCreateIDConflict(t *testing.T) {
	owner := trustedrouter.LookupHash("owner")

	t.Run("unsealed schema 2 at active", func(t *testing.T) {
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		createdAt := f.clocks.clocks().Custody().Unix()
		m := schema2ManagedManifest(batchInfo.ID, owner, heldTestEpoch, createdAt, false)
		manifestBytes, h := sealSchema2Manifest(t, f.service.storage.protector, m, manifestObjectName(batchInfo.ID))
		if _, err := f.store.Put(t.Context(), manifestObjectName(batchInfo.ID), manifestBytes, PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		req := CreateRequest{Endpoint: m.Endpoint, Model: m.Model, Requests: []Request{{CustomID: "a"}, {CustomID: "b"}}}
		j := newJob(batchInfo.ID, owner, req, time.Unix(createdAt, 0))
		j.EndBound = endBound(m.EndBound)
		plain, err := json.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		env, err := f.service.storage.protector.sealRecord(h, activeJobName(batchInfo.ID), plain)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Put(t.Context(), activeJobName(batchInfo.ID), env, PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		clearStoreActivity(f.store)

		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil || apiErr.Status != http.StatusConflict || apiErr.Code != "batch_id_conflict" {
			t.Fatalf("apiErr = %#v, want 409 batch_id_conflict", apiErr)
		}
		if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
			t.Fatalf("modified store on conflict: puts=%v deletes=%v", f.store.puts, f.store.deletes)
		}
	})

	t.Run("schema 1 at active", func(t *testing.T) {
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		createdAt := f.clocks.clocks().Custody().Unix()
		m := format3.Manifest{
			BatchID:       batchInfo.ID,
			Kind:          format3.KindManaged,
			Owner:         owner,
			Endpoint:      "/v1/chat/completions",
			Model:         "openai/gpt-4o-mini",
			Count:         2,
			CreatedAt:     createdAt,
			DeadlineBound: createdAt + sealedManagedDeadlineSeconds,
			Epoch:         heldTestEpoch,
		}
		manifestBytes, h, err := f.service.storage.protector.sealManifest(m, manifestObjectName(batchInfo.ID))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Put(t.Context(), manifestObjectName(batchInfo.ID), manifestBytes, PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		req := CreateRequest{Endpoint: m.Endpoint, Model: m.Model, Requests: []Request{{CustomID: "a"}, {CustomID: "b"}}}
		j := newJob(batchInfo.ID, owner, req, time.Unix(createdAt, 0))
		plain, err := json.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		env, err := f.service.storage.protector.sealRecord(h, activeJobName(batchInfo.ID), plain)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Put(t.Context(), activeJobName(batchInfo.ID), env, PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		clearStoreActivity(f.store)

		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil || apiErr.Status != http.StatusConflict || apiErr.Code != "batch_id_conflict" {
			t.Fatalf("apiErr = %#v, want 409 batch_id_conflict", apiErr)
		}
		if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
			t.Fatalf("modified store on conflict: puts=%v deletes=%v", f.store.puts, f.store.deletes)
		}
	})

	t.Run("format 2 at active", func(t *testing.T) {
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		createdAt := f.clocks.clocks().Custody().Unix()
		req := CreateRequest{Endpoint: "/v1/chat/completions", Model: "openai/gpt-4o-mini", Requests: []Request{{CustomID: "a"}}}
		j := newJob(batchInfo.ID, owner, req, time.Unix(createdAt, 0))
		plain, err := json.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Put(t.Context(), activeJobName(batchInfo.ID), plain, PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		clearStoreActivity(f.store)

		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil || apiErr.Status != http.StatusConflict || apiErr.Code != "batch_id_conflict" {
			t.Fatalf("apiErr = %#v, want 409 batch_id_conflict", apiErr)
		}
		if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
			t.Fatalf("modified store on conflict: puts=%v deletes=%v", f.store.puts, f.store.deletes)
		}
	})

	// A manifest alone, with no record beside it, is adopted only if it
	// carries the create's header hash (step 3 design, the create's step
	// 9); one that does not is a
	// failed check, not a job of another header.
	t.Run("sealed manifest with another header hash", func(t *testing.T) {
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		createdAt := f.clocks.clocks().Custody().Unix()
		otherHash := batchInfo.HeaderHash
		otherHash[0] ^= 0xff
		m := sealedfmt.Manifest{
			BatchID:       batchInfo.ID,
			Kind:          format3.KindManaged,
			Sealed:        true,
			Owner:         owner,
			Endpoint:      "/v1/chat/completions",
			Model:         "openai/gpt-4o-mini",
			Count:         2,
			CreatedAt:     createdAt,
			DeadlineBound: createdAt + sealedManagedDeadlineSeconds,
			Epoch:         heldTestEpoch,
			EndBound:      createdAt + sealedManagedEndSeconds,
			Seal: &sealedfmt.ManifestSeal{
				HeaderHash:  otherHash,
				ResultSuite: sealedfmt.SuiteX25519,
				ResultKey:   batchInfo.Header.ResultKey,
			},
		}
		manifestBytes, _, err := f.service.storage.protector.sealSealedManifest(m, manifestObjectName(batchInfo.ID))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Put(t.Context(), manifestObjectName(batchInfo.ID), manifestBytes, PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		clearStoreActivity(f.store)

		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil || apiErr.Status != http.StatusInternalServerError || apiErr.Code != "batch_state_invalid" {
			t.Fatalf("apiErr = %#v, want 500 batch_state_invalid", apiErr)
		}
		if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
			t.Fatalf("modified store on conflict: puts=%v deletes=%v", f.store.puts, f.store.deletes)
		}
	})
}

// A sealed job already stored under the id answers for a create only when
// it is that create's job: one whose manifest names another header is a
// conflict, and one with the create's header whose manifest disagrees with
// the create in its epoch, owner, endpoint, model, count, or the result
// suite and key its answers are sealed to, is stored state that is not
// valid. Neither answer writes.
func TestSealedCreateStoredJobMustBeTheCreates(t *testing.T) {
	otherSuite, otherSuiteKey := anotherResultSeal(t, sealedfmt.SuiteXWing)
	sameSuite, otherKey := anotherResultSeal(t, sealedfmt.SuiteX25519)
	cases := []struct {
		name       string
		change     func(m *sealedfmt.Manifest)
		wantStatus int
		wantCode   string
	}{
		{"another header", func(m *sealedfmt.Manifest) { m.Seal.HeaderHash[0] ^= 0xff }, http.StatusConflict, "batch_id_conflict"},
		{"the create's header with another result key", func(m *sealedfmt.Manifest) {
			m.Seal.ResultSuite, m.Seal.ResultKey = sameSuite, otherKey
		}, http.StatusInternalServerError, "batch_state_invalid"},
		{"the create's header with another result suite", func(m *sealedfmt.Manifest) {
			m.Seal.ResultSuite, m.Seal.ResultKey = otherSuite, otherSuiteKey
		}, http.StatusInternalServerError, "batch_state_invalid"},
		{"the create's header with another count", func(m *sealedfmt.Manifest) { m.Count = 3 }, http.StatusInternalServerError, "batch_state_invalid"},
		{"the create's header under another epoch", func(m *sealedfmt.Manifest) { m.Epoch = heldOtherEpoch }, http.StatusInternalServerError, "batch_state_invalid"},
		{"the create's header for another owner", func(m *sealedfmt.Manifest) { m.Owner = trustedrouter.LookupHash("other") }, http.StatusInternalServerError, "batch_state_invalid"},
		{"the create's header with another endpoint", func(m *sealedfmt.Manifest) { m.Endpoint = "/v1/embeddings" }, http.StatusInternalServerError, "batch_state_invalid"},
		{"the create's header with another model", func(m *sealedfmt.Manifest) { m.Model = "openai/gpt-4o" }, http.StatusInternalServerError, "batch_state_invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
			tc.change(&m)
			if m.Epoch != heldTestEpoch {
				// The instance holds the other epoch too, so the job opens.
				f.keys.setUsable(m.Epoch, true)
				f.service.storage.marks.writeAll(t.Context())
			}
			manifestBytes, h := sealManifestFor(t, f, m)
			putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
			record := sealedJobRecord(t, f, h, m, activeJobName(batchInfo.ID), nil)
			putUnseen(f.store, activeJobName(batchInfo.ID), record)
			if _, err := f.service.loadSealedJob(t.Context(), StoredObject{Name: activeJobName(batchInfo.ID), Data: record}); err != nil {
				t.Fatalf("the stored job does not load by itself: %v", err)
			}
			clearStoreActivity(f.store)

			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr == nil || apiErr.Status != tc.wantStatus || apiErr.Code != tc.wantCode {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want %d %s", status, answer, apiErr, tc.wantStatus, tc.wantCode)
			}
			if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
				t.Fatalf("modified store: puts=%v deletes=%v", f.store.puts, f.store.deletes)
			}
		})
	}
}

// A manifest under the id with no record beside it, as a create that stopped
// after its manifest leaves it, is taken up only when it is the create's: one
// with the create's header that disagrees with the create in its owner,
// endpoint, model, count, or result suite and key is stored state that is
// not valid, and nothing is written beside it. (One under another epoch does
// not open under the create's.)
func TestSealedCreateStoredManifestMustBeTheCreates(t *testing.T) {
	otherSuite, otherSuiteKey := anotherResultSeal(t, sealedfmt.SuiteXWing)
	sameSuite, otherKey := anotherResultSeal(t, sealedfmt.SuiteX25519)
	cases := []struct {
		name   string
		change func(m *sealedfmt.Manifest)
	}{
		{"another result key", func(m *sealedfmt.Manifest) { m.Seal.ResultSuite, m.Seal.ResultKey = sameSuite, otherKey }},
		{"another result suite", func(m *sealedfmt.Manifest) { m.Seal.ResultSuite, m.Seal.ResultKey = otherSuite, otherSuiteKey }},
		{"another count", func(m *sealedfmt.Manifest) { m.Count = 3 }},
		{"another owner", func(m *sealedfmt.Manifest) { m.Owner = trustedrouter.LookupHash("other") }},
		{"another endpoint", func(m *sealedfmt.Manifest) { m.Endpoint = "/v1/embeddings" }},
		{"another model", func(m *sealedfmt.Manifest) { m.Model = "openai/gpt-4o" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
			tc.change(&m)
			manifestBytes, _ := sealManifestFor(t, f, m)
			putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
			clearStoreActivity(f.store)

			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr == nil || apiErr.Status != http.StatusInternalServerError || apiErr.Code != "batch_state_invalid" {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want 500 batch_state_invalid", status, answer, apiErr)
			}
			if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
				t.Fatalf("modified store: puts=%v deletes=%v", f.store.puts, f.store.deletes)
			}
		})
	}
}

// The answer to a create never carries results, even when the stored job it
// answers with has some.
func TestSealedCreateAnswerCarriesNoResults(t *testing.T) {
	f := newSealedFixture(t)
	body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
	manifestBytes, h := sealManifestFor(t, f, m)
	putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
	record := sealedJobRecord(t, f, h, m, activeJobName(batchInfo.ID), func(j *job) {
		j.Results = []Result{{ID: "result-0", CustomID: "a"}}
	})
	putUnseen(f.store, activeJobName(batchInfo.ID), record)
	stored, err := f.service.loadSealedJob(t.Context(), StoredObject{Name: activeJobName(batchInfo.ID), Data: record})
	if err != nil || len(stored.Results) != 1 {
		t.Fatalf("the stored job = (%d results, %v), want it to load with its result", len(stored.Results), err)
	}

	status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
	if apiErr != nil || status != http.StatusOK {
		t.Fatalf("CreateSealed = (%d, %q, %#v), want 200", status, answer, apiErr)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(answer, &members); err != nil {
		t.Fatal(err)
	}
	if got := string(members["results"]); got != "null" {
		t.Fatalf("answer results = %s, want null", got)
	}
}

func TestSealedCreateRefusals(t *testing.T) {
	orderEight, err := hex.DecodeString("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
	if err != nil {
		t.Fatal(err)
	}

	type refusalCase struct {
		name           string
		cfg            sealedFixtureConfig
		bearer         string
		prepare        func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch)
		wantStatus     int
		wantCode       string
		wantParam      string
		wantRetryAfter int
		wantStage      string
		wantSigned     bool
		check          func(t *testing.T, f *sealedFixture, body []byte, batchInfo sealedfmt.Batch, answer []byte)
	}

	contextsOpened := func(want int) func(t *testing.T, f *sealedFixture, _ []byte, _ sealedfmt.Batch, _ []byte) {
		return func(t *testing.T, f *sealedFixture, _ []byte, _ sealedfmt.Batch, _ []byte) {
			if _, contexts, _, _ := f.sealed.counts(); contexts != want {
				t.Fatalf("contexts opened = %d, want %d", contexts, want)
			}
		}
	}

	cases := []refusalCase{
		{
			name:   "bearer refused",
			bearer: "bad-key",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				return b, info
			},
			wantStatus: http.StatusUnauthorized,
			wantCode:   "invalid_api_key",
			wantStage:  "auth",
		},
		{
			name:   "not json",
			bearer: "owner",
			prepare: func(t *testing.T, _ *sealedFixture) ([]byte, sealedfmt.Batch) {
				return []byte("not json"), sealedfmt.Batch{}
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "bad_request",
			wantStage:  "form",
		},
		{
			name:   "members out of order",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				reordered := strings.Replace(string(b), `{"endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini",`, `{"model":"openai/gpt-4o-mini","endpoint":"/v1/chat/completions",`, 1)
				return []byte(reordered), info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "bad_request",
			wantStage:  "form",
		},
		{
			name:   "member missing",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				missing := strings.Replace(string(b), `,"model":"openai/gpt-4o-mini"`, "", 1)
				return []byte(missing), info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "bad_request",
			wantStage:  "form",
		},
		{
			name:   "count mismatch",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				wrong := strings.Replace(string(b), `"count":2}`, `"count":1}`, 1)
				return []byte(wrong), info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "bad_request",
			wantStage:  "form",
		},
		{
			name:   "unusable result key all zero",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", "openai/gpt-4o-mini", nil, nil, defaultSealedRequests(), func(h *sealedfmt.Header) {
					h.ResultKey = make([]byte, 32)
				})
				return b, info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "result_key_unusable",
			wantParam:  "seal.result_key",
			wantStage:  "form",
		},
		{
			name:   "unusable result key small order",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", "openai/gpt-4o-mini", nil, nil, defaultSealedRequests(), func(h *sealedfmt.Header) {
					h.ResultKey = bytes.Clone(orderEight)
				})
				return b, info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "result_key_unusable",
			wantParam:  "seal.result_key",
			wantStage:  "form",
		},
		{
			name:   "body over size limit",
			bearer: "owner",
			prepare: func(t *testing.T, _ *sealedFixture) ([]byte, sealedfmt.Batch) {
				oversized := make([]byte, sealedfmt.MaxCreateBytes+1)
				copy(oversized, `{"seal":{}}`)
				return oversized, sealedfmt.Batch{}
			},
			wantStatus: http.StatusRequestEntityTooLarge,
			wantCode:   "batch_too_large",
			wantParam:  "requests",
			wantStage:  "form",
		},
		{
			// A seal block over its own limit, in a body well under the
			// create's, is a body that is not in its form: 400, and nothing
			// about the requests.
			name:   "seal block over its size limit",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				padded := strings.Replace(string(b), `"seal":{`, `"seal":{`+strings.Repeat(" ", sealedfmt.MaxSealBlockBytes), 1)
				if len(padded) != len(b)+sealedfmt.MaxSealBlockBytes || len(padded) > sealedfmt.MaxCreateBytes/1000 {
					t.Fatalf("padded create of %d bytes", len(padded))
				}
				return []byte(padded), info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "bad_request",
			wantStage:  "form",
		},
		{
			name:   "pool block refused",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				pool := []byte(`{"max_price":"150%","finish_within":"2d"}`)
				terms := &sealedfmt.PoolTerms{
					MaxPrice:     "150%",
					FinishWithin: "2d",
					OnDeadline:   sealedfmt.DefaultOnDeadline,
					MinPrivacy:   sealedfmt.DefaultMinPrivacy,
				}
				b, info, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", "openai/gpt-4o-mini", pool, terms, defaultSealedRequests(), nil)
				return b, info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "sealed_pool_unavailable",
			wantParam:  "pool",
			wantStage:  "clear",
		},
		{
			name:   "unsupported endpoint",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeSealedCreate(t, f.sealed, "/v1/completions", "openai/gpt-4o-mini", nil, nil, defaultSealedRequests(), nil)
				return b, info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "unsupported_endpoint",
			wantParam:  "endpoint",
			wantStage:  "clear",
		},
		{
			name:   "model with leading space",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", " openai/gpt-4o-mini", nil, nil, defaultSealedRequests(), nil)
				return b, info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "bad_request",
			wantParam:  "model",
			wantStage:  "clear",
		},
		{
			name:   "fan-out model refused",
			cfg:    sealedFixtureConfig{fanOut: func(model string) bool { return model == "trustedrouter/advisor" }},
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", "trustedrouter/advisor", nil, nil, defaultSealedRequests(), nil)
				return b, info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "sealed_model_unavailable",
			wantParam:  "model",
			wantStage:  "clear",
		},
		{
			name:   "a service without the rule for models that fan out",
			cfg:    sealedFixtureConfig{noFanOutRule: true},
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				return b, info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "sealed_model_unavailable",
			wantParam:  "model",
			wantStage:  "clear",
		},
		{
			name:   "no held runtime",
			cfg:    sealedFixtureConfig{noHeld: true},
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				return b, info
			},
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "sealing_key_unavailable",
			wantRetryAfter: 5,
			wantStage:      "key",
		},
		{
			name:   "runtime without sealed keys",
			cfg:    sealedFixtureConfig{noSealed: true},
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				return b, info
			},
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "sealing_key_unavailable",
			wantRetryAfter: 5,
			wantStage:      "key",
		},
		{
			name:   "runtime not ready",
			cfg:    sealedFixtureConfig{notReady: true},
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				return b, info
			},
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "sealing_key_unavailable",
			wantRetryAfter: 5,
			wantStage:      "key",
		},
		{
			name:   "lost marker under id",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				marker := format3.Marker{
					BatchID: info.ID,
					Epoch:   heldTestEpoch,
					Owner:   trustedrouter.LookupHash("owner"),
					Phase:   format3.PhaseMarked,
					At:      f.clocks.clocks().Custody().Unix(),
				}
				data, err := marker.Encode()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.store.Put(t.Context(), lostMarkerName(info.ID), data, PutCondition{Generation: 0}); err != nil {
					t.Fatal(err)
				}
				return b, info
			},
			wantStatus: http.StatusGone,
			wantCode:   "sealing_key_lost",
			wantStage:  "stored",
		},
		{
			// The markers come before the keys: a batch that was given up
			// is answered as such while the keyring is not ready yet.
			name:   "lost marker under id while the keyring is not ready",
			cfg:    sealedFixtureConfig{notReady: true},
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				putLostMarker(t, f, info.ID)
				return b, info
			},
			wantStatus: http.StatusGone,
			wantCode:   "sealing_key_lost",
			wantStage:  "stored",
			check: func(t *testing.T, f *sealedFixture, _ []byte, _ sealedfmt.Batch, _ []byte) {
				if lookups, contexts, requests, signatures := f.sealed.counts(); lookups != 0 || contexts != 0 || requests != 0 || signatures != 0 {
					t.Fatalf("keyring asked: lookups=%d contexts=%d requests=%d signatures=%d", lookups, contexts, requests, signatures)
				}
			},
		},
		{
			// A keyring that is not ready keeps its own answer for any
			// other look: a marker that cannot be read does not change it.
			name:   "unreadable lost marker while the keyring is not ready",
			cfg:    sealedFixtureConfig{notReady: true},
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				putUnseen(f.store, lostMarkerName(info.ID), []byte("{"))
				return b, info
			},
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "sealing_key_unavailable",
			wantRetryAfter: 5,
			wantStage:      "key",
		},
		{
			name:   "unknown key id",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", "openai/gpt-4o-mini", nil, nil, defaultSealedRequests(), func(h *sealedfmt.Header) {
					h.KeyID = "00000000000000000000000000000000"
				})
				return b, info
			},
			wantStatus: http.StatusConflict,
			wantCode:   "sealing_key_unknown",
			wantParam:  "seal.key_id",
			wantStage:  "key",
			check: func(t *testing.T, f *sealedFixture, body []byte, _ sealedfmt.Batch, answer []byte) {
				if len(answer) != 0 {
					t.Fatalf("unknown key id returned raw body %q, want nil (not a signed refusal)", answer)
				}
				if got := f.asks.Load(); got != 1 {
					t.Fatalf("asks after first unknown key = %d, want 1", got)
				}
				// A second unknown-key create inside 30s asks peers no more.
				f.clocks.advanceRunning(10 * time.Second)
				_, _, err2 := f.service.CreateSealed(t.Context(), "owner", body)
				if err2 == nil || err2.Status != http.StatusConflict || err2.Code != "sealing_key_unknown" {
					t.Fatalf("second unknown key = %#v", err2)
				}
				if got := f.asks.Load(); got != 1 {
					t.Fatalf("asks after second unknown key inside 30s = %d, want 1", got)
				}
			},
		},
		{
			name:   "no permission for epoch",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				f.clocks.advanceRunning(heldPermissionFor)
				return b, info
			},
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "sealing_key_unavailable",
			wantRetryAfter: 5,
			wantStage:      "key",
			check: func(t *testing.T, f *sealedFixture, _ []byte, batchInfo sealedfmt.Batch, _ []byte) {
				// The permission is asked as soon as the epoch is known: the
				// job's records are not read for an epoch this instance may not use.
				f.store.mu.Lock()
				defer f.store.mu.Unlock()
				for _, name := range f.store.gets {
					if name == activeJobName(batchInfo.ID) || name == terminalJobName(batchInfo.ID) {
						t.Fatalf("read %s for an epoch this instance may not use; reads=%v", name, f.store.gets)
					}
				}
			},
		},
		{
			name:   "keyring window closed although times look open",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				f.sealed.setWindowClosed(true)
				return b, info
			},
			wantStatus: http.StatusConflict,
			wantCode:   "sealing_key_expired",
			wantStage:  "expired",
			wantSigned: true,
			check: func(t *testing.T, f *sealedFixture, _ []byte, batchInfo sealedfmt.Batch, answer []byte) {
				refusal, err := sealedfmt.RefusalFromAnswer(answer)
				if err != nil {
					t.Fatalf("RefusalFromAnswer: %v", err)
				}
				reason, err := sealedfmt.CheckRefusal(refusal, batchInfo, f.sealed.signingPublicKey())
				if err != nil || reason != sealedfmt.ReasonSealWindowClosed {
					t.Fatalf("CheckRefusal = (%q, %v), want %q", reason, err, sealedfmt.ReasonSealWindowClosed)
				}
			},
		},
		{
			name:   "changed encapsulation",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				parsed, err := sealedfmt.ParseCreate(b)
				if err != nil {
					t.Fatal(err)
				}
				parsed.Seal.Enc[0] ^= 0xff
				changed, err := sealedfmt.EncodeCreate(parsed.Endpoint, parsed.Model, parsed.Seal, nil, parsed.Requests)
				if err != nil {
					t.Fatal(err)
				}
				return changed, sealedfmt.Batch{}
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "sealed_request_invalid",
			wantParam:  "requests[0]",
			wantStage:  "open",
		},
		{
			name:   "changed third request",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				reqs := [][]byte{
					[]byte(`{"custom_id":"r0","body":{"messages":[{"role":"user","content":"0"}]}}`),
					[]byte(`{"custom_id":"r1","body":{"messages":[{"role":"user","content":"1"}]}}`),
					[]byte(`{"custom_id":"r2","body":{"messages":[{"role":"user","content":"2"}]}}`),
				}
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, reqs)
				parsed, err := sealedfmt.ParseCreate(b)
				if err != nil {
					t.Fatal(err)
				}
				parsed.Requests[2][0] ^= 0xff
				changed, err := sealedfmt.EncodeCreate(parsed.Endpoint, parsed.Model, parsed.Seal, nil, parsed.Requests)
				if err != nil {
					t.Fatal(err)
				}
				return changed, info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "sealed_request_invalid",
			wantParam:  "requests[2]",
			wantStage:  "open",
		},
		{
			name:   "same body from other owner",
			bearer: "other",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				return b, info
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "sealed_request_invalid",
			wantParam:  "requests[0]",
			wantStage:  "open",
		},
		{
			name:   "key no longer known at the opening",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				// The keyring found the epoch by the key's id and no longer
				// has the key when the context is opened: the key is
				// unknown, and the peers are asked for epochs as for a key
				// unknown at the lookup.
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				f.store.beforeGet = func(_ context.Context, name string) error {
					if name == activeJobName(info.ID) {
						f.sealed.forgetSealingKey()
					}
					return nil
				}
				return b, info
			},
			wantStatus: http.StatusConflict,
			wantCode:   "sealing_key_unknown",
			wantParam:  "seal.key_id",
			wantStage:  "key",
			check: func(t *testing.T, f *sealedFixture, body []byte, batchInfo sealedfmt.Batch, answer []byte) {
				contextsOpened(0)(t, f, body, batchInfo, answer)
				if got := f.asks.Load(); got != 1 {
					t.Fatalf("asks = %d, want 1", got)
				}
			},
		},
		{
			name:   "epoch no longer usable at the opening",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				// The permission is asked again after the read of the
				// record's name, and again when the context is opened (as
				// TestPermittedSealedKeysAskAtEachAct shows): an epoch this
				// instance may no longer use is a key that is unavailable,
				// not a request that does not open.
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				f.store.beforeGet = func(_ context.Context, name string) error {
					if name == activeJobName(info.ID) {
						f.keys.setUsable(heldTestEpoch, false)
					}
					return nil
				}
				return b, info
			},
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "sealing_key_unavailable",
			wantRetryAfter: 5,
			wantStage:      "key",
			check:          contextsOpened(0),
		},
		{
			name:   "epoch no longer held at the opening",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				// A keyring that no longer holds the epoch when the context
				// is opened answers as an epoch this instance may not use.
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				f.store.beforeGet = func(_ context.Context, name string) error {
					if name == activeJobName(info.ID) {
						f.sealed.setNotHeld(true)
					}
					return nil
				}
				return b, info
			},
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "sealing_key_unavailable",
			wantRetryAfter: 5,
			wantStage:      "key",
			check:          contextsOpened(0),
		},
		{
			name:   "epoch no longer usable while the requests are opened",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				// The permission is asked again for every request: an epoch
				// this instance may no longer use once the context is open is
				// a key that is unavailable, not a request that does not open.
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				f.sealed.afterOpenCreate = func() { f.keys.setUsable(heldTestEpoch, false) }
				return b, info
			},
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "sealing_key_unavailable",
			wantRetryAfter: 5,
			wantStage:      "key",
			check:          contextsOpened(1),
		},
		{
			name:   "epoch no longer held while the requests are opened",
			bearer: "owner",
			prepare: func(t *testing.T, f *sealedFixture) ([]byte, sealedfmt.Batch) {
				// A keyring that stops holding the epoch once the context is
				// open answers as an epoch this instance may not use.
				b, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				f.sealed.afterOpenCreate = func() { f.sealed.setNotHeld(true) }
				return b, info
			},
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       "sealing_key_unavailable",
			wantRetryAfter: 5,
			wantStage:      "key",
			check:          contextsOpened(1),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixtureConfigured(t, tc.cfg)
			body, batchInfo := tc.prepare(t, f)
			beforeObjects := nonHolderStoreNames(f.store)
			clearStoreActivity(f.store)
			f.clearLogs()

			status, answer, apiErr := f.service.CreateSealed(t.Context(), tc.bearer, body)
			if tc.wantSigned {
				if apiErr != nil || status != tc.wantStatus {
					t.Fatalf("CreateSealed = (%d, %q, %#v), want signed status %d", status, answer, apiErr, tc.wantStatus)
				}
				var env struct {
					Error struct {
						Code string `json:"code"`
					} `json:"error"`
				}
				if err := json.Unmarshal(answer, &env); err != nil || env.Error.Code != tc.wantCode {
					t.Fatalf("signed answer = %q (err=%v), want code %q", answer, err, tc.wantCode)
				}
			} else {
				if apiErr == nil {
					t.Fatalf("CreateSealed = (%d, %q, nil), want error %d %s", status, answer, tc.wantStatus, tc.wantCode)
				}
				if apiErr.Status != tc.wantStatus || apiErr.Code != tc.wantCode || apiErr.RetryAfter != tc.wantRetryAfter {
					t.Fatalf("apiErr = %#v, want status=%d code=%q retryAfter=%d", apiErr, tc.wantStatus, tc.wantCode, tc.wantRetryAfter)
				}
				if tc.wantParam != "" && apiErr.Param != tc.wantParam {
					t.Fatalf("apiErr.Param = %q, want %q", apiErr.Param, tc.wantParam)
				}
			}

			if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
				t.Fatalf("refused create wrote or deleted: puts=%v deletes=%v", f.store.puts, f.store.deletes)
			}
			if afterObjects := nonHolderStoreNames(f.store); !slices.Equal(afterObjects, beforeObjects) {
				t.Fatalf("store objects changed: before=%v after=%v", beforeObjects, afterObjects)
			}

			wantLine := "batch.sealed_refused stage=" + tc.wantStage
			lines := f.logLines()
			if len(lines) != 1 || lines[0] != wantLine {
				t.Fatalf("logs = %v, want [%q]", lines, wantLine)
			}
			if tc.check != nil {
				tc.check(t, f, body, batchInfo, answer)
			}
		})
	}
}

func TestSealedCreateSignedRefusals(t *testing.T) {
	t.Run("seal window grace boundary 119 accepted and 120 refused", func(t *testing.T) {
		f := newSealedFixture(t)
		now := f.clocks.clocks().Custody().Unix()
		f.sealed.setEpoch(func(e *HeldEpoch) {
			e.SealNotAfter = now - 119
		})
		body1, info1, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body1)
		if apiErr != nil || status != http.StatusAccepted {
			t.Fatalf("at SealNotAfter+119: (%d, %q, %#v), want 202", status, answer, apiErr)
		}
		if _, err := sealedfmt.CheckHandedOn(answer, info1, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("CheckHandedOn: %v", err)
		}

		// One second later: SealNotAfter + 120 -> 409 signed refusal for a new batch.
		f.clocks.advance(time.Second)
		body2, info2, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		status2, answer2, apiErr2 := f.service.CreateSealed(t.Context(), "owner", body2)
		if apiErr2 != nil || status2 != http.StatusConflict {
			t.Fatalf("at SealNotAfter+120: (%d, %q, %#v), want 409", status2, answer2, apiErr2)
		}
		refusal, err := sealedfmt.RefusalFromAnswer(answer2)
		if err != nil {
			t.Fatalf("RefusalFromAnswer: %v", err)
		}
		reason, err := sealedfmt.CheckRefusal(refusal, info2, f.sealed.signingPublicKey())
		if err != nil || reason != sealedfmt.ReasonSealWindowClosed {
			t.Fatalf("CheckRefusal = (%q, %v), want %q", reason, err, sealedfmt.ReasonSealWindowClosed)
		}
		// Refusal does not check out for another batch.
		if _, err := sealedfmt.CheckRefusal(refusal, info1, f.sealed.signingPublicKey()); err == nil {
			t.Fatal("refusal verified for another batch")
		}

		// The job that already exists is still answered 200 after the window closed.
		status3, answer3, apiErr3 := f.service.CreateSealed(t.Context(), "owner", body1)
		if apiErr3 != nil || status3 != http.StatusOK {
			t.Fatalf("existing job after window closed = (%d, %q, %#v), want 200", status3, answer3, apiErr3)
		}
		if _, err := sealedfmt.CheckHandedOn(answer3, info1, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("existing job CheckHandedOn: %v", err)
		}
	})

	t.Run("hard end beyond epoch boundary", func(t *testing.T) {
		f := newSealedFixture(t)
		now := f.clocks.clocks().Custody().Unix()
		f.sealed.setEpoch(func(e *HeldEpoch) {
			e.OpenNotAfter = now + openMarginSeconds + sealedManagedEndSeconds
		})
		bodyExact, infoExact, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", bodyExact)
		if apiErr != nil || status != http.StatusAccepted {
			t.Fatalf("exact margin: (%d, %q, %#v), want 202", status, answer, apiErr)
		}
		if _, err := sealedfmt.CheckHandedOn(answer, infoExact, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("CheckHandedOn: %v", err)
		}

		f.sealed.setEpoch(func(e *HeldEpoch) {
			e.OpenNotAfter = now + openMarginSeconds + sealedManagedEndSeconds - 1
		})
		bodyShort, infoShort, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		status2, answer2, apiErr2 := f.service.CreateSealed(t.Context(), "owner", bodyShort)
		if apiErr2 != nil || status2 != http.StatusConflict {
			t.Fatalf("short by 1s: (%d, %q, %#v), want 409", status2, answer2, apiErr2)
		}
		refusal, err := sealedfmt.RefusalFromAnswer(answer2)
		if err != nil {
			t.Fatalf("RefusalFromAnswer: %v", err)
		}
		reason, err := sealedfmt.CheckRefusal(refusal, infoShort, f.sealed.signingPublicKey())
		if err != nil || reason != sealedfmt.ReasonHardEndBeyondEpoch {
			t.Fatalf("CheckRefusal = (%q, %v), want %q", reason, err, sealedfmt.ReasonHardEndBeyondEpoch)
		}
		if _, err := sealedfmt.CheckRefusal(refusal, infoExact, f.sealed.signingPublicKey()); err == nil {
			t.Fatal("refusal verified for another batch")
		}
	})

	t.Run("the seal window is read on the custody clock", func(t *testing.T) {
		// The window is judged on custody's clock: the service's own clock,
		// an hour ahead or an hour behind, neither closes nor opens it.
		f := newSealedFixture(t)
		custody := f.clocks.clocks().Custody
		now := custody().Unix()
		f.sealed.setEpoch(func(e *HeldEpoch) {
			e.SealNotAfter = now - 119
		})
		f.service.now = func() time.Time { return custody().Add(time.Hour) }
		bodyOpen, infoOpen, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", bodyOpen)
		if apiErr != nil || status != http.StatusAccepted {
			t.Fatalf("custody at SealNotAfter+119, service an hour ahead: (%d, %q, %#v), want 202", status, answer, apiErr)
		}
		if _, err := sealedfmt.CheckHandedOn(answer, infoOpen, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("CheckHandedOn: %v", err)
		}

		f.clocks.advance(time.Second)
		f.service.now = func() time.Time { return custody().Add(-time.Hour) }
		bodyClosed, infoClosed, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		status2, answer2, apiErr2 := f.service.CreateSealed(t.Context(), "owner", bodyClosed)
		if apiErr2 != nil || status2 != http.StatusConflict {
			t.Fatalf("custody at SealNotAfter+120, service an hour behind: (%d, %q, %#v), want 409", status2, answer2, apiErr2)
		}
		refusal, err := sealedfmt.RefusalFromAnswer(answer2)
		if err != nil {
			t.Fatalf("RefusalFromAnswer: %v", err)
		}
		if reason, err := sealedfmt.CheckRefusal(refusal, infoClosed, f.sealed.signingPublicKey()); err != nil || reason != sealedfmt.ReasonSealWindowClosed {
			t.Fatalf("CheckRefusal = (%q, %v), want %q", reason, err, sealedfmt.ReasonSealWindowClosed)
		}
	})
}

func TestSealedCreateValidationStaysSealed(t *testing.T) {
	const marker = "SEALEDMARKER9a7c"
	longCustomID := marker + strings.Repeat("x", maxCustomIDBytes)

	// Build two embedding items whose inputs total 50,002 (> 50,000) cheaply.
	halfInputs := `["` + marker + `"` + strings.Repeat(`,"a"`, 25000) + `]`
	tooManyEmbeddingItem0 := []byte(`{"custom_id":"e0-` + marker + `","body":{"input":` + halfInputs + `}}`)
	tooManyEmbeddingItem1 := []byte(`{"custom_id":"e1-` + marker + `","body":{"input":` + halfInputs + `}}`)

	cases := []struct {
		name        string
		endpoint    string
		requests    [][]byte
		wantIndex   int64
		wantRule    string
		wantMessage string
	}{
		{
			name:        "empty custom_id",
			endpoint:    "/v1/chat/completions",
			requests:    [][]byte{[]byte(`{"custom_id":"","body":{"messages":[{"role":"user","content":"` + marker + `"}]}}`)},
			wantIndex:   0,
			wantRule:    "bad_request",
			wantMessage: "custom_id must be between 1 and 256 bytes",
		},
		{
			name:        "custom_id too long",
			endpoint:    "/v1/chat/completions",
			requests:    [][]byte{[]byte(`{"custom_id":"` + longCustomID + `","body":{"messages":[{"role":"user","content":"` + marker + `"}]}}`)},
			wantIndex:   0,
			wantRule:    "bad_request",
			wantMessage: "custom_id must be between 1 and 256 bytes",
		},
		{
			name:     "duplicate custom_id",
			endpoint: "/v1/chat/completions",
			requests: [][]byte{
				[]byte(`{"custom_id":"dup-` + marker + `","body":{"messages":[{"role":"user","content":"a"}]}}`),
				[]byte(`{"custom_id":"dup-` + marker + `","body":{"messages":[{"role":"user","content":"b"}]}}`),
			},
			wantIndex:   1,
			wantRule:    "duplicate_custom_id",
			wantMessage: "custom_id must be unique within the batch",
		},
		{
			name:        "body not an object",
			endpoint:    "/v1/chat/completions",
			requests:    [][]byte{[]byte(`{"custom_id":"id-` + marker + `","body":"` + marker + `"}`)},
			wantIndex:   0,
			wantRule:    "bad_request",
			wantMessage: "body must be a JSON object",
		},
		{
			name:        "model mismatch",
			endpoint:    "/v1/chat/completions",
			requests:    [][]byte{[]byte(`{"custom_id":"id-` + marker + `","body":{"model":"other/` + marker + `"}}`)},
			wantIndex:   0,
			wantRule:    "model_mismatch",
			wantMessage: "request body model must match the batch model",
		},
		{
			name:        "stream set",
			endpoint:    "/v1/chat/completions",
			requests:    [][]byte{[]byte(`{"custom_id":"id-` + marker + `","body":{"stream":true,"messages":[{"role":"user","content":"` + marker + `"}]}}`)},
			wantIndex:   0,
			wantRule:    "unsupported_parameter",
			wantMessage: "streaming is not supported in batches",
		},
		{
			name:        "embeddings provider set",
			endpoint:    "/v1/embeddings",
			requests:    [][]byte{[]byte(`{"custom_id":"id-` + marker + `","body":{"input":"` + marker + `","provider":{"order":["` + marker + `"]}}}`)},
			wantIndex:   0,
			wantRule:    "unsupported_parameter",
			wantMessage: "min_privacy is the only provider preference supported for sealed batch embeddings",
		},
		{
			name:        "embeddings input_type set",
			endpoint:    "/v1/embeddings",
			requests:    [][]byte{[]byte(`{"custom_id":"id-` + marker + `","body":{"input":"` + marker + `","input_type":"` + marker + `"}}`)},
			wantIndex:   0,
			wantRule:    "unsupported_parameter",
			wantMessage: "input_type is not supported for batch embeddings",
		},
		{
			name:        "embeddings missing input",
			endpoint:    "/v1/embeddings",
			requests:    [][]byte{[]byte(`{"custom_id":"id-` + marker + `","body":{"user":"` + marker + `"}}`)},
			wantIndex:   0,
			wantRule:    "unsupported_parameter",
			wantMessage: "unsupported or missing batch embeddings input",
		},
		{
			name:        "embeddings empty input",
			endpoint:    "/v1/embeddings",
			requests:    [][]byte{[]byte(`{"custom_id":"id-` + marker + `","body":{"input":""}}`)},
			wantIndex:   0,
			wantRule:    "unsupported_parameter",
			wantMessage: "unsupported or missing batch embeddings input",
		},
		{
			// The total passes the limit at the second request, and the
			// detail names it.
			name:        "embeddings total inputs over limit",
			endpoint:    "/v1/embeddings",
			requests:    [][]byte{tooManyEmbeddingItem0, tooManyEmbeddingItem1},
			wantIndex:   1,
			wantRule:    "batch_too_large",
			wantMessage: "batch embeddings cannot exceed 50000 total inputs",
		},
		{
			name:        "item unknown member",
			endpoint:    "/v1/chat/completions",
			requests:    [][]byte{[]byte(`{"custom_id":"id-` + marker + `","body":{},"extra":"` + marker + `"}`)},
			wantIndex:   0,
			wantRule:    "bad_request",
			wantMessage: "requests must be an array",
		},
		{
			name:        "item two values",
			endpoint:    "/v1/chat/completions",
			requests:    [][]byte{[]byte(`{"custom_id":"id-` + marker + `","body":{}}{"second":"` + marker + `"}`)},
			wantIndex:   0,
			wantRule:    "bad_request",
			wantMessage: "requests must be an array",
		},
		{
			name:        "item not json",
			endpoint:    "/v1/chat/completions",
			requests:    [][]byte{[]byte(`not-json-` + marker)},
			wantIndex:   0,
			wantRule:    "bad_request",
			wantMessage: "requests must be an array",
		},
		{
			name:     "first failure wins validate before decode",
			endpoint: "/v1/chat/completions",
			requests: [][]byte{
				[]byte(`{"custom_id":"id-` + marker + `","body":{"stream":true}}`),
				[]byte(`not-json-` + marker),
			},
			wantIndex:   0,
			wantRule:    "unsupported_parameter",
			wantMessage: "streaming is not supported in batches",
		},
		{
			name:     "first failure wins decode before validate",
			endpoint: "/v1/chat/completions",
			requests: [][]byte{
				[]byte(`{"custom_id":"ok-` + marker + `","body":{"messages":[{"role":"user","content":"ok"}]}}`),
				[]byte(`not-json-` + marker),
				[]byte(`{"custom_id":"id2-` + marker + `","body":{"stream":true}}`),
			},
			wantIndex:   1,
			wantRule:    "bad_request",
			wantMessage: "requests must be an array",
		},
		{
			name:     "first failure wins between two validate errors",
			endpoint: "/v1/chat/completions",
			requests: [][]byte{
				[]byte(`{"custom_id":"id0-` + marker + `","body":{"model":"other/` + marker + `"}}`),
				[]byte(`{"custom_id":"id1-` + marker + `","body":{"stream":true}}`),
			},
			wantIndex:   0,
			wantRule:    "model_mismatch",
			wantMessage: "request body model must match the batch model",
		},
	}

	const clearPrefix = `{"error":{"code":"sealed_request_rejected","detail":{`
	const clearSuffix = `}}}`

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, resultKey := makeSealedCreate(t, f.sealed, tc.endpoint, "openai/gpt-4o-mini", nil, nil, tc.requests, nil)
			_, otherInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			clearStoreActivity(f.store)
			f.clearLogs()

			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr != nil || status != http.StatusBadRequest {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want 400 sealed_request_rejected", status, answer, apiErr)
			}
			if !strings.HasPrefix(string(answer), clearPrefix) || !strings.HasSuffix(string(answer), clearSuffix) {
				t.Fatalf("answer %q does not have fixed clear framing", answer)
			}
			for _, secret := range []string{marker, tc.wantRule, tc.wantMessage} {
				if bytes.Contains(answer, []byte(secret)) {
					t.Errorf("clear answer contains %q", secret)
				}
			}
			detail, err := sealedfmt.DetailFromAnswer(answer)
			if err != nil {
				t.Fatalf("DetailFromAnswer: %v", err)
			}
			shown, err := sealedfmt.OpenValidationDetail(detail, batchInfo, resultKey, f.sealed.signingPublicKey())
			if err != nil {
				t.Fatalf("OpenValidationDetail: %v", err)
			}
			if shown.Index != tc.wantIndex || shown.Rule != tc.wantRule || shown.Message != tc.wantMessage {
				t.Fatalf("detail = %+v, want index=%d rule=%q message=%q", shown, tc.wantIndex, tc.wantRule, tc.wantMessage)
			}
			if _, err := sealedfmt.OpenValidationDetail(detail, otherInfo, resultKey, f.sealed.signingPublicKey()); err == nil {
				t.Fatal("detail opened for another batch")
			}
			if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
				t.Fatalf("rejected create wrote or deleted: puts=%v deletes=%v", f.store.puts, f.store.deletes)
			}
			lines := f.logLines()
			if len(lines) != 1 || lines[0] != "batch.sealed_refused stage=rejected" {
				t.Fatalf("logs = %v, want [batch.sealed_refused stage=rejected]", lines)
			}
			for _, line := range lines {
				for _, secret := range []string{marker, tc.wantRule, tc.wantMessage} {
					if strings.Contains(line, secret) {
						t.Errorf("log line %q contains %q", line, secret)
					}
				}
			}
		})
	}
}

func TestSealedCreateHeaderBinds(t *testing.T) {
	f := newSealedFixture(t)
	body, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	parsed, err := sealedfmt.ParseCreate(body)
	if err != nil {
		t.Fatal(err)
	}
	otherResultKey, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		build func() []byte
	}{
		{
			name: "another endpoint",
			build: func() []byte {
				b, err := sealedfmt.EncodeCreate("/v1/responses", parsed.Model, parsed.Seal, nil, parsed.Requests)
				if err != nil {
					t.Fatal(err)
				}
				return b
			},
		},
		{
			name: "another model",
			build: func() []byte {
				b, err := sealedfmt.EncodeCreate(parsed.Endpoint, "openai/gpt-4o", parsed.Seal, nil, parsed.Requests)
				if err != nil {
					t.Fatal(err)
				}
				return b
			},
		},
		{
			name: "another count",
			build: func() []byte {
				block := parsed.Seal
				block.Count = 1
				b, err := sealedfmt.EncodeCreate(parsed.Endpoint, parsed.Model, block, nil, parsed.Requests[:1])
				if err != nil {
					t.Fatal(err)
				}
				return b
			},
		},
		{
			name: "another result key",
			build: func() []byte {
				block := parsed.Seal
				block.ResultKey = otherResultKey.PublicKey().Bytes()
				b, err := sealedfmt.EncodeCreate(parsed.Endpoint, parsed.Model, block, nil, parsed.Requests)
				if err != nil {
					t.Fatal(err)
				}
				return b
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearStoreActivity(f.store)
			_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", tc.build())
			if apiErr == nil || apiErr.Status != http.StatusBadRequest || apiErr.Code != "sealed_request_invalid" || apiErr.Param != "requests[0]" {
				t.Fatalf("apiErr = %#v, want 400 sealed_request_invalid requests[0]", apiErr)
			}
			if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
				t.Fatalf("modified store: puts=%v deletes=%v", f.store.puts, f.store.deletes)
			}
		})
	}
}

func TestSealedCreateRefusalStageRateLimit(t *testing.T) {
	f := newSealedFixture(t)
	f.clearLogs()

	// Two refusals of the same stage within one second produce one log line.
	_, _, _ = f.service.CreateSealed(t.Context(), "owner", []byte("not json"))
	f.clocks.advance(500 * time.Millisecond)
	_, _, _ = f.service.CreateSealed(t.Context(), "owner", []byte("not json"))

	// A different stage inside the same second gets its own line.
	badEndpoint, _, _ := makeSealedCreate(t, f.sealed, "/v1/completions", "openai/gpt-4o-mini", nil, nil, defaultSealedRequests(), nil)
	_, _, _ = f.service.CreateSealed(t.Context(), "owner", badEndpoint)

	// One full second after the first form refusal, another form line is written.
	f.clocks.advance(500 * time.Millisecond)
	_, _, _ = f.service.CreateSealed(t.Context(), "owner", []byte("not json"))

	want := []string{
		"batch.sealed_refused stage=form",
		"batch.sealed_refused stage=clear",
		"batch.sealed_refused stage=form",
	}
	if got := f.logLines(); !slices.Equal(got, want) {
		t.Fatalf("logs = %v, want %v", got, want)
	}
}

func TestTodaysCreateRefusesSealAsUnknownField(t *testing.T) {
	f := newSealedFixture(t)
	body, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	created, apiErr := f.service.Create(t.Context(), "owner", body)
	if created != nil || apiErr == nil {
		t.Fatalf("Create = (%#v, %#v), want 400 unknown field", created, apiErr)
	}
	if apiErr.Status != http.StatusBadRequest || apiErr.Message != `unknown field "seal"` ||
		apiErr.Param != "seal" || apiErr.Code != "bad_request" {
		t.Fatalf("apiErr = %#v, want 400 unknown field \"seal\" param=seal code=bad_request", apiErr)
	}
}

func TestSealedCreateStoppedAndReceiptUnavailable(t *testing.T) {
	t.Run("stopped service writes no stage line", func(t *testing.T) {
		f := newSealedFixture(t)
		body, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		if !f.service.Stop(t.Context()) {
			t.Fatal("Stop did not complete")
		}
		clearStoreActivity(f.store)
		f.clearLogs()

		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "batch_unavailable" {
			t.Fatalf("stopped CreateSealed = %#v, want 503 batch_unavailable", apiErr)
		}
		if len(f.logLines()) != 0 {
			t.Fatalf("stopped CreateSealed logged %v, want none", f.logLines())
		}
		if len(f.store.puts) != 0 {
			t.Fatalf("stopped CreateSealed wrote %v", f.store.puts)
		}
	})

	t.Run("receipt signing failure returns 503 with stage receipt and job stands", func(t *testing.T) {
		f := newSealedFixture(t)
		body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		f.clearLogs()
		f.store.afterPut = func(name string) error {
			if name == activeJobName(batchInfo.ID) {
				f.clocks.advanceRunning(heldPermissionFor)
			}
			return nil
		}

		_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable ||
			apiErr.Code != "sealing_key_unavailable" || apiErr.RetryAfter != 5 {
			t.Fatalf("receipt failure = %#v, want 503 sealing_key_unavailable retry=5", apiErr)
		}
		f.store.afterPut = nil
		lines := f.logLines()
		if !slices.Contains(lines, "batch.sealed_refused stage=receipt") {
			t.Fatalf("logs = %v, want batch.sealed_refused stage=receipt", lines)
		}

		// Restore permission and resend the same body: the job stands and gets 200 with a receipt.
		f.service.storage.marks.writeAll(t.Context())
		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr != nil || status != http.StatusOK {
			t.Fatalf("resend after receipt failure = (%d, %q, %#v), want 200", status, answer, apiErr)
		}
		if _, err := sealedfmt.CheckHandedOn(answer, batchInfo, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("CheckHandedOn: %v", err)
		}
	})
}

// sealedInputAsStored is the input the create stores for opened requests
// under a model, made as the create makes it: each request read in the frame
// of the stored input and then on its own, the requests validated as today's
// create validates them, and the input encoded. ok is false for requests the
// create does not take.
func sealedInputAsStored(owner, model string, opened [][]byte) (stored []byte, ok bool) {
	items := make([]Request, 0, len(opened))
	for _, plain := range opened {
		if !json.Valid([]byte(sealedItemFrameOpen + string(plain) + sealedItemFrameClose)) {
			return nil, false
		}
		item, err := decodeSealedItem(plain)
		if err != nil {
			return nil, false
		}
		items = append(items, item)
	}
	req := CreateRequest{Endpoint: "/v1/chat/completions", Model: model, Requests: items}
	if validateCreate(&req) != nil {
		return nil, false
	}
	stored, err := json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: req.Requests})
	return stored, err == nil
}

// sealedRequestMaker makes opened requests from what Go's JSON encoder writes
// longest: '<', '>' and '&', U+2028 and U+2029, bytes that are not UTF-8 in
// strings and in keys, escaped control characters in custom_id, long runs of
// one of these, with and without the model in the body, with the members'
// names spelled in other ways, and with space between the tokens.
type sealedRequestMaker struct {
	random *rand.Rand
}

var sealedRequestPieces = []string{
	"x", "<", ">", "&", "\u2028", "\u2029", "\xff", "\xc3", "\xe2\x80", "\u00e9", "\U0001F600",
	`\u003c`, `\u2028`, `\ud800`, `\b`, `\f`, `\n`, `\t`, `\u0001`, `\u001f`, `\"`, `\\`, `\/`,
}

func (m *sealedRequestMaker) text(pieces int) string {
	var b strings.Builder
	for range pieces {
		b.WriteString(sealedRequestPieces[m.random.IntN(len(sealedRequestPieces))])
	}
	return b.String()
}

func (m *sealedRequestMaker) space() string {
	return []string{"", "", " ", "\n\t "}[m.random.IntN(4)]
}

func (m *sealedRequestMaker) value(depth int) string {
	switch k := m.random.IntN(8); {
	case k == 0:
		return `"` + strings.Repeat([]string{"<", ">", "&"}[m.random.IntN(3)], 1+m.random.IntN(3000)) + `"`
	case k == 1:
		return strconv.Itoa(m.random.IntN(100000))
	case k == 2:
		return []string{"true", "false", "null"}[m.random.IntN(3)]
	case k == 3 && depth < 3:
		values := make([]string, m.random.IntN(4))
		for i := range values {
			values[i] = m.space() + m.value(depth+1) + m.space()
		}
		return "[" + strings.Join(values, ",") + "]"
	case k == 4 && depth < 3:
		return m.object(depth+1, "")
	default:
		return `"` + m.text(m.random.IntN(40)) + `"`
	}
}

// object is a JSON object of members with keys of any of the pieces; with
// model set, it holds the model too, in one of its spellings.
func (m *sealedRequestMaker) object(depth int, model string) string {
	members := make([]string, m.random.IntN(5))
	for i := range members {
		members[i] = m.space() + `"` + m.text(m.random.IntN(6)) + `"` + m.space() + ":" + m.space() + m.value(depth)
	}
	if model != "" {
		name := []string{`"model"`, `"\u006dodel"`}[m.random.IntN(2)]
		spelled := model
		if m.random.IntN(2) == 0 {
			spelled = strings.ReplaceAll(model, "<", `\u003c`)
		}
		members = append(members, name+m.space()+":"+m.space()+`"`+spelled+`"`)
		m.random.Shuffle(len(members), func(i, j int) { members[i], members[j] = members[j], members[i] })
	}
	return "{" + strings.Join(members, ",") + m.space() + "}"
}

// request is the i-th request of a batch under model; its custom_id ends
// in -i, which no piece decodes to, so the batch's are unique.
func (m *sealedRequestMaker) request(i int, model string) []byte {
	idName := []string{`"custom_id"`, `"CUSTOM_ID"`, `"\u0063ustom_id"`}[m.random.IntN(3)]
	bodyName := []string{`"body"`, `"Body"`}[m.random.IntN(2)]
	ids := []string{idName + m.space() + ":" + m.space() + `"` + m.text(m.random.IntN(12)) + "-" + strconv.Itoa(i) + `"`}
	if m.random.IntN(4) == 0 {
		// A custom_id given twice is stored once: the last, which is the
		// unique one.
		ids = slices.Insert(ids, 0, `"custom_id":"`+m.text(m.random.IntN(20))+`"`)
	}
	withModel := ""
	if m.random.IntN(2) == 0 {
		withModel = model
	}
	body := bodyName + m.space() + ":" + m.space() + m.object(0, withModel)
	members := slices.Insert(ids, m.random.IntN(len(ids)+1), body)
	return []byte(m.space() + "{" + strings.Join(members, ",") + "}" + m.space())
}

// The bound the create checks before it opens anything holds for every input
// it stores. Over generated batches of requests (sealedRequestMaker), under
// short models and the longest one of '<', the input as the create stores it
// is never longer than the bound reckoned from the opened lengths, which are
// shorter than the sealed ones. Some of the batches go through the create
// itself, and what it stores is what sealedInputAsStored makes.
func TestSealedInputBoundHoldsForGeneratedRequests(t *testing.T) {
	maker := &sealedRequestMaker{random: rand.New(rand.NewPCG(5, 23))} // #nosec G404 -- fixed test inputs, not a secret.
	owner := trustedrouter.LookupHash("owner")
	models := []string{"openai/gpt-4o-mini", "m", "a<b>&c", strings.Repeat("<", format3.MaxModelBytes)}
	accepted, throughCreate := 0, 0
	var closest float64
	for trial := range 3000 {
		model := models[trial%len(models)]
		opened := make([][]byte, 1+maker.random.IntN(6))
		for i := range opened {
			opened[i] = maker.request(i, model)
		}
		stored, ok := sealedInputAsStored(owner, model, opened)
		if !ok {
			continue
		}
		accepted++
		bound := sealedInputBound(owner, model, opened)
		if int64(len(stored)) > bound {
			t.Fatalf("trial %d: stored input of %d bytes over the bound %d\nrequests: %q", trial, len(stored), bound, opened)
		}
		closest = max(closest, float64(len(stored))/float64(bound))
		if throughCreate >= 12 || trial%7 != 0 {
			continue
		}
		throughCreate++
		f := newSealedFixture(t)
		body, batchInfo, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", model, nil, nil, opened, nil)
		create, err := sealedfmt.ParseCreate(body)
		if err != nil {
			t.Fatal(err)
		}
		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		if apiErr != nil || status != http.StatusAccepted {
			t.Fatalf("trial %d: CreateSealed = (%d, %q, %#v), want 202", trial, status, answer, apiErr)
		}
		input := storedSealedInput(t, f, batchInfo.ID)
		if !bytes.Equal(input, stored) {
			t.Fatalf("trial %d: the create stored another input than sealedInputAsStored makes", trial)
		}
		if int64(len(input)) > sealedInputBound(owner, model, create.Requests) {
			t.Fatalf("trial %d: stored input of %d bytes over the bound of the create's clear part", trial, len(input))
		}
	}
	// The batches are not all refused, and the longest are near the bound:
	// a long run of '<' stores six bytes for one.
	if accepted < 1000 || throughCreate < 12 || closest < 0.9 {
		t.Fatalf("accepted %d batches, %d through the create, closest to the bound %.3f", accepted, throughCreate, closest)
	}
	t.Logf("accepted %d batches, %d through the create, closest to the bound %.3f", accepted, throughCreate, closest)
}

// storedSealedInput opens the input the create stored for the batch id, as
// its job's context opens it.
func storedSealedInput(t *testing.T, f *sealedFixture, id string) []byte {
	t.Helper()
	record, err := f.store.Get(t.Context(), activeJobName(id))
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := f.service.loadSealedJob(t.Context(), record)
	if err != nil {
		t.Fatal(err)
	}
	input, err := f.store.Get(t.Context(), inputObjectName(id))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := f.service.storage.protector.open(context.Background(), loaded.storage.job, inputObjectName(id), input.Data)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

// Should the input pass its limit after the requests are opened, the sealed
// detail names the request at which it did: the first whose end, in the
// input as stored, is past the limit.
func TestSealedInputPassesAtNamesTheRequest(t *testing.T) {
	owner := trustedrouter.LookupHash("owner")
	requests := []Request{
		{CustomID: "a", Body: json.RawMessage(`{"model":"m","x":"<<<<"}`)},
		{CustomID: "b", Body: json.RawMessage(`{"model":"m"}`)},
		{CustomID: "c\u2028", Body: json.RawMessage(`{"model":"m","y":[1,2,3]}`)},
		{CustomID: "d", Body: json.RawMessage(`{"model":"m"}`)},
	}
	full, err := json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: requests})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for limit := 0; limit <= len(full)+1; limit++ {
		want := int64(0)
		for i := range requests {
			prefix, err := json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: requests[:i+1]})
			if err != nil {
				t.Fatal(err)
			}
			if len(prefix) > limit {
				want = int64(i)
				break
			}
		}
		if got := sealedInputPassesAt(owner, requests, limit); got != want {
			t.Fatalf("limit %d: at %d, want %d", limit, got, want)
		}
		seen[want] = true
	}
	if len(seen) != len(requests) {
		t.Fatalf("indexes named %v, want every request", seen)
	}
}

// Stored, a request stands two levels down, in the input's object and in its
// requests array, and the decoder that reads the input counts those levels.
// For nesting depths from a little under the decoder's limit to a little
// over, a create is either accepted, and its stored input decodes as the run
// reads it, or is a sealed rejection that names the request; both happen.
func TestSealedCreateStoredInputDecodesAtEveryDepth(t *testing.T) {
	nested := func(depth int) string { return strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth) }
	// The decoder's limit: the deepest nesting json.Valid takes.
	limit := sort.Search(1<<20, func(depth int) bool { return !json.Valid([]byte(nested(depth + 1))) })
	if limit < 10 || limit >= 1<<20-1 {
		t.Fatalf("no nesting limit found (%d)", limit)
	}
	accepted, rejected := 0, 0
	for depth := limit - 7; depth <= limit+1; depth++ {
		f := newSealedFixture(t)
		requests := [][]byte{
			[]byte(`{"custom_id":"first","body":{"messages":[]}}`),
			[]byte(`{"custom_id":"deep","body":{"x":` + nested(depth) + `}}`),
		}
		body, batchInfo, resultKey := makeDefaultSealedCreate(t, f.sealed, requests)
		clearStoreActivity(f.store)
		status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		switch {
		case apiErr == nil && status == http.StatusAccepted:
			accepted++
			record, err := f.store.Get(t.Context(), activeJobName(batchInfo.ID))
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := f.service.loadSealedJob(t.Context(), record)
			if err != nil {
				t.Fatal(err)
			}
			input, err := f.store.Get(t.Context(), inputObjectName(batchInfo.ID))
			if err != nil {
				t.Fatal(err)
			}
			stands, err := sealedInputStands(context.Background(), f.service.storage.protector, loaded.storage.job, inputObjectName(batchInfo.ID), input.Data, trustedrouter.LookupHash("owner"), 2)
			if err != nil || !stands {
				t.Fatalf("depth %d: the stored input of an accepted create does not decode (%v)", depth, err)
			}
		case apiErr == nil && status == http.StatusBadRequest:
			rejected++
			detail, err := sealedfmt.DetailFromAnswer(answer)
			if err != nil {
				t.Fatalf("depth %d: %v", depth, err)
			}
			shown, err := sealedfmt.OpenValidationDetail(detail, batchInfo, resultKey, f.sealed.signingPublicKey())
			if err != nil {
				t.Fatalf("depth %d: %v", depth, err)
			}
			if shown.Index != 1 || shown.Rule != "bad_request" {
				t.Fatalf("depth %d: detail = %+v, want the second request", depth, shown)
			}
			if len(f.store.puts) != 0 {
				t.Fatalf("depth %d: a rejected create wrote %v", depth, f.store.puts)
			}
		default:
			t.Fatalf("depth %d: CreateSealed = (%d, %q, %#v), want 202 or a sealed rejection", depth, status, answer, apiErr)
		}
	}
	if accepted == 0 || rejected == 0 {
		t.Fatalf("accepted %d, rejected %d: want both in the range", accepted, rejected)
	}
}

// An embeddings request may name the privacy level of its provider, and the
// stored request, which is the one that runs, keeps it. To one that names none
// the create adds nothing: it gets its level when it runs.
func TestSealedCreateKeepsTheLevelOfAnEmbeddingsRequest(t *testing.T) {
	f := newSealedFixture(t)
	body, batchInfo, _ := makeSealedCreate(t, f.sealed, "/v1/embeddings", "embed/model", nil, nil, [][]byte{
		[]byte(`{"custom_id":"named","body":{"input":"one","provider":{"min_privacy":"open"}}}`),
		[]byte(`{"custom_id":"not named","body":{"input":"two"}}`),
	}, nil)
	status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
	if apiErr != nil || status != http.StatusAccepted {
		t.Fatalf("CreateSealed = (%d, %q, %#v), want 202", status, answer, apiErr)
	}
	record, err := f.store.Get(t.Context(), activeJobName(batchInfo.ID))
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := f.service.loadSealedJob(t.Context(), record)
	if err != nil {
		t.Fatal(err)
	}
	input, err := f.store.Get(t.Context(), inputObjectName(batchInfo.ID))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := f.service.storage.protector.open(t.Context(), loaded.storage.job, inputObjectName(batchInfo.ID), input.Data)
	if err != nil {
		t.Fatal(err)
	}
	var stored encryptedPayload
	if err := json.Unmarshal(plain, &stored); err != nil {
		t.Fatal(err)
	}
	var bodies []string
	for _, request := range stored.Requests {
		bodies = append(bodies, string(request.Body))
	}
	want := []string{
		`{"input":"one","model":"embed/model","provider":{"min_privacy":"open"}}`,
		`{"input":"two","model":"embed/model"}`,
	}
	if !slices.Equal(bodies, want) {
		t.Fatalf("stored requests = %q, want %q", bodies, want)
	}
}

// For a request that does not decode, the sealed detail carries the code and
// the text today's create answers for the same request.
func TestSealedCreateDetailTextIsTodays(t *testing.T) {
	nested := func(depth int) string { return strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth) }
	limit := sort.Search(1<<20, func(depth int) bool { return !json.Valid([]byte(nested(depth + 1))) })
	items := []struct{ name, item string }{
		{"unknown member", `{"custom_id":"a","body":{},"extra":1}`},
		{"custom_id not a string", `{"custom_id":5,"body":{}}`},
		{"a number", `5`},
		{"a string", `"text"`},
		{"an array", `[]`},
		{"not json", `not json`},
		{"two values", `{"custom_id":"a","body":{}} {"custom_id":"b","body":{}}`},
		{"nested past today's limit", `{"custom_id":"a","body":{"x":` + nested(limit-2) + `}}`},
	}
	for _, tc := range items {
		t.Run(tc.name, func(t *testing.T) {
			_, today := ParseCreate([]byte(`{"endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini","requests":[` + tc.item + `]}`))
			if today == nil {
				t.Fatal("today's create takes the request")
			}
			f := newSealedFixture(t)
			body, batchInfo, resultKey := makeDefaultSealedCreate(t, f.sealed, [][]byte{[]byte(tc.item)})
			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr != nil || status != http.StatusBadRequest {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want a sealed rejection", status, answer, apiErr)
			}
			detail, err := sealedfmt.DetailFromAnswer(answer)
			if err != nil {
				t.Fatal(err)
			}
			shown, err := sealedfmt.OpenValidationDetail(detail, batchInfo, resultKey, f.sealed.signingPublicKey())
			if err != nil {
				t.Fatal(err)
			}
			if shown.Index != 0 || shown.Rule != today.Code || shown.Message != today.Message {
				t.Fatalf("detail = %+v, want index 0, rule %q, message %q as today's create answers", shown, today.Code, today.Message)
			}
		})
	}
}

// A record under the id that is not an envelope and does not decode as a job
// is not a job of another header: it is check 1's failure, answered as stored
// state that is not valid, with the line of a failed check.
func TestSealedCreateUnreadableRecordIsNotAConflict(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{"an opening brace", "{"},
		{"an empty object", "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			putUnseen(f.store, activeJobName(batchInfo.ID), []byte(tc.data))
			clearStoreActivity(f.store)
			f.clearLogs()

			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr == nil || apiErr.Status != http.StatusInternalServerError || apiErr.Code != "batch_state_invalid" {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want 500 batch_state_invalid", status, answer, apiErr)
			}
			if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
				t.Fatalf("wrote or deleted: puts=%v deletes=%v", f.store.puts, f.store.deletes)
			}
			want := []string{
				fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=unavailable check=1", batchInfo.ID),
				"batch.sealed_refused stage=stored",
			}
			if lines := f.logLines(); !slices.Equal(lines, want) {
				t.Fatalf("logs = %q, want %q", lines, want)
			}
			if _, contexts, _, signatures := f.sealed.counts(); contexts != 0 || signatures != 0 {
				t.Fatalf("contexts opened %d, signatures %d, want none", contexts, signatures)
			}
		})
	}
}

// The batch object of the answer carries what stays visible of a sealed job
// and nothing else of a stored record: not an error the record holds. The
// reply is checked as a client checks a reply to a create: within the 64
// KiB of the step 3 design, for the batch's id, sealed, and with a seal object whose receipt
// verifies. A model of the longest a create takes, each byte of it written
// as an escape, makes a reply longer than the 4 KiB of a receipt handed on.
func TestSealedCreateAnswerCarriesOnlyWhatStaysVisible(t *testing.T) {
	const marker = "RECORDMARKER5d1e"
	for _, model := range []string{"openai/gpt-4o-mini", strings.Repeat("<", format3.MaxModelBytes)} {
		t.Run(fmt.Sprintf("a model of %d bytes", len(model)), func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", model, nil, nil, defaultSealedRequests(), nil)
			m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
			manifestBytes, h := sealManifestFor(t, f, m)
			putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
			record := sealedJobRecord(t, f, h, m, activeJobName(batchInfo.ID), func(j *job) {
				j.Status = StatusInProgress
				j.Error = map[string]any{"code": marker, "message": marker}
				j.Usage = &Usage{PromptTokens: 3, CompletionTokens: 4, TotalTokens: 7}
				j.RequestCounts.Completed = 1
			})
			putUnseen(f.store, activeJobName(batchInfo.ID), record)
			stored, err := f.service.loadSealedJob(t.Context(), StoredObject{Name: activeJobName(batchInfo.ID), Data: record})
			if err != nil || stored.Error == nil {
				t.Fatalf("the stored job = (error %v, %v), want it to load with its error", stored.Error, err)
			}

			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr != nil || status != http.StatusOK {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want 200", status, answer, apiErr)
			}
			if bytes.Contains(answer, []byte(marker)) {
				t.Fatalf("answer %s carries the record's error", answer)
			}
			// The step 3 design's bound for the reply to a create, and its
			// text, which a
			// client checks before it parses the reply: the reply is looked
			// at whole, as it was sent, before anything decodes it. A
			// decoder takes a byte that is not UTF-8 in a string as U+FFFD.
			if len(answer) > 64<<10 {
				t.Fatalf("the reply is %d bytes, over 64 KiB", len(answer))
			}
			if !utf8.Valid(answer) {
				t.Fatalf("the reply %q is not UTF-8", answer)
			}
			var members map[string]json.RawMessage
			if err := json.Unmarshal(answer, &members); err != nil {
				t.Fatal(err)
			}
			names := slices.Sorted(maps.Keys(members))
			want := []string{"completion_window", "created_at", "endpoint", "error", "finalized_at", "id", "model", "object", "request_counts", "results", "seal", "sealed", "status", "usage"}
			if !slices.Equal(names, want) {
				t.Fatalf("answer members = %v, want %v", names, want)
			}
			if string(members["error"]) != "null" || string(members["results"]) != "null" {
				t.Fatalf("answer error = %s, results = %s, want null", members["error"], members["results"])
			}
			var decoded Batch
			if err := json.Unmarshal(answer, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Status != StatusInProgress || decoded.RequestCounts.Completed != 1 || decoded.Usage == nil || decoded.Usage.TotalTokens != 7 {
				t.Fatalf("answer = %+v, want the record's status, counts and totals", decoded)
			}
			if decoded.Model != model {
				t.Fatalf("answer model = %q, want the header's", decoded.Model)
			}
			if len(model) == format3.MaxModelBytes && len(answer) <= sealedfmt.MaxHandedOnBytes {
				t.Fatalf("the reply is %d bytes, want one longer than a receipt handed on", len(answer))
			}
			if decoded.ID != batchInfo.ID || string(members["sealed"]) != "true" {
				t.Fatalf("answer id = %q, sealed = %s, want the batch's id and true", decoded.ID, members["sealed"])
			}
			if _, err := sealedfmt.CheckSealObject(members["seal"], batchInfo, f.sealed.signingPublicKey()); err != nil {
				t.Fatalf("CheckSealObject: %v", err)
			}
		})
	}
}

// What is sent as the reply to a create is held to the step 3 design's bound
// for it, 64 KiB:
// a batch object that would take it over is not sent.
func TestSealedCreateAnswerHeldToItsBound(t *testing.T) {
	f := newSealedFixture(t)
	_, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	batch := newJob(batchInfo.ID, trustedrouter.LookupHash("owner"), CreateRequest{Endpoint: "/v1/chat/completions", Model: "openai/gpt-4o-mini", Requests: []Request{{CustomID: "a"}}}, time.Unix(f.clocks.clocks().Custody().Unix(), 0)).Batch

	status, answer, apiErr, _ := f.service.sealedAcceptedAnswer(http.StatusOK, batch, heldTestEpoch, batchInfo.HeaderHash)
	if apiErr != nil || status != http.StatusOK || len(answer) > maxSealedCreateReplyBytes {
		t.Fatalf("sealedAcceptedAnswer = (%d, %d bytes, %#v), want 200 within the bound", status, len(answer), apiErr)
	}
	batch.Model = strings.Repeat("<", 11<<10)
	status, answer, apiErr, stage := f.service.sealedAcceptedAnswer(http.StatusOK, batch, heldTestEpoch, batchInfo.HeaderHash)
	if apiErr == nil || apiErr.Status != http.StatusInternalServerError || answer != nil || stage != "stored" {
		t.Fatalf("sealedAcceptedAnswer = (%d, %d bytes, %#v, %q), want 500 and nothing sent", status, len(answer), apiErr, stage)
	}
}

// The writer refuses a record that is not the one its manifest and header
// make, before the job is published: a request naming another model than the
// header's leaves no record, and no receipt is signed.
func TestSealedCreateWriterRefusesARecordThatIsNotTheHeaders(t *testing.T) {
	f := newSealedFixture(t)
	body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	header := batchInfo.Header
	req := CreateRequest{
		Endpoint: header.Endpoint,
		Model:    "openai/gpt-4o",
		Requests: []Request{
			{CustomID: "a", Body: json.RawMessage(`{"model":"openai/gpt-4o"}`)},
			{CustomID: "b", Body: json.RawMessage(`{"model":"openai/gpt-4o"}`)},
		},
	}
	payload, err := json.Marshal(encryptedPayload{APIKeyLookupHash: header.Owner, Requests: req.Requests})
	if err != nil {
		t.Fatal(err)
	}
	clearStoreActivity(f.store)

	epochs := sealedAnswerEpochs{create: heldTestEpoch}
	_, wrote, apiErr, _ := f.service.writeSealedCreate(t.Context(), batchInfo, &epochs, f.clocks.clocks().Custody().Unix(), req, payload)
	if apiErr == nil || wrote {
		t.Fatalf("writeSealedCreate = (wrote %v, %#v), want a refusal", wrote, apiErr)
	}
	if _, ok := f.store.object(activeJobName(batchInfo.ID)); ok {
		t.Fatal("a record was published")
	}
	if _, ok := f.store.object(terminalJobName(batchInfo.ID)); ok {
		t.Fatal("a finished record was published")
	}
	if _, _, _, signatures := f.sealed.counts(); signatures != 0 {
		t.Fatalf("signatures = %d, want no receipt", signatures)
	}
	// Nothing beside the manifest is left for a later attempt to take up:
	// the same body sent again makes its job, and the job's input holds the
	// body's own requests.
	inputName := inputObjectName(batchInfo.ID)
	if _, ok := f.store.object(inputName); ok {
		t.Error("an input was published")
	}
	status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
	if apiErr != nil || status != http.StatusAccepted {
		t.Fatalf("the body sent again = (%d, %q, %#v), want 202", status, answer, apiErr)
	}
	if _, err := sealedfmt.CheckHandedOn(answer, batchInfo, f.sealed.signingPublicKey()); err != nil {
		t.Fatalf("CheckHandedOn: %v", err)
	}
	manifest, _ := f.store.object(manifestObjectName(batchInfo.ID))
	p := f.service.storage.protector
	h, err := p.openSealedManifest(context.Background(), batchInfo.ID, manifestObjectName(batchInfo.ID), heldTestEpoch, manifest.data)
	if err != nil {
		t.Fatal(err)
	}
	input, ok := f.store.object(inputName)
	if !ok {
		t.Fatal("no input after the body was sent again")
	}
	opened, err := p.open(context.Background(), h, inputName, input.data)
	if err != nil {
		t.Fatal(err)
	}
	var stored encryptedPayload
	if err := json.Unmarshal(opened, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.APIKeyLookupHash != header.Owner || len(stored.Requests) != 2 {
		t.Fatalf("stored input is for %q with %d requests, want the owner's two", stored.APIKeyLookupHash, len(stored.Requests))
	}
	for i, r := range stored.Requests {
		var itemBody struct {
			Model string `json:"model"`
		}
		if err := json.Unmarshal(r.Body, &itemBody); err != nil {
			t.Fatal(err)
		}
		if r.CustomID != fmt.Sprintf("req-%d", i) || itemBody.Model != header.Model {
			t.Errorf("stored request %d = %q for model %q, want the body's req-%d for %q", i, r.CustomID, itemBody.Model, i, header.Model)
		}
	}
}

// A create that is retried while the keyring is not ready looks for the
// job's marker, and its look is kept for the reads that follow. A look that
// began while the running clock could not be read has no age a read can
// trust: a marker that another instance writes after it is seen by the
// owner's read, as it is after a look on a clock that works.
func TestSealedCreateLookOnAFailedClockHidesNoLaterMarker(t *testing.T) {
	for _, clockFails := range []bool{true, false} {
		t.Run(fmt.Sprintf("the running clock fails during the create: %v", clockFails), func(t *testing.T) {
			var ready atomic.Bool
			f := newSealedFixtureConfigured(t, sealedFixtureConfig{ready: ready.Load})
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
			manifestBytes, h := sealManifestFor(t, f, m)
			putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
			putUnseen(f.store, activeJobName(batchInfo.ID), sealedJobRecord(t, f, h, m, activeJobName(batchInfo.ID), nil))

			working := f.clocks.clocks().Running()
			if clockFails {
				f.clocks.mu.Lock()
				f.clocks.running = runningClockFailed
				f.clocks.mu.Unlock()
			}
			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "sealing_key_unavailable" {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want 503 sealing_key_unavailable", status, answer, apiErr)
			}
			f.clocks.mu.Lock()
			f.clocks.running = working
			f.clocks.mu.Unlock()

			putLostMarker(t, f, batchInfo.ID)
			ready.Store(true)
			f.clocks.advance(6 * time.Minute)
			clearStoreActivity(f.store)
			prepared, apiErr := f.service.PrepareGet(t.Context(), "owner", batchInfo.ID)
			if prepared != nil {
				prepared.Release()
			}
			if apiErr == nil || apiErr.Status != http.StatusGone || apiErr.Code != "sealing_key_lost" {
				t.Fatalf("PrepareGet = %#v, want 410 sealing_key_lost", apiErr)
			}
			if !slices.Contains(f.store.gets, lostMarkerName(batchInfo.ID)) {
				t.Fatalf("the read did not look for the marker: gets %v", f.store.gets)
			}
		})
	}
}

// putSealedJobOfCreate stores, as another writer would, the manifest and
// the active record of the job that the create of batchInfo made.
func putSealedJobOfCreate(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {
	t.Helper()
	m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
	manifestBytes, h := sealManifestFor(t, f, m)
	putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
	putUnseen(f.store, activeJobName(batchInfo.ID), sealedJobRecord(t, f, h, m, activeJobName(batchInfo.ID), nil))
}

// lookDelayed has the looks of the fixture's service run then, once, right
// after the first read of the job's marker has found its answer and before
// the look that asked has it: a look for the marker that is long in coming.
func lookDelayed(f *sealedFixture, batchID string, then func()) {
	markerName := lostMarkerName(batchID)
	var delayed atomic.Bool
	f.service.looks.store = &duringGetStore{fakeTimedStore: f.store, after: func(name string) {
		if name == markerName && delayed.CompareAndSwap(false, true) {
			then()
		}
	}}
}

// prepareGetAnswer is the answer of an owner's read of the job.
func prepareGetAnswer(t *testing.T, f *sealedFixture, batchID string) *APIError {
	t.Helper()
	prepared, apiErr := f.service.PrepareGet(t.Context(), "owner", batchID)
	if prepared != nil {
		prepared.Release()
	}
	return apiErr
}

// A read starts on the look that counts after its own: of two looks for one
// job that find no marker, the one that began later counts, whichever is
// answered first. Here the read's own look begins on a running clock that
// works, and while it is on its way a create looks for the same job on a
// running clock that cannot be read. By the time the read's look is there,
// the clock reads six minutes on and the job's marker has been written. The
// look that counts is the create's, whose age is not known: the read does
// not start on it, and answers as for a look too old, never as for the job's
// record. The read after it looks again and sees the marker. Without the
// create, the read's own look is too old by then, with the same answers.
func TestAReadDoesNotStartOnAnotherCallsLookWithNoKnownAge(t *testing.T) {
	for _, overlap := range []bool{true, false} {
		t.Run(fmt.Sprintf("a create looks on a failed clock meanwhile: %v", overlap), func(t *testing.T) {
			var ready atomic.Bool
			f := newSealedFixtureConfigured(t, sealedFixtureConfig{ready: ready.Load})
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			putSealedJobOfCreate(t, f, batchInfo)

			var created *APIError
			lookDelayed(f, batchInfo.ID, func() {
				if overlap {
					working := f.clocks.clocks().Running()
					f.clocks.setRunning(runningClockFailed)
					_, _, created = f.service.CreateSealed(t.Context(), "owner", body)
					f.clocks.setRunning(working)
				}
				putLostMarker(t, f, batchInfo.ID)
				f.clocks.advance(6 * time.Minute)
				ready.Store(true)
			})
			clearStoreActivity(f.store)
			apiErr := prepareGetAnswer(t, f, batchInfo.ID)
			if overlap && (created == nil || created.Status != http.StatusServiceUnavailable || created.Code != "sealing_key_unavailable") {
				t.Fatalf("the create meanwhile = %#v, want 503 sealing_key_unavailable", created)
			}
			if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "sealing_key_unavailable" || apiErr.RetryAfter != 30 {
				t.Fatalf("PrepareGet = %#v, want 503 sealing_key_unavailable retry=30, as for a look too old", apiErr)
			}
			if slices.Contains(f.store.gets, activeJobName(batchInfo.ID)) {
				t.Fatalf("the read started on the look: gets %v", f.store.gets)
			}
			if apiErr := prepareGetAnswer(t, f, batchInfo.ID); apiErr == nil || apiErr.Status != http.StatusGone || apiErr.Code != "sealing_key_lost" {
				t.Fatalf("PrepareGet again = %#v, want 410 sealing_key_lost", apiErr)
			}
		})
	}
}

// One look for a marker can be long in coming, as one that spans a
// suspension of the instance. A read's look that began while the running
// clock could not be read has no age a read can trust, also when the clock
// reads again by the time the look is there: the read does not start on it,
// and the read after it looks again. A look on a clock that works, there at
// once, is one a read starts on.
func TestAReadDoesNotStartOnItsOwnLookBegunOnAFailedClock(t *testing.T) {
	for _, clockFails := range []bool{true, false} {
		t.Run(fmt.Sprintf("the running clock fails as the look begins: %v", clockFails), func(t *testing.T) {
			f := newSealedFixture(t)
			_, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			putSealedJobOfCreate(t, f, batchInfo)

			working := f.clocks.clocks().Running()
			if !clockFails {
				clearStoreActivity(f.store)
				if apiErr := prepareGetAnswer(t, f, batchInfo.ID); apiErr == nil || apiErr.Code != "sealed_header_required" {
					t.Fatalf("PrepareGet = %#v, want the answer for the job's record, sealed_header_required", apiErr)
				}
				if !slices.Contains(f.store.gets, activeJobName(batchInfo.ID)) {
					t.Fatalf("the read did not start: gets %v", f.store.gets)
				}
				return
			}
			lookDelayed(f, batchInfo.ID, func() {
				f.clocks.setRunning(working)
				putLostMarker(t, f, batchInfo.ID)
				f.clocks.advance(6 * time.Minute)
			})
			f.clocks.setRunning(runningClockFailed)
			clearStoreActivity(f.store)
			apiErr := prepareGetAnswer(t, f, batchInfo.ID)
			if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "sealing_key_unavailable" || apiErr.RetryAfter != 30 {
				t.Fatalf("PrepareGet = %#v, want 503 sealing_key_unavailable retry=30, as for a look too old", apiErr)
			}
			if slices.Contains(f.store.gets, activeJobName(batchInfo.ID)) {
				t.Fatalf("the read started on the look: gets %v", f.store.gets)
			}
			if apiErr := prepareGetAnswer(t, f, batchInfo.ID); apiErr == nil || apiErr.Status != http.StatusGone || apiErr.Code != "sealing_key_lost" {
				t.Fatalf("PrepareGet again = %#v, want 410 sealing_key_lost", apiErr)
			}
		})
	}
}

// The create's look for the markers is held to the rule a read's look is
// held to. A look that found no marker and has no age a read can trust,
// the create's own or another call's that counts after it, is as a look
// that failed: the create answers that the store is unavailable, writes
// nothing and signs nothing. A create sent again looks again, and sees the
// marker written meanwhile.
func TestSealedCreateDoesNotGoOnFromALookWithNoTrustedAge(t *testing.T) {
	for _, tc := range []struct {
		name string
		// failed: the running clock cannot be read as the create begins.
		// meanwhile runs once the create's own look has found no marker,
		// before the create has it; working is the clock's reading before
		// the create.
		failed    bool
		meanwhile func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch, working time.Duration)
	}{
		{
			name:   "its own look began on a failed clock",
			failed: true,
			meanwhile: func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch, working time.Duration) {
				f.clocks.setRunning(working)
				putLostMarker(t, f, batchInfo.ID)
			},
		},
		{
			name: "its own look is there six minutes after it began",
			meanwhile: func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch, working time.Duration) {
				putLostMarker(t, f, batchInfo.ID)
				f.clocks.advance(6 * time.Minute)
			},
		},
		{
			name: "a read's look begun later on a failed clock counts",
			meanwhile: func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch, working time.Duration) {
				f.clocks.setRunning(runningClockFailed)
				if apiErr := prepareGetAnswer(t, f, batchInfo.ID); apiErr == nil || apiErr.Code != "sealing_key_unavailable" {
					t.Errorf("the read meanwhile = %#v, want 503 sealing_key_unavailable", apiErr)
				}
				// What the store saw from here on is the create's.
				clearStoreActivity(f.store)
				f.clocks.setRunning(working)
				putLostMarker(t, f, batchInfo.ID)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			working := f.clocks.clocks().Running()
			lookDelayed(f, batchInfo.ID, func() { tc.meanwhile(t, f, batchInfo, working) })
			if tc.failed {
				f.clocks.setRunning(runningClockFailed)
			}
			clearStoreActivity(f.store)
			f.clearLogs()
			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "batch_unavailable" ||
				apiErr.Message != "batch storage unavailable" {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want 503 batch_unavailable as for a look that failed", status, answer, apiErr)
			}
			if len(f.store.puts) != 0 || slices.Contains(f.store.gets, activeJobName(batchInfo.ID)) {
				t.Fatalf("the create went on: puts %v, gets %v", f.store.puts, f.store.gets)
			}
			if lines := f.logLines(); !slices.Contains(lines, "batch.sealed_refused stage=storage") {
				t.Fatalf("logs = %v, want the storage stage", lines)
			}
			_, _, apiErr = f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr == nil || apiErr.Status != http.StatusGone || apiErr.Code != "sealing_key_lost" {
				t.Fatalf("CreateSealed again = %#v, want 410 sealing_key_lost", apiErr)
			}
		})
	}

	// A look on a clock that works, there at once, is one the create goes
	// on from.
	f := newSealedFixture(t)
	body, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	if status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body); apiErr != nil || status != http.StatusAccepted {
		t.Fatalf("CreateSealed = (%d, %q, %#v), want 202", status, answer, apiErr)
	}
}

// The epoch's permission can end while a read of the create's lookup is on
// its way. The permission is asked for again after each read: whatever the
// read found, the answer is the key that is unavailable, as it is for an
// instance that never had the permission, and nothing more is read or
// written. While the permission lasts, each of these stores answers in its
// own way.
func TestSealedCreatePermissionEndingDuringTheLookupSaysNothingOfTheJob(t *testing.T) {
	owner := trustedrouter.LookupHash("owner")
	brace := func(name string) func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {
		return func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {
			putUnseen(f.store, name, []byte("{"))
		}
	}
	ordinary := func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch, name string) {
		req := CreateRequest{Endpoint: "/v1/chat/completions", Model: "openai/gpt-4o-mini", Requests: []Request{{CustomID: "a"}}}
		plain, err := json.Marshal(newJob(batchInfo.ID, owner, req, time.Unix(f.clocks.clocks().Custody().Unix(), 0)))
		if err != nil {
			t.Fatal(err)
		}
		putUnseen(f.store, name, plain)
	}
	sealedJob := func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {
		m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
		manifestBytes, h := sealManifestFor(t, f, m)
		putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
		putUnseen(f.store, activeJobName(batchInfo.ID), sealedJobRecord(t, f, h, m, activeJobName(batchInfo.ID), nil))
	}
	// The instance that stores the job keeps its manifest open; one that
	// did not reads it.
	sealedJobNotKept := func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {
		sealedJob(t, f, batchInfo)
		p := f.service.storage.protector
		p.mu.Lock()
		p.manifests = nil
		p.mu.Unlock()
	}
	nothing := func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {}
	// reads begins with the summary and lost marker, then the names given.
	reads := func(names ...func(string) string) func(string) []string {
		return func(id string) []string {
			out := []string{summaryNameOf(t, id), lostMarkerName(id)}
			for _, name := range names {
				out = append(out, name(id))
			}
			return out
		}
	}
	atActive := func(t *testing.T, f *sealedFixture, b sealedfmt.Batch) { brace(activeJobName(b.ID))(t, f, b) }
	atFinished := func(t *testing.T, f *sealedFixture, b sealedfmt.Batch) { brace(terminalJobName(b.ID))(t, f, b) }
	ordinaryActive := func(t *testing.T, f *sealedFixture, b sealedfmt.Batch) { ordinary(t, f, b, activeJobName(b.ID)) }
	ordinaryFinished := func(t *testing.T, f *sealedFixture, b sealedfmt.Batch) { ordinary(t, f, b, terminalJobName(b.ID)) }
	cases := []struct {
		name  string
		store func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch)
		// during is the read in which the permission ends, and reads every
		// read the create makes.
		during        func(id string) string
		reads         func(id string) []string
		wantPermitted int
	}{
		{"one opening brace at the record's name", atActive, activeJobName, reads(activeJobName), http.StatusInternalServerError},
		{"an ordinary record", ordinaryActive, activeJobName, reads(activeJobName), http.StatusConflict},
		{"the create's sealed job", sealedJob, activeJobName, reads(activeJobName), http.StatusOK},
		{"nothing", nothing, activeJobName, reads(activeJobName), http.StatusAccepted},
		{"one opening brace at the finished record's name", atFinished, terminalJobName, reads(activeJobName, terminalJobName), http.StatusInternalServerError},
		{"a finished ordinary record", ordinaryFinished, terminalJobName, reads(activeJobName, terminalJobName), http.StatusConflict},
		{"nothing, the permission ending in the second read", nothing, terminalJobName, reads(activeJobName, terminalJobName), http.StatusAccepted},
		{"the create's sealed job, the permission ending in the read of its manifest", sealedJobNotKept, manifestObjectName, reads(activeJobName, manifestObjectName), http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			permitted := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, permitted.sealed, defaultSealedRequests())
			tc.store(t, permitted, batchInfo)
			status, _, apiErr := permitted.service.CreateSealed(t.Context(), "owner", body)
			if apiErr != nil {
				status = apiErr.Status
			}
			if status != tc.wantPermitted {
				t.Fatalf("while the permission lasts: %d (%#v), want %d", status, apiErr, tc.wantPermitted)
			}

			f := newSealedFixture(t)
			body, batchInfo, _ = makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			tc.store(t, f, batchInfo)
			before := nonHolderStoreNames(f.store)
			clearStoreActivity(f.store)
			f.clearLogs()
			f.store.beforeGet = func(_ context.Context, name string) error {
				if name == tc.during(batchInfo.ID) {
					f.clocks.advanceRunning(heldPermissionFor)
				}
				return nil
			}

			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "sealing_key_unavailable" || apiErr.RetryAfter != 5 {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want 503 sealing_key_unavailable", status, answer, apiErr)
			}
			if want := tc.reads(batchInfo.ID); !slices.Equal(f.store.gets, want) {
				t.Fatalf("reads = %v, want %v and nothing after", f.store.gets, want)
			}
			if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
				t.Fatalf("wrote or deleted: puts=%v deletes=%v", f.store.puts, f.store.deletes)
			}
			if after := nonHolderStoreNames(f.store); !slices.Equal(after, before) {
				t.Fatalf("store objects changed: before=%v after=%v", before, after)
			}
			if lines := f.logLines(); !slices.Equal(lines, []string{"batch.sealed_refused stage=key"}) {
				t.Fatalf("logs = %v, want only the refusal at the key", lines)
			}
			if _, contexts, _, signatures := f.sealed.counts(); contexts != 0 || signatures != 0 {
				t.Fatalf("contexts opened = %d, signatures = %d, want none", contexts, signatures)
			}
		})
	}
}

// A record under the id that opens as a job of another kind is checked as a
// read checks it, with its own decoder and against its manifest (check 4),
// before it is called a conflict. One whose copy of the model is not its
// manifest's is stored state that is not valid, with the check's line, and
// nothing is written; the same record unchanged is the conflict.
func TestSealedCreateChecksARecordOfAnotherKindBeforeItIsAConflict(t *testing.T) {
	owner := trustedrouter.LookupHash("owner")
	type storeJob func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch, change func(*job))
	schema1 := func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch, change func(*job)) {
		createdAt := f.clocks.clocks().Custody().Unix()
		m := format3.Manifest{
			BatchID:       batchInfo.ID,
			Kind:          format3.KindManaged,
			Owner:         owner,
			Endpoint:      "/v1/chat/completions",
			Model:         "openai/gpt-4o-mini",
			Count:         2,
			CreatedAt:     createdAt,
			DeadlineBound: createdAt + sealedManagedDeadlineSeconds,
			Epoch:         heldTestEpoch,
		}
		manifestBytes, h, err := f.service.storage.protector.sealManifest(m, manifestObjectName(batchInfo.ID))
		if err != nil {
			t.Fatal(err)
		}
		putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
		j := newJob(batchInfo.ID, owner, CreateRequest{Endpoint: m.Endpoint, Model: m.Model, Requests: []Request{{CustomID: "a"}, {CustomID: "b"}}}, time.Unix(createdAt, 0))
		change(&j)
		plain, err := json.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		record, err := f.service.storage.protector.sealRecord(h, activeJobName(batchInfo.ID), plain)
		if err != nil {
			t.Fatal(err)
		}
		putUnseen(f.store, activeJobName(batchInfo.ID), record)
	}
	unsealedSchema2 := func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch, change func(*job)) {
		createdAt := f.clocks.clocks().Custody().Unix()
		m := schema2ManagedManifest(batchInfo.ID, owner, heldTestEpoch, createdAt, false)
		manifestBytes, h := sealSchema2Manifest(t, f.service.storage.protector, m, manifestObjectName(batchInfo.ID))
		putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
		j := newJob(batchInfo.ID, owner, CreateRequest{Endpoint: m.Endpoint, Model: m.Model, Requests: []Request{{CustomID: "a"}, {CustomID: "b"}}}, time.Unix(createdAt, 0))
		j.EndBound = endBound(m.EndBound)
		change(&j)
		plain, err := json.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		record, err := f.service.storage.protector.sealRecord(h, activeJobName(batchInfo.ID), plain)
		if err != nil {
			t.Fatal(err)
		}
		putUnseen(f.store, activeJobName(batchInfo.ID), record)
	}
	for _, kind := range []struct {
		name  string
		store storeJob
	}{
		{"schema 1", schema1},
		{"unsealed schema 2", unsealedSchema2},
	} {
		for _, changed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, model changed: %v", kind.name, changed), func(t *testing.T) {
				f := newSealedFixture(t)
				body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				change := func(*job) {}
				if changed {
					change = func(j *job) { j.Model = "openai/gpt-4o" }
				}
				kind.store(t, f, batchInfo, change)
				before := nonHolderStoreNames(f.store)
				clearStoreActivity(f.store)
				f.clearLogs()

				status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
				wantStatus, wantCode := http.StatusConflict, "batch_id_conflict"
				wantLines := []string{"batch.sealed_refused stage=stored"}
				if changed {
					wantStatus, wantCode = http.StatusInternalServerError, "batch_state_invalid"
					wantLines = append([]string{fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=4", batchInfo.ID, heldTestEpoch)}, wantLines...)
				}
				if apiErr == nil || apiErr.Status != wantStatus || apiErr.Code != wantCode {
					t.Fatalf("CreateSealed = (%d, %q, %#v), want %d %s", status, answer, apiErr, wantStatus, wantCode)
				}
				if lines := f.logLines(); !slices.Equal(lines, wantLines) {
					t.Fatalf("logs = %q, want %q", lines, wantLines)
				}
				if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
					t.Fatalf("wrote or deleted: puts=%v deletes=%v", f.store.puts, f.store.deletes)
				}
				if after := nonHolderStoreNames(f.store); !slices.Equal(after, before) {
					t.Fatalf("store objects changed: before=%v after=%v", before, after)
				}

				// A read of the same record makes the same check.
				stored, err := f.store.Get(t.Context(), activeJobName(batchInfo.ID))
				if err != nil {
					t.Fatal(err)
				}
				_, readErr := f.service.loadJob(t.Context(), stored, "")
				var failed *heldCheckError
				if failedCheck := errors.As(readErr, &failed) && failed.check == 4; failedCheck != changed {
					t.Fatalf("a read of the record = %v, want check 4 to fail: %v", readErr, changed)
				}
			})
		}
	}
}

// A manifest under the id that the create cannot adopt is step 2's failed
// check: the create ends with 500 batch_state_invalid and the check's line,
// with the job's id and the epoch. A storage error and a key that is not
// usable are not failed checks and have no line.
func TestSealedCreateManifestItCannotAdoptHasTheChecksLine(t *testing.T) {
	cases := []struct {
		name       string
		prepare    func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch)
		wantStatus int
		wantCode   string
		wantStage  string
		wantCheck  bool
	}{
		{"a manifest with another header hash", func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {
			m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
			m.Seal.HeaderHash[0] ^= 0xff
			manifestBytes, _ := sealManifestFor(t, f, m)
			putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
		}, http.StatusInternalServerError, "batch_state_invalid", "stored", true},
		{"one opening brace at the manifest's name", func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {
			putUnseen(f.store, manifestObjectName(batchInfo.ID), []byte("{"))
		}, http.StatusInternalServerError, "batch_state_invalid", "stored", true},
		{"a manifest with the header's hash and another model", func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {
			m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
			m.Model = "openai/gpt-4o"
			manifestBytes, _ := sealManifestFor(t, f, m)
			putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
		}, http.StatusInternalServerError, "batch_state_invalid", "stored", true},
		{"a storage error at the manifest's read", func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {
			f.store.beforeGet = func(_ context.Context, name string) error {
				if name == manifestObjectName(batchInfo.ID) {
					return errors.New("store unavailable")
				}
				return nil
			}
		}, http.StatusServiceUnavailable, "batch_unavailable", "storage", false},
		{"the permission ending in the manifest's read", func(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {
			putUnseen(f.store, manifestObjectName(batchInfo.ID), []byte("{"))
			f.store.beforeGet = func(_ context.Context, name string) error {
				if name == manifestObjectName(batchInfo.ID) {
					f.clocks.advanceRunning(heldPermissionFor)
				}
				return nil
			}
		}, http.StatusServiceUnavailable, "sealing_key_unavailable", "key", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			tc.prepare(t, f, batchInfo)
			clearStoreActivity(f.store)
			f.clearLogs()

			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr == nil || apiErr.Status != tc.wantStatus || (tc.wantCode != "" && apiErr.Code != tc.wantCode) {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want %d %s", status, answer, apiErr, tc.wantStatus, tc.wantCode)
			}
			wantLines := []string{"batch.sealed_refused stage=" + tc.wantStage}
			if tc.wantCheck {
				wantLines = append([]string{fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=2", batchInfo.ID, heldTestEpoch)}, wantLines...)
			}
			if lines := f.logLines(); !slices.Equal(lines, wantLines) {
				t.Fatalf("logs = %q, want %q", lines, wantLines)
			}
			if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
				t.Fatalf("wrote or deleted: puts=%v deletes=%v", f.store.puts, f.store.deletes)
			}
		})
	}
}

// The create's reader looks at the requests one by one, and refuses at the
// first that is not a JSON string. A create whose requests are a long list
// of numbers has the answer a body not in its form has, before the keyring
// or the store is asked anything, and what the call allocates stays under
// twice the body's size: reading every element before looking at any, the
// call allocated more than a hundred times it.
func TestSealedCreateRefusesALongListOfNumbersBeforeKeepingIt(t *testing.T) {
	f := newSealedFixture(t)
	body, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	i := bytes.Index(body, []byte(`"requests":[`)) + len(`"requests":[`)
	long := append(bytes.Clone(body[:i]), strings.TrimSuffix(strings.Repeat("0,", 1_000_000), ",")+"]}"...)
	clearStoreActivity(f.store)
	f.clearLogs()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", long)
	runtime.ReadMemStats(&after)

	if want := sealedFormError(); apiErr == nil || *apiErr != *want {
		t.Fatalf("CreateSealed = (%d, %q, %#v), want %#v", status, answer, apiErr, want)
	}
	if lines := f.logLines(); !slices.Equal(lines, []string{"batch.sealed_refused stage=form"}) {
		t.Fatalf("logs = %q, want the form stage once", lines)
	}
	if lookups, contexts, requests, signatures := f.sealed.counts(); lookups != 0 || contexts != 0 || requests != 0 || signatures != 0 {
		t.Fatalf("keyring asked: lookups=%d contexts=%d requests=%d signatures=%d", lookups, contexts, requests, signatures)
	}
	if len(f.store.gets) != 0 || len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
		t.Fatalf("store used: gets=%v puts=%v deletes=%v", f.store.gets, f.store.puts, f.store.deletes)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("a body of %d bytes: %d bytes allocated", len(long), allocated)
	if allocated > 2*uint64(len(long)) {
		t.Fatalf("the call allocated %d bytes for a body of %d bytes, more than twice its size", allocated, len(long))
	}
}
