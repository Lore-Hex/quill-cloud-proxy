package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// perKeyLenienceControlPlane answers each validation with the lenient setting
// of the key the validation names, and records the key each one named.
type perKeyLenienceControlPlane struct {
	lenient map[string]bool

	mu        sync.Mutex
	validated []string
}

func (c *perKeyLenienceControlPlane) serve(t *testing.T) *httptest.Server {
	t.Helper()
	// Each test starts with no remembered key settings.
	previous := keyLenience
	keyLenience = &keyLenienceCache{entries: map[string]keyLenienceEntry{}}
	t.Cleanup(func() { keyLenience = previous })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/internal/gateway/validate":
			var named struct {
				LookupHash string `json:"api_key_lookup_hash"`
			}
			_ = json.Unmarshal(body, &named)
			c.mu.Lock()
			c.validated = append(c.validated, named.LookupHash)
			c.mu.Unlock()
			lenient, known := c.lenient[named.LookupHash]
			if !known {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":{"message":"Invalid API key"}}`)
				return
			}
			_, _ = fmt.Fprintf(w, `{"data":{"workspace_id":"ws_1","api_key_hash":"key_1","lenient":%t}}`, lenient)
		case "/internal/gateway/authorize":
			_, _ = io.WriteString(w, `{"data":{"authorization_id":"auth_lenient","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-4o-mini","endpoint_id":"openai/gpt-4o-mini@openai/prepaid","provider":"openai","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/settle":
			_, _ = io.WriteString(w, `{"data":{"settled":true,"generation_id":"gen_lenient","cost_microdollars":12,"model":"openai/gpt-4o-mini","provider":"openai","region":"us-central1"}}`)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func (c *perKeyLenienceControlPlane) validations() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.validated...)
}

// TestBatchItemsAskAboutLenienceUnderTheirOwnKeys: every batch item reaches
// the gateway under the one bearer that all items share, and carries its own
// key's lookup hash. What the control plane says about whether a key is
// lenient is remembered for that key alone. An item of a strict key that
// sends a parameter only a lenient key may send is refused even right after
// an item of a lenient key had that parameter dropped; an item of a lenient
// key has it dropped even right after an item of a strict key was refused.
// Each item's question names its own key, and each key's answer is the one
// remembered for it: a third item, of the lenient key again, is answered
// from what was remembered and asks nothing. The pairs are run in both
// orders, with both items ordinary and with either item a sealed one.
func TestBatchItemsAskAboutLenienceUnderTheirOwnKeys(t *testing.T) {
	lenientKey := trustedrouter.LookupHash("batch-item-lenient-key")
	strictKey := trustedrouter.LookupHash("batch-item-strict-key")
	// safety_settings is a parameter only a lenient key may send.
	const body = `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"safety_settings":[],"provider":{"min_privacy":"open"}}`
	type item struct {
		key    string
		sealed bool
	}
	lenient, strict := item{key: lenientKey}, item{key: strictKey}
	sealedLenient, sealedStrict := item{key: lenientKey, sealed: true}, item{key: strictKey, sealed: true}
	cases := []struct {
		name  string
		items [2]item
	}{
		{"a lenient key, then a strict key", [2]item{lenient, strict}},
		{"a strict key, then a lenient key", [2]item{strict, lenient}},
		{"a sealed item of a lenient key, then a strict key", [2]item{sealedLenient, strict}},
		{"a strict key, then a sealed item of a lenient key", [2]item{strict, sealedLenient}},
		{"a lenient key, then a sealed item of a strict key", [2]item{lenient, sealedStrict}},
		{"a sealed item of a strict key, then a lenient key", [2]item{sealedStrict, lenient}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			plane := &perKeyLenienceControlPlane{lenient: map[string]bool{lenientKey: true, strictKey: false}}
			control := plane.serve(t)
			provider := &auctionFakeLLM{text: "fine"}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: trustedrouter.New(control.URL, "internal-test", control.Client())}
			// The third item is an ordinary one, of the lenient key again.
			items := append(tc.items[:], lenient)
			for index, it := range items {
				ctx := context.Background()
				if it.sealed {
					ctx = trustedrouter.WithSealedItem(ctx, "batch_keys", int64(index))
				}
				status, _, answer, err := executor.Execute(ctx, it.key, "/v1/chat/completions", []byte(body), fmt.Sprintf("tr-batch:batch_keys:%d", index))
				if err != nil {
					t.Fatalf("item %d: Execute: %v", index, err)
				}
				want := http.StatusBadRequest
				if it.key == lenientKey {
					want = http.StatusOK
				}
				if status != want {
					t.Fatalf("item %d: status = %d body = %s, want %d", index, status, answer, want)
				}
			}
			validated := plane.validations()
			if len(validated) != 2 || validated[0] != tc.items[0].key || validated[1] != tc.items[1].key {
				t.Fatalf("validations named %d keys (first item's key first: %t), want the first two items' own keys once each, in turn",
					len(validated), len(validated) > 0 && validated[0] == tc.items[0].key)
			}
			now := time.Now()
			if got, held := keyLenience.get(strictKey, now); !held || got {
				t.Fatalf("remembered for the strict key: lenient=%t held=%t, want strict", got, held)
			}
			if _, held := keyLenience.get(trustedrouter.LookupHash(batchInternalBearer), now); held {
				t.Fatal("an answer was remembered for the bearer the items share")
			}
		})
	}
}
