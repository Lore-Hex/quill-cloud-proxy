//go:build llm_multi

package llm

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestBootstrapBasetenDecisionDispatch(t *testing.T) {
	m := New(&qtypes.BootstrapData{BasetenAPIKey: "fixture-key"}).(*multiClient)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/systemone" || r.Header.Get("Authorization") != "Bearer fixture-key" {
			t.Error("wrong Baseten dispatch")
		}
		_, _ = io.WriteString(w, basetenDecisionBody)
	}))
	defer server.Close()
	m.baseten.baseURL = server.URL + "/v1"
	m.baseten.httpc = server.Client()
	opts := InvokeOptions{Model: basetenMammoth, Provider: basetenProvider, UpstreamModel: basetenMammoth, UsageType: "Credits"}
	got, err := m.InvokeDecide(t.Context(), basetenDecideRequest(), opts)
	if err != nil || got.InputTokens != 231 {
		t.Fatalf("bootstrapped managed decision: %v", err)
	}
	// Never substitute a generic registry client when the managed one is absent.
	m.direct = map[string]*openAICompatibleClient{basetenProvider: m.baseten}
	m.baseten = nil
	if _, err = m.InvokeDecide(t.Context(), basetenDecideRequest(), opts); DecideErrorClass(err) != DecideErrConfig {
		t.Fatal("missing client did not fail closed")
	}
}
