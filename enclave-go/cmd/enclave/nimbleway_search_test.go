package main

import (
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestNimblewayWebSearchSelection(t *testing.T) {
	previous, previousExa, previousRouter := enclaveNimblewaySearchClient, enclaveWebSearchClient, enclaveWebRouterSearchClient
	t.Cleanup(func() {
		enclaveNimblewaySearchClient, enclaveWebSearchClient, enclaveWebRouterSearchClient = previous, previousExa, previousRouter
	})
	exa := &fakeResponsesWebSearcher{}
	enclaveWebSearchClient = exa
	config := &types.ResponseWebSearchConfig{Engine: "nimbleway", MaxCalls: 3, MaxResults: 25}
	configureNimblewaySearch("test")
	router := &types.ResponseWebSearchConfig{Engine: "webrouter", MaxCalls: 3, MaxResults: 25}
	if selectedWebSearchClient(router) == nil || selectedWebSearchClient(router) == selectedWebSearchClient(config) || webSearchReservationMicrodollars(router) != 0 {
		t.Fatal("incorrect WebRouter selection or hold")
	}
	if selectedWebSearchClient(config) == nil || selectedWebSearchClient(nil) != exa || selectedWebSearchClient(&types.ResponseWebSearchConfig{Engine: "exa"}) != exa {
		t.Fatal("incorrect engine selection")
	}
	configureNimblewaySearch("")
	if selectedWebSearchClient(config) != nil || selectedWebSearchClient(router) != nil {
		t.Fatal("missing key must not fall back")
	}
	if got := webSearchReservationMicrodollars(config); got != 3483 {
		t.Fatalf("reserve=%d", got)
	}
	for _, search := range []*types.ResponseWebSearchConfig{config, router} {
		for _, model := range []string{"trustedrouter/confidential", "trustedrouter/e2e", "trustedrouter/eu", "trustedrouter/green", "trustedrouter/verified", "nyte/trusted", "trustedrouter/zdr-other"} {
			req := webSearchTestRequest()
			req.Model = model
			req.Response.WebSearch = search
			if validateResponsesWebSearchPrivacy(req) == nil {
				t.Fatalf("%s accepted restricted model %s", search.Engine, model)
			}
		}
	}
}

func TestWebRouterZDRIsExplicit(t *testing.T) {
	zdr := true
	for _, engine := range []string{"webrouter", "", "exa", "context.dev", "nimble", "nimbleway"} {
		for _, tc := range []struct {
			model    string
			provider *types.ProviderRouting
		}{
			{"nyte/zdr", nil}, {"trustedrouter/zdr", nil}, {"test/model:zdr", nil},
			{"test/model", &types.ProviderRouting{ZDR: &zdr}},
			{"test/model", &types.ProviderRouting{MinPrivacy: "zdr"}},
			{"test/model", &types.ProviderRouting{DataCollection: "deny"}},
		} {
			req := webSearchTestRequest()
			req.Response.WebSearch.Engine = engine
			req.Model, req.Provider = tc.model, tc.provider
			if allowed := validateResponsesWebSearchPrivacy(req) == nil; allowed != (engine == "webrouter") {
				t.Fatalf("engine=%q model=%s provider=%+v allowed=%v", engine, tc.model, tc.provider, allowed)
			}
			req.Models = []string{"nyte/eu:online"}
			if validateResponsesWebSearchPrivacy(req) == nil {
				t.Fatal("accepted restricted fallback")
			}
			req.Models = nil
			req.Provider = &types.ProviderRouting{ZDR: &zdr, Jurisdiction: "EU"}
			if validateResponsesWebSearchPrivacy(req) == nil {
				t.Fatal("ZDR must not override EU jurisdiction")
			}
		}
	}
}
