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
	if selectedWebSearchClient(router) == nil || selectedWebSearchClient(router) == selectedWebSearchClient(config) || webSearchReservationMicrodollars(router) != 3483 {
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
		for _, model := range []string{"trustedrouter/zdr", "trustedrouter/confidential", "trustedrouter/e2e", "trustedrouter/eu", "trustedrouter/green"} {
			req := webSearchTestRequest()
			req.Model = model
			req.Response.WebSearch = search
			if validateResponsesWebSearchPrivacy(req) == nil {
				t.Fatalf("%s accepted restricted model %s", search.Engine, model)
			}
		}
	}
}
