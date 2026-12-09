package main

import (
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"testing"
)

func TestNimblewayWebSearchSelection(t *testing.T) {
	previous, previousExa := enclaveNimblewaySearchClient, enclaveWebSearchClient
	t.Cleanup(func() { enclaveNimblewaySearchClient, enclaveWebSearchClient = previous, previousExa })
	exa := &fakeResponsesWebSearcher{}
	enclaveWebSearchClient = exa
	config := &types.ResponseWebSearchConfig{Engine: "nimbleway", MaxCalls: 3, MaxResults: 25}
	configureNimblewaySearch("test")
	if selectedWebSearchClient(config) == nil || selectedWebSearchClient(nil) != exa || selectedWebSearchClient(&types.ResponseWebSearchConfig{Engine: "exa"}) != exa {
		t.Fatal("incorrect engine selection")
	}
	configureNimblewaySearch("")
	if selectedWebSearchClient(config) != nil {
		t.Fatal("missing key must not fall back")
	}
	if got := webSearchReservationMicrodollars(config); got != 3483 {
		t.Fatalf("reserve=%d", got)
	}
	for _, model := range []string{"trustedrouter/zdr", "trustedrouter/confidential", "trustedrouter/e2e", "trustedrouter/eu"} {
		req := webSearchTestRequest()
		req.Model = model
		req.Response.WebSearch = config
		if validateResponsesWebSearchPrivacy(req) == nil {
			t.Fatalf("accepted restricted model %s", model)
		}
	}
}
