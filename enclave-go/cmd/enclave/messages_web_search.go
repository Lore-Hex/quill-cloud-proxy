package main

import (
	"io"
	"slices"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// Claude's own web search on /v1/messages. The provider runs the searches
// while Claude answers and bills each one that succeeds, so the gateway
// reserves the most a request may run and settles what the provider reports.
const (
	claudeSearchMicrodollars = 10_000 // $10 per 1,000 searches

	// Each search puts its results into the prompt, which Claude then reads.
	// The size is not known in advance; this many tokens are reserved for it.
	claudeSearchPromptTokens = 10_000
)

// claudeSearchProviders serve web_search_20250305. Amazon Bedrock does not.
var claudeSearchProviders = []string{"anthropic", "azure"}

// reserveClaudeSearch prepares req for a request that may run up to searches
// searches. It has to be called before authorization.
func reserveClaudeSearch(req *types.OpenAIChatRequest, searches int) *adapter.AdapterError {
	if searches == 0 {
		return nil
	}
	if err := validateResponsesWebSearchPrivacy(req); err != nil {
		return err
	}
	routing := cloneProviderRouting(req.Provider)
	if routing == nil {
		routing = &types.ProviderRouting{}
	}
	if len(routing.Only) == 0 {
		routing.Only = append(types.StringList(nil), claudeSearchProviders...)
	} else {
		routing.Only = slices.DeleteFunc(routing.Only, func(provider string) bool {
			return !slices.Contains(claudeSearchProviders, strings.ToLower(strings.TrimSpace(provider)))
		})
	}
	if len(routing.Only) == 0 {
		return &adapter.AdapterError{Status: 400, Message: "Claude's web search is available only from the providers " + strings.Join(claudeSearchProviders, " and "), Context: "provider.only"}
	}
	req.Provider = routing
	req.HostedToolPromptTokens = searches * claudeSearchPromptTokens
	req.AdditionalCostReservationMicrodollars = searches * claudeSearchPrice()
	return nil
}

// applyClaudeSearch charges the searches the provider reports, never more than
// was reserved.
func applyClaudeSearch(usage *trustedrouter.Usage, req *types.OpenAIChatRequest, result adapter.StreamResult) {
	if req.AdditionalCostReservationMicrodollars == 0 || result.Usage == nil {
		return
	}
	reserved := req.AdditionalCostReservationMicrodollars / claudeSearchPrice()
	usage.AdditionalCostMicrodollars = min(max(result.Usage.WebSearchRequests, 0), reserved) * claudeSearchPrice()
}

// claudeSearchPrice is what a caller pays for one search.
func claudeSearchPrice() int {
	return webSearchCustomerMicrodollars("anthropic", claudeSearchMicrodollars)
}

// finishingWriter lets a relay read the provider's answer to its end after the
// client is gone. The provider sends the search results first and the number of
// searches last, so a client that left in between would have had them for
// nothing. The request is settled as if it had not been streamed: that one, too,
// runs to its end whether or not the client waits.
type finishingWriter struct {
	client io.Writer
	gone   bool
}

func (w *finishingWriter) Write(p []byte) (int, error) {
	if !w.gone {
		_, err := w.client.Write(p)
		w.gone = err != nil
	}
	return len(p), nil
}
