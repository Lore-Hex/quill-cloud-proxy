//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package llm

import (
	"net/url"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/apihosts"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/directproviders"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// LoadDestinationDistinct checks an already verified pair against the
// compiled ordinary routes. This grants no access. The owner and control
// plane must independently exclude every dynamic route and alias too.
func LoadDestinationDistinct(name, slug string) bool {
	host, err := canonicalEgressHost(name)
	if err != nil || host != name || !isTrustedRouterEgressHost(name) ||
		apihosts.Confidential(name) || apihosts.Trusted(name) {
		return false
	}
	for _, suffix := range trustedRouterEgressSuffixes {
		if name == suffix || name == "api."+suffix {
			return false
		}
	}
	if ordinaryLoadHost(name) || ordinaryLoadProvider(slug) {
		return false
	}
	return loadCatalogDistinct(name, slug, compiledEgressSpecs())
}

func loadCatalogDistinct(name, slug string, catalog []directproviders.Spec) bool {
	// Include dedicated encrypted endpoints that deliberately stay out
	// of the ordinary HTTPS host set, as well as non-chat routes.
	if len(catalog) == 0 {
		return false
	}
	for _, spec := range catalog {
		u, err := url.Parse(spec.BaseURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || spec.Provider == "" || strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), name) ||
			normalizeDirectProvider(spec.Provider) == slug {
			return false
		}
	}
	return true
}

func ordinaryLoadHost(name string) bool {
	return approvedProviderHost(name) || name == scaleDownToolcallHost ||
		bflPollOnlyHost(name) || name == "metadata.google.internal"
}

func ordinaryLoadProvider(slug string) bool {
	if slug == "" || normalizeDirectProvider(slug) != slug {
		return true
	}
	filters := types.NormalizeProviderFilters([]string{slug})
	if len(filters) != 1 || filters[0] != slug || directBaseURL(slug) != "" {
		return true
	}
	// Named adapters and cloud routes with no general direct base URL.
	switch slug {
	case "anthropic", "amazon-bedrock", "google-vertex", "near-ai", "chutes",
		"cloudflare-workers-ai", "databricks", "cohere":
		return true
	}
	return false
}

// ProviderEgressRefusal preserves the common typed policy refusal without
// exposing the attempted authority or address.
func ProviderEgressRefusal() error { return errProviderEgress }
