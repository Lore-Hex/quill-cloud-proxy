//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package llm

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/directproviders"
)

type stubResolve func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (r stubResolve) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return r(ctx, network, host)
}

func TestLoadStubScope(t *testing.T) {
	loadProvider := strings.Join([]string{"test", "one"}, "-")
	loadHost := "example.invalid." + trustedRouterEgressSuffixes[1]
	loadURL := "https://" + loadHost + "/v1/chat/completions"
	if loadProvider != "test-one" || loadHost != "example.invalid.allyrouter.com" || approvedProviderHost(loadHost) || !isTrustedRouterEgressHost(loadHost) {
		t.Fatal("dedicated endpoint policy changed")
	}
	for _, spec := range compiledEgressSpecs() {
		if spec.Provider == loadProvider || strings.Contains(spec.BaseURL, loadHost) {
			t.Fatal("stand-in in ordinary catalog")
		}
	}
	if client, err := NewGuardedHTTPClient(loadURL, EgressGuardOptions{}); client != nil || err == nil {
		t.Fatal("configurable endpoint admitted")
	}
	var looked atomic.Bool
	resolve := stubResolve(func(context.Context, string, string) ([]netip.Addr, error) {
		looked.Store(true)
		return nil, errors.New("unexpected resolution")
	})
	if _, err := providerDialWith(t.Context(), "tcp", loadHost+":443", resolve, nil); !IsProviderEgressDenied(err) {
		t.Fatal("ordinary dial admitted")
	}
	if looked.Load() || !LoadDestinationDistinct(loadHost, loadProvider) || (&multiClient{}).CanDispatchPrepaid(loadProvider) {
		t.Fatal("unexpected ordinary eligibility or lookup")
	}
}

func TestLoadStubCatalog(t *testing.T) {
	suffix := trustedRouterEgressSuffixes[1]
	name := "example.invalid." + suffix
	for _, host := range []string{suffix, "api." + suffix, "api.confidential." + suffix, "api.trusted." + suffix, "unit.example", name + ".", strings.ToUpper(name), "Example.invalid." + suffix} {
		if LoadDestinationDistinct(host, "test-one") {
			t.Error("reserved or noncanonical host")
		}
	}
	for _, host := range []string{"api.openai.com", "unit.openai.azure.com", scaleDownToolcallHost, "api.us7.bfl.ai", "metadata.google.internal", googleOAuthHost} {
		if !ordinaryLoadHost(host) || LoadDestinationDistinct(host, "test-one") {
			t.Error("ordinary host or pattern missed")
		}
	}
	for _, spec := range compiledEgressSpecs() {
		u, err := url.Parse(spec.BaseURL)
		if err != nil || LoadDestinationDistinct(u.Hostname(), "test-one") || LoadDestinationDistinct(name, spec.Provider) {
			t.Fatal("registered provider or origin admitted")
		}
	}
	for _, slug := range []string{"", "test_one", "openai", "google", "chatgpt", "together-ai", "xai", "mistralai", "redpill", "anthropic", "amazon-bedrock", "google-vertex", "chutes", "cloudflare-workers-ai", "databricks", "cohere"} {
		if LoadDestinationDistinct(name, slug) {
			t.Error("ordinary adapter or alias admitted")
		}
	}
}

// Keep the exclusion synchronized with both named dispatch switches.
func TestLoadStubAdapters(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "multi.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || (fn.Name.Name != "InvokeStreaming" && fn.Name.Name != "standardChatAdapter") {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			sw, ok := n.(*ast.SwitchStmt)
			if !ok {
				return true
			}
			tag, ok := sw.Tag.(*ast.Ident)
			if !ok || tag.Name != "provider" {
				return true
			}
			for _, clause := range sw.Body.List {
				for _, expr := range clause.(*ast.CaseClause).List {
					lit, ok := expr.(*ast.BasicLit)
					if !ok {
						t.Fatal("nonliteral adapter")
					}
					slug, err := strconv.Unquote(lit.Value)
					if err != nil || LoadDestinationDistinct("example.invalid."+trustedRouterEgressSuffixes[1], slug) {
						t.Error("named adapter missed")
					}
					seen[fn.Name.Name]++
				}
			}
			return true
		})
	}
	if seen["InvokeStreaming"] < 10 || seen["standardChatAdapter"] < 30 {
		t.Fatal("incomplete dispatch tables")
	}
}

func TestLoadStubCompiled(t *testing.T) {
	const host = "unit.example"
	const slug = "test-one"
	original := directproviders.Spec{Provider: "ordinary", BaseURL: "https://other.example"}
	if !loadCatalogDistinct(host, slug, []directproviders.Spec{original}) {
		t.Fatal("different catalog refused")
	}
	if loadCatalogDistinct(host, slug, nil) {
		t.Fatal("missing catalog")
	}
	for _, tc := range []struct{ id, provider, endpoint string }{
		{"provider", slug, original.BaseURL},
		{"spelling", "Test_One", original.BaseURL},
		{"host", original.Provider, "https://unit.example/v1"},
		{"host-case", original.Provider, "https://UNIT.EXAMPLE./v1"},
		{"bad-url", original.Provider, "https://%/"},
		{"wrong-scheme", original.Provider, "http://other.example"},
		{"missing-host", original.Provider, "https://"},
		{"empty-name", "", original.BaseURL},
		{"userinfo", original.Provider, "https://@other.example"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			specs := []directproviders.Spec{original, {Provider: tc.provider, BaseURL: tc.endpoint}}
			if loadCatalogDistinct(host, slug, specs) {
				t.Fatal("invalid catalog admitted")
			}
		})
	}
}
