//go:build cloud_aws

package llm

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"strconv"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/vsockhttp"
)

// Most adapters in byok.go predate directproviders. The address of every provider
// in directBaseURL's switch must also be reachable from Nitro; table-only checks
// missed Atlas Cloud entirely. The names come from the source and the addresses
// from the function, so it does not matter how a case writes its address.
func TestAWSLegacyProviderHostsHaveTunnels(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "byok.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	hosts := map[string]bool{}
	for _, tunnel := range AWSProviderTunnels() {
		hosts[tunnel.Host] = true
	}
	checked := 0
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "directBaseURL" {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			clause, ok := node.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, expr := range clause.List {
				literal, ok := expr.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					t.Fatalf("directBaseURL case is not a provider name: %#v", expr)
				}
				provider, err := strconv.Unquote(literal.Value)
				if err != nil {
					t.Fatal(err)
				}
				u, err := url.Parse(directBaseURL(provider))
				if err != nil || u.Scheme != "https" || u.Hostname() == "" {
					t.Fatalf("%s has no fixed address: %q", provider, directBaseURL(provider))
				}
				checked++
				if !hosts[u.Hostname()] {
					t.Errorf("%s: host %s has no AWS enclave tunnel", provider, u.Hostname())
				}
			}
			return true
		})
	}
	if checked < 30 {
		t.Fatalf("checked only %d providers", checked)
	}
}

func TestAWSProviderTunnelsRejectUnknownHost(t *testing.T) {
	client := defaultHTTPClient()
	_, err := client.Get("https://unconfigured.example.invalid/v1/models")
	// The compiled provider list refuses it before a tunnel is looked up.
	if !IsProviderEgressDenied(err) {
		t.Fatalf("unconfigured host must fail closed: %v", err)
	}
	// The exported copy must not allow a caller to alter the enclave allowlist.
	copy := AWSProviderTunnels()
	copy[0] = vsockhttp.Tunnel{Host: "unconfigured.example.invalid", CID: 3, Port: 1}
	if AWSProviderTunnels()[0].Host == copy[0].Host {
		t.Fatal("AWSProviderTunnels exposed mutable shared state")
	}
}
