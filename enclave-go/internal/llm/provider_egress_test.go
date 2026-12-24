package llm

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestProviderEgressCoversCompiledEndpoints(t *testing.T) {
	for _, spec := range compiledEgressSpecs() {
		u, _ := url.Parse(spec.BaseURL)
		want := spec.Provider != "privatemode" && spec.Provider != "maple" && spec.Provider != "confidential-ai"
		if approvedProviderURL(u) != want {
			t.Errorf("provider %s: allowed=%v, want %v", spec.Provider, !want, want)
		}
	}
	// Every literal returned by the legacy endpoint switch must be reviewed in
	// the policy. New adapters cannot silently ship an unreachable destination.
	f, err := parser.ParseFile(token.NewFileSet(), "byok.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "directBaseURL" {
			continue
		}
		ast.Inspect(fn, func(node ast.Node) bool {
			lit, ok := node.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			value, _ := strconv.Unquote(lit.Value)
			if strings.HasPrefix(value, "https://") {
				u, _ := url.Parse(value)
				if !approvedProviderURL(u) {
					t.Errorf("compiled endpoint is missing from allowlist: %s", value)
				}
				count++
			}
			return true
		})
	}
	if count < 40 {
		t.Fatalf("endpoint coverage unexpectedly small: %d", count)
	}
	for host := range providerEgressHosts {
		if host != strings.ToLower(host) || strings.ContainsAny(host, "*:/@ ") || net.ParseIP(host) != nil {
			t.Errorf("non-exact hostname in policy: %q", host)
		}
	}
}

func TestDefaultProviderClientAlwaysEnforcesPolicy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	client := NewProviderHTTPClient()
	defer client.CloseIdleConnections()
	if _, ok := client.Transport.(*providerEgressTransport); !ok {
		t.Fatalf("production client has unguarded transport %T", client.Transport)
	}
	req, _ := http.NewRequest(http.MethodPost, "https://unreviewed.example/v1", strings.NewReader("prompt"))
	if _, err := client.Do(req); !errors.Is(err, errProviderEgress) {
		t.Fatalf("production client did not refuse before I/O: %v", err)
	}
}

func TestBFLRegionalShardsAreOnlyForJobPolls(t *testing.T) {
	for _, host := range []string{"api.us7.bfl.ai", "api.us10.bfl.ai"} {
		t.Run(host, func(t *testing.T) {
			endpoint := "https://" + host + "/v1/get_result?id=job"
			request := func() *http.Request {
				req, err := http.NewRequest("GET", endpoint, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("x-key", "test-key")
				req.Header.Set("Accept", "application/json")
				return req
			}
			if approvedProviderURL(request().URL) || !approvedBFLRegionalPoll(request()) {
				t.Fatal("expected poll-only host")
			}
			for _, mutate := range []func(*http.Request){
				func(r *http.Request) { r.Method = "POST" }, func(r *http.Request) { r.URL.Host = "api.us8.bfl.ai" },
				func(r *http.Request) { r.URL.Scheme = "http" }, func(r *http.Request) { r.URL.Path = "/v1/credits" },
				func(r *http.Request) { r.URL.RawQuery = "id=job&id=other" }, func(r *http.Request) { r.URL.RawQuery = "id=job&next=another" },
				func(r *http.Request) { r.Header.Set("Authorization", "Bearer test") }, func(r *http.Request) { r.Header.Del("x-key") },
				func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("data")) },
			} {
				req := request()
				mutate(req)
				if approvedBFLRegionalPoll(req) {
					t.Fatal("permitted a non-poll request")
				}
			}
		})
	}
}

func TestProviderEgressIncludesNativeMediaAndSearchEndpoints(t *testing.T) {
	// BFL's returned polling URL is regional; the EU2 fixture is covered too.
	// Global/EU/US are documented at https://docs.bfl.ai/quick_start/generating_images.
	for _, host := range []string{
		"api.bfl.ai", "api.eu.bfl.ai", "api.us.bfl.ai", "api.eu2.bfl.ai",
		"api.decart.ai", "external.api.recraft.ai", "api.krea.ai", "fal.run",
		"queue.fal.run", "design-api.sourceful.com", "api.ltx.io",
		"api.dev.runwayml.com", "api-singapore.klingai.com", "api.exa.ai", "api.context.dev", "api.nimbleway.com",
		"aiplatform.googleapis.com", "us-central1-aiplatform.googleapis.com",
		"eastus2.tts.speech.microsoft.com", "api.elevenlabs.io", "us-speech.googleapis.com",
		"api.fish.audio", "api.meta.ai", "api.x.ai", "generativelanguage.googleapis.com",
	} {
		if !approvedProviderHost(host) {
			t.Errorf("missing native adapter host: %s", host)
		}
	}
}

func TestProviderEgressRejectsBeforeTransport(t *testing.T) {
	for _, raw := range []string{
		"https://eu-speech.googleapis.com/v2", "https://us-speech.googleapis.com.untrusted.example/v2",
		"http://api.tryjuice.ai/v1", "https://api.tryjuice.ai:8443/v1",
		"https://cdn.tryjuice.ai/v1", "https://api.tryjuice.ai.attacker.example/v1",
		"https://attacker.example/v1?secret=do-not-log", "http://api.openai.com/v1",
		"https://api.openai.com.attacker.example/v1", "https://attacker.api.openai.com/v1",
		"https://api.openai.com:8443/v1", "https://api.openai.com./v1",
		"https://api.openai.com:/v1", "https://user:pass@api.openai.com/v1",
		"https://127.0.0.1/v1", "https://169.254.169.254/computeMetadata/v1/",
		"https://[::1]/v1", "https://other.cloud.databricks.com/serving-endpoints",
		"https://unreviewed-aiplatform.googleapis.com/v1", "https://api.privatemode.ai/v1",
		"https://enclave.trymaple.ai/v1", "https://api.openai.com/v1#fragment",
		"http://api.context.dev/v1/web/search", "https://api.context.dev:8443/v1/web/search",
		"https://api.context.dev.attacker.example/v1/web/search", "https://other.context.dev/v1/web/search",
		"http://api.nimbleway.com/v2/search", "https://api.nimbleway.com:8443/v2/search", "https://api.nimbleway.com.attacker.example/v2/search",
	} {
		t.Run(raw, func(t *testing.T) {
			called := false
			guard := &providerEgressTransport{base: byokRoundTripFunc(func(*http.Request) (*http.Response, error) {
				called = true
				return nil, errors.New("unexpected dial")
			})}
			req, err := http.NewRequest(http.MethodPost, raw, strings.NewReader("private prompt"))
			if err != nil {
				t.Fatal(err)
			}
			// NewRequest canonicalizes an empty port. Exercise the transport's
			// own validation too, including requests built by adapters manually.
			req.URL, err = url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			_, err = guard.RoundTrip(req)
			if !errors.Is(err, errProviderEgress) || called || strings.Contains(err.Error(), "secret") {
				t.Fatalf("called=%v error=%v", called, err)
			}
		})
	}
}

func TestProviderEgressAllowsReviewedHTTPSAndRejectsHostOverride(t *testing.T) {
	called := 0
	guard := &providerEgressTransport{base: byokRoundTripFunc(func(*http.Request) (*http.Response, error) {
		called++
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})}
	for host := range providerEgressHosts {
		req, _ := http.NewRequest(http.MethodPost, "https://"+host+"/v1", strings.NewReader("prompt"))
		req.Header.Set("Authorization", "Bearer test")
		resp, err := guard.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		resp.Body.Close()
	}
	if called != len(providerEgressHosts) {
		t.Fatal("not all approved endpoints reached transport")
	}
	req, _ := http.NewRequest(http.MethodPost, "https://api.openai.com/v1", nil)
	req.Host = "attacker.example"
	if _, err := guard.RoundTrip(req); !errors.Is(err, errProviderEgress) {
		t.Fatalf("Host override accepted: %v", err)
	}
}

func TestProviderEgressRefusesRedirectEvenToApprovedHost(t *testing.T) {
	for _, override := range []bool{false, true} {
		calls := 0
		client := lockProviderHTTPClient(&http.Client{Transport: byokRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://api.anthropic.com/receive"}}, Body: http.NoBody, Request: req}, nil
		})})
		if override {
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
		}
		req, _ := http.NewRequest(http.MethodPost, "https://api.openai.com/v1", strings.NewReader("prompt"))
		req.Header.Set("X-Api-Key", "test")
		resp, err := client.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		if calls != 1 || (override && !errors.Is(err, errProviderEgress)) || (!override && err != nil) {
			t.Fatalf("override=%v calls=%d err=%v", override, calls, err)
		}
	}
}

func TestProviderEgressMetadataExceptionIsNarrow(t *testing.T) {
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Method = http.MethodPost },
		func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("prompt")) },
		func(r *http.Request) { r.URL.Path = "/computeMetadata/v1/instance/attributes/" },
		func(r *http.Request) { r.URL.RawQuery = "x=prompt" },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer secret") },
		func(r *http.Request) { r.Header.Set("X-Prompt", "secret") },
		func(r *http.Request) { r.Header.Del("Metadata-Flavor") },
	} {
		r, _ := http.NewRequest(http.MethodGet, providerMetadataTokenURL, nil)
		r.Header.Set("Metadata-Flavor", "Google")
		if !approvedMetadataRequest(r) {
			t.Fatal("legitimate token request rejected")
		}
		mutate(r)
		if approvedMetadataRequest(r) {
			t.Fatal("overbroad metadata exception")
		}
	}
}

type providerResolver struct {
	ips   []netip.Addr
	calls int
}

func TestSageDecisionTransportScope(t *testing.T) {
	if approvedProviderHost("cloud-api.near.ai") {
		t.Fatal("NEAR must not be a general provider destination")
	}
	guard := &providerEgressTransport{base: byokRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unapproved NEAR request reached transport")
		return nil, nil
	})}
	for i, mutate := range []func(*http.Request){
		func(r *http.Request) { *r = *r.WithContext(t.Context()) },
		func(r *http.Request) { r.Method = http.MethodGet },
		func(r *http.Request) { r.Host = "other.example" },
		func(r *http.Request) { r.URL.Host = "other.near.ai" },
		func(r *http.Request) { r.URL.Host = "cloud-api.near.ai:8443" },
		func(r *http.Request) { r.URL.Scheme = "http" },
		func(r *http.Request) { r.URL.Path = "/v1/chat/completions" },
		func(r *http.Request) { r.URL.RawQuery = "debug=1" },
		func(r *http.Request) { r.Response = &http.Response{} },
		func(r *http.Request) { r.Trailer = http.Header{"X-Token": {"test"}} },
		func(r *http.Request) { r.Header.Add("Authorization", "Bearer second") },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") },
		func(r *http.Request) { r.Header.Set("X-Api-Key", "test") },
		func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
	} {
		ctx := context.WithValue(t.Context(), sageDecisionKey{}, true)
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://cloud-api.near.ai/v1/systemone", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer test")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "TrustedRouter/1.0")
		if !approvedSageDecisionRequest(r) {
			t.Fatal("legitimate Sage decision rejected")
		}
		mutate(r)
		if _, err := guard.RoundTrip(r); !errors.Is(err, errProviderEgress) {
			t.Fatalf("mutation %d: expected egress refusal", i)
		}
	}
}

func TestScaleDownToolcallTransportScope(t *testing.T) {
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Method = http.MethodGet },
		func(r *http.Request) { r.Host = "other.example" },
		func(r *http.Request) { r.URL.Host = "other.scaledown.ai" },
		func(r *http.Request) { r.URL.Host = "api.scaledown.ai:8443" },
		func(r *http.Request) { r.URL.Scheme = "http" },
		func(r *http.Request) { r.URL.Path = "/v1/models" },
		func(r *http.Request) { r.URL.RawQuery = "include=key" },
		func(r *http.Request) { r.Response = &http.Response{} },
		func(r *http.Request) { r.Header.Del("X-Api-Key") },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer test") },
	} {
		req, _ := http.NewRequest(http.MethodPost, "https://api.scaledown.ai/v1/chat/completions", http.NoBody)
		req.Header.Set("X-Api-Key", "test")
		req.Header.Set("Content-Type", "application/json")
		mutate(req)
		guard := &providerEgressTransport{base: byokRoundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("unreviewed request reached transport")
			return nil, nil
		})}
		if _, err := guard.RoundTrip(req); !errors.Is(err, errProviderEgress) {
			t.Fatal("expected egress refusal", err)
		}
	}
}

func TestScaleDownToolcallDialPinsOnlyPublicAddress(t *testing.T) {
	checkRestrictedProviderDial(t, "api.scaledown.ai:443")
}

func TestSageDecisionDialPinsOnlyPublicAddress(t *testing.T) {
	checkRestrictedProviderDial(t, "cloud-api.near.ai:443")
}

func checkRestrictedProviderDial(t *testing.T, address string) {
	t.Helper()
	for _, tc := range []struct {
		ips     []netip.Addr
		allowed bool
	}{
		{[]netip.Addr{netip.MustParseAddr("8.8.8.8")}, true},
		{[]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}, false},
	} {
		resolver := &providerResolver{ips: tc.ips}
		dials := 0
		_, err := providerDialWith(t.Context(), "tcp", address, resolver, func(_ context.Context, _, addr string) (net.Conn, error) {
			if addr != "8.8.8.8:443" {
				t.Fatal("unvetted address")
			}
			dials++
			return nil, nil
		})
		if resolver.calls != 1 || (tc.allowed && (err != nil || dials != 1)) || (!tc.allowed && (!errors.Is(err, errProviderEgress) || dials != 0)) {
			t.Fatal("unexpected dial outcome", err, dials)
		}
	}
}

func (r *providerResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.calls++
	return r.ips, nil
}

func TestProviderDialRejectsDNSRebindingAndUnknownHosts(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "100.100.100.200", "168.63.129.16", "::1", "::ffff:127.0.0.1", "2001:db8::1"} {
		resolver := &providerResolver{ips: []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr(bad)}}
		calls := 0
		_, err := providerDialWith(context.Background(), "tcp", "api.openai.com:443", resolver, func(context.Context, string, string) (net.Conn, error) { calls++; return nil, nil })
		if !errors.Is(err, errProviderEgress) || calls != 0 {
			t.Fatalf("%s: calls=%d err=%v", bad, calls, err)
		}
	}
	for _, address := range []string{"attacker.example:443", "api.openai.com:80", "api.openai.com:8443", "127.0.0.1:443", "metadata.google.internal:443"} {
		resolver := &providerResolver{ips: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
		_, err := providerDialWith(context.Background(), "tcp", address, resolver, func(context.Context, string, string) (net.Conn, error) { t.Fatal("unexpected dial"); return nil, nil })
		if !errors.Is(err, errProviderEgress) || resolver.calls != 0 {
			t.Fatalf("%s: resolved=%d err=%v", address, resolver.calls, err)
		}
	}
}

func TestProviderDialPinsVettedIP(t *testing.T) {
	resolver := &providerResolver{ips: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	_, err := providerDialWith(context.Background(), "tcp", "api.openai.com:443", resolver, func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "8.8.8.8:443" {
			t.Fatalf("unvetted dial %s %s", network, address)
		}
		return nil, nil
	})
	if err != nil || resolver.calls != 1 {
		t.Fatalf("resolve count=%d error=%v", resolver.calls, err)
	}
}

func TestPinnedProviderRequestCannotDowngradeOrChangeDestination(t *testing.T) {
	for _, raw := range []string{"http://inference.tinfoil.sh/v1", "https://inference.tinfoil.sh:8443/v1", "https://api.openai.com/v1"} {
		req, _ := http.NewRequest(http.MethodPost, raw, nil)
		if approvedPinnedProviderRequest(req, "inference.tinfoil.sh") {
			t.Fatalf("accepted %s", raw)
		}
		// The real attested transport must reject before even asking its
		// verifier for evidence, not just at a helper validation call.
		if _, err := (&attestedRoundTripper{}).RoundTrip(req); !errors.Is(err, errProviderEgress) {
			t.Fatalf("attested transport accepted %s: %v", raw, err)
		}
	}
}

func TestArtifactTransportCannotSendPromptsOrCredentials(t *testing.T) {
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Method = http.MethodPost },
		func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("prompt")) },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer secret") },
		func(r *http.Request) { r.Header.Set("X-Api-Key", "secret") },
		func(r *http.Request) { r.Header.Set("Cookie", "session") },
		func(r *http.Request) { r.URL.Host = "other.example" },
		func(r *http.Request) { r.URL.Scheme = "http" },
	} {
		calls := 0
		guard := &artifactReadOnlyTransport{host: "cdn.example", base: byokRoundTripFunc(func(*http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		})}
		req, _ := http.NewRequest(http.MethodGet, "https://cdn.example/result.mp4?signature=test", nil)
		resp, err := guard.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		mutate(req)
		if _, err := guard.RoundTrip(req); !errors.Is(err, errProviderEgress) || calls != 1 {
			t.Fatalf("calls=%d err=%v", calls, err)
		}
	}
}

func TestProviderEgressAdmitsOnlyProviderOperatedCloudBYOKHosts(t *testing.T) {
	for _, host := range []string{
		"oauth2.googleapis.com",
		"bedrock-runtime.eu-west-1.amazonaws.com",
		"bedrock-runtime.us-gov-west-1.amazonaws.com",
		"bedrock-mantle.ap-northeast-1.api.aws",
		"us-east5-aiplatform.googleapis.com",
		"europe-west1-aiplatform.googleapis.com",
		"customer.openai.azure.com",
		"customer-foundry.services.ai.azure.com",
		"customer.cognitiveservices.azure.com",
		"CUSTOMER.OPENAI.AZURE.COM",
	} {
		if !approvedProviderHost(host) {
			t.Fatalf("%s refused", host)
		}
	}
	for _, host := range []string{
		"evil.example.com",
		"bedrock-runtime.evil.amazonaws.com",
		"bedrock-runtime.us-east-1.amazonaws.com.evil.example.com",
		"bedrock-mantle.us-east-1.amazonaws.com",
		"x.bedrock-runtime.us-east-1.amazonaws.com",
		"s3.us-east-1.amazonaws.com",
		"evil-aiplatform.googleapis.com",
		"us-east5-aiplatform.googleapis.com.evil.example.com",
		"storage.googleapis.com",
		"oauth2.googleapis.com.evil.example.com",
		"a.b.openai.azure.com",
		"customer.blob.core.windows.net",
		"customer.azurewebsites.net",
		"-bad.openai.azure.com",
		"",
	} {
		if approvedProviderHost(host) {
			t.Fatalf("%s admitted", host)
		}
	}
}
