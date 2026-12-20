package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verifier/sigstore"
)

func readPrivatemodeFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "privatemode-release", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func githubCompiledClient(t *testing.T) *sigstore.Client {
	t.Helper()
	client, err := sigstore.NewClientFromJSON(sigstore.EmbeddedGitHubTrustedRoot())
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestVerifyGitHubReleaseRealBundles(t *testing.T) {
	client := githubCompiledClient(t)
	publicSigstoreClient := compiledClient(t)

	versions := []string{"v1.67.0", "v1.68.0", "v1.69.0"}
	manifests := make(map[string][]byte, len(versions))
	bundles := make(map[string][]byte, len(versions))
	for _, v := range versions {
		manifests[v] = readPrivatemodeFixture(t, "manifest-"+v+".json")
		bundles[v] = readPrivatemodeFixture(t, "bundle-"+v+".json")
	}

	for i, v := range versions {
		t.Run(v, func(t *testing.T) {
			manifest := manifests[v]
			bundle := bundles[v]

			// Real bundle verifies against GitHub's trusted root.
			tag, signedAt, err := client.VerifyGitHubRelease(manifest, bundle)
			if err != nil {
				t.Fatalf("real bundle %s failed to verify: %v", v, err)
			}
			if tag != v {
				t.Fatalf("tag = %q, want %q", tag, v)
			}
			if signedAt.IsZero() || signedAt.Location() != time.UTC {
				t.Fatalf("unexpected signedAt = %v", signedAt)
			}

			// Changed manifest fails.
			mutated := bytes.Clone(manifest)
			mutated[len(mutated)-1] ^= 0x01
			if _, _, err := client.VerifyGitHubRelease(mutated, bundle); err == nil {
				t.Fatalf("%s verified with a modified manifest", v)
			}

			// Another version's bundle fails.
			otherVersion := versions[(i+1)%len(versions)]
			if _, _, err := client.VerifyGitHubRelease(manifest, bundles[otherVersion]); err == nil {
				t.Fatalf("%s manifest verified with %s bundle", v, otherVersion)
			}

			// Bundle without RFC 3161 timestamp fails.
			noTS := editJSON(t, bundle, func(b map[string]any) {
				vm := jsonObject(t, b["verificationMaterial"])
				delete(vm, "timestampVerificationData")
			})
			if _, _, err := client.VerifyGitHubRelease(manifest, noTS); err == nil {
				t.Fatalf("%s verified without RFC 3161 timestamp", v)
			}

			// Public Sigstore root fails.
			if _, _, err := publicSigstoreClient.VerifyGitHubRelease(manifest, bundle); err == nil {
				t.Fatalf("%s verified under public Sigstore root", v)
			}
		})
	}
}

func TestVerifyGitHubReleaseRefusesNonDSSEAndWrongFormats(t *testing.T) {
	client := githubCompiledClient(t)
	manifest := readPrivatemodeFixture(t, "manifest-v1.69.0.json")
	bundle := readPrivatemodeFixture(t, "bundle-v1.69.0.json")

	// Message signature bundle (e.g. custody list) must be refused.
	blob := realListBlob(t)
	if _, _, err := client.VerifyGitHubRelease(blob.document, blob.bundle); err == nil {
		t.Fatal("message signature bundle was accepted")
	}

	// Wrong media type must be refused.
	wrongMedia := editJSON(t, bundle, func(b map[string]any) {
		b["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.2"
	})
	if _, _, err := client.VerifyGitHubRelease(manifest, wrongMedia); err == nil {
		t.Fatal("non-v0.3 media type was accepted")
	}

	// Wrong DSSE payloadType must be refused.
	wrongPayloadType := editJSON(t, bundle, func(b map[string]any) {
		jsonObject(t, b["dsseEnvelope"])["payloadType"] = "application/json"
	})
	if _, _, err := client.VerifyGitHubRelease(manifest, wrongPayloadType); err == nil {
		t.Fatal("non-in-toto DSSE payloadType was accepted")
	}

	// Nil trust root must be refused.
	if _, _, err := new(sigstore.Client).VerifyGitHubRelease(manifest, bundle); err == nil {
		t.Fatal("client without trust root verified bundle")
	}
}

type syntheticReleaseOpts struct {
	san           string
	extraSAN      string
	oidcIssuer    string
	statementType string
	predicateType string
	repository    string
	repositoryID  string
	ownerID       string
	tag           string
	purl          string
	subjects      []map[string]any
	omitTimestamp bool
}

func buildSyntheticReleaseBundle(t *testing.T, artifact []byte, opts syntheticReleaseOpts) (*sigstore.Client, []byte) {
	t.Helper()
	signedAt := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	notBefore := signedAt.Add(-24 * time.Hour)
	notAfter := signedAt.Add(24 * time.Hour)

	// Root CA for signing certificate.
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"Test GitHub"}, CommonName: "Test Root"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	// Leaf signing certificate.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sanURI, err := url.Parse(opts.san)
	if err != nil {
		t.Fatal(err)
	}
	uris := []*url.URL{sanURI}
	if opts.extraSAN != "" {
		extra, err := url.Parse(opts.extraSAN)
		if err != nil {
			t.Fatal(err)
		}
		uris = append(uris, extra)
	}
	var extraExts []pkix.Extension
	if opts.oidcIssuer != "" {
		val, err := asn1.MarshalWithParams(opts.oidcIssuer, "utf8")
		if err != nil {
			t.Fatal(err)
		}
		extraExts = append(extraExts, pkix.Extension{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8},
			Value: val,
		})
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(2),
		Subject:         pkix.Name{Organization: []string{"Test GitHub"}, CommonName: "Attester"},
		NotBefore:       notBefore,
		NotAfter:        notAfter,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs:            uris,
		ExtraExtensions: extraExts,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}

	// Build in-toto statement and DSSE PAE signature.
	stmt := map[string]any{
		"_type":         opts.statementType,
		"subject":       opts.subjects,
		"predicateType": opts.predicateType,
		"predicate": map[string]any{
			"repository":   opts.repository,
			"repositoryId": opts.repositoryID,
			"ownerId":      opts.ownerID,
			"tag":          opts.tag,
			"purl":         opts.purl,
		},
	}
	payloadBytes, err := json.Marshal(stmt)
	if err != nil {
		t.Fatal(err)
	}
	payloadType := "application/vnd.in-toto+json"
	pae := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payloadBytes))
	paeBytes := append([]byte(pae), payloadBytes...)
	paeDigest := sha256.Sum256(paeBytes)
	sigBytes, err := ecdsa.SignASN1(rand.Reader, leafKey, paeDigest[:])
	if err != nil {
		t.Fatal(err)
	}

	tsaResp, tsaLeafDER, tsaRootDER := testTimestampResponse(t, sigBytes, signedAt)

	trustedRootJSON, err := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		"certificateAuthorities": []any{map[string]any{
			"subject": map[string]any{"organization": "Test GitHub", "commonName": "Test Root"},
			"uri":     "fulcio.test.invalid",
			"certChain": map[string]any{"certificates": []any{
				map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(rootDER)},
			}},
			"validFor": map[string]any{"start": notBefore.Format(time.RFC3339)},
		}},
		"timestampAuthorities": []any{map[string]any{
			"subject": map[string]any{"organization": "Test GitHub", "commonName": "Test TSA"},
			"uri":     "timestamp.test.invalid",
			"certChain": map[string]any{"certificates": []any{
				map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(tsaLeafDER)},
				map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(tsaRootDER)},
			}},
			"validFor": map[string]any{"start": notBefore.Format(time.RFC3339)},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	vm := map[string]any{
		"certificate": map[string]any{
			"rawBytes": base64.StdEncoding.EncodeToString(leafDER),
		},
	}
	if !opts.omitTimestamp {
		vm["timestampVerificationData"] = map[string]any{
			"rfc3161Timestamps": []any{
				map[string]any{"signedTimestamp": base64.StdEncoding.EncodeToString(tsaResp)},
			},
		}
	}
	bundleJSON, err := json.Marshal(map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": vm,
		"dsseEnvelope": map[string]any{
			"payload":     base64.StdEncoding.EncodeToString(payloadBytes),
			"payloadType": payloadType,
			"signatures": []any{
				map[string]any{"sig": base64.StdEncoding.EncodeToString(sigBytes)},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	client, err := sigstore.NewClientFromJSON(trustedRootJSON)
	if err != nil {
		t.Fatal(err)
	}
	return client, bundleJSON
}

func TestVerifyGitHubReleaseStatementAndIdentityConstraints(t *testing.T) {
	artifact := []byte(`{"synthetic":"manifest"}`)
	sum := sha256.Sum256(artifact)
	hexSum := hex.EncodeToString(sum[:])
	otherSum := hex.EncodeToString(sha256.New().Sum(nil))

	validOpts := func() syntheticReleaseOpts {
		return syntheticReleaseOpts{
			san:           "https://dotcom.releases.github.com",
			statementType: "https://in-toto.io/Statement/v1",
			predicateType: "https://in-toto.io/attestation/release/v0.2",
			repository:    "edgelesssys/privatemode-public",
			repositoryID:  "934881228",
			ownerID:       "58512657",
			tag:           "v1.70.0",
			purl:          "pkg:github/edgelesssys/privatemode-public@v1.70.0",
			subjects: []map[string]any{
				{"uri": "pkg:github/edgelesssys/privatemode-public@v1.70.0", "digest": map[string]string{"sha1": strings.Repeat("a", 40)}},
				{"name": "manifest.json", "digest": map[string]string{"sha256": hexSum}},
				{"name": "web-app-local.zip", "digest": map[string]string{"sha256": otherSum}},
			},
		}
	}

	// Baseline synthetic bundle must verify.
	client, bundle := buildSyntheticReleaseBundle(t, artifact, validOpts())
	tag, signedAt, err := client.VerifyGitHubRelease(artifact, bundle)
	if err != nil {
		t.Fatalf("valid synthetic bundle failed: %v", err)
	}
	if tag != "v1.70.0" || !signedAt.Equal(time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("got tag=%q signedAt=%v", tag, signedAt)
	}

	cases := []struct {
		name   string
		mutate func(*syntheticReleaseOpts)
	}{
		{name: "wrong SAN", mutate: func(o *syntheticReleaseOpts) { o.san = "https://other.releases.github.com" }},
		{name: "SAN prefix mismatch", mutate: func(o *syntheticReleaseOpts) { o.san = "https://dotcom.releases.github.com/extra" }},
		{name: "extra SAN URI", mutate: func(o *syntheticReleaseOpts) { o.extraSAN = "https://evil.example" }},
		{name: "non-empty OIDC issuer", mutate: func(o *syntheticReleaseOpts) { o.oidcIssuer = "https://token.actions.githubusercontent.com" }},
		{name: "wrong predicateType", mutate: func(o *syntheticReleaseOpts) { o.predicateType = "https://slsa.dev/provenance/v1" }},
		{name: "wrong repository", mutate: func(o *syntheticReleaseOpts) {
			o.repository = "evil/privatemode-public"
			o.purl = "pkg:github/evil/privatemode-public@v1.70.0"
		}},
		{name: "wrong repositoryId", mutate: func(o *syntheticReleaseOpts) { o.repositoryID = "999999999" }},
		{name: "wrong ownerId", mutate: func(o *syntheticReleaseOpts) { o.ownerID = "12345" }},
		{name: "tag != purl tag", mutate: func(o *syntheticReleaseOpts) { o.purl = "pkg:github/edgelesssys/privatemode-public@v1.71.0" }},
		{name: "purl wrong repo", mutate: func(o *syntheticReleaseOpts) { o.purl = "pkg:github/other/repo@v1.70.0" }},
		{name: "tag missing v prefix", mutate: func(o *syntheticReleaseOpts) {
			o.tag = "1.70.0"
			o.purl = "pkg:github/edgelesssys/privatemode-public@1.70.0"
		}},
		{name: "tag prerelease", mutate: func(o *syntheticReleaseOpts) {
			o.tag = "v1.70.0-rc1"
			o.purl = "pkg:github/edgelesssys/privatemode-public@v1.70.0-rc1"
		}},
		{name: "tag leading zero", mutate: func(o *syntheticReleaseOpts) {
			o.tag = "v1.070.0"
			o.purl = "pkg:github/edgelesssys/privatemode-public@v1.070.0"
		}},
		{name: "tag missing patch", mutate: func(o *syntheticReleaseOpts) {
			o.tag = "v1.70"
			o.purl = "pkg:github/edgelesssys/privatemode-public@v1.70"
		}},
		{name: "no manifest.json subject even when another subject matches digest", mutate: func(o *syntheticReleaseOpts) {
			o.subjects = []map[string]any{
				{"name": "other.json", "digest": map[string]string{"sha256": hexSum}},
			}
		}},
		{name: "two manifest.json subjects", mutate: func(o *syntheticReleaseOpts) {
			o.subjects = []map[string]any{
				{"name": "manifest.json", "digest": map[string]string{"sha256": hexSum}},
				{"name": "manifest.json", "digest": map[string]string{"sha256": hexSum}},
			}
		}},
		{name: "manifest.json digest mismatch while other subject matches", mutate: func(o *syntheticReleaseOpts) {
			o.subjects = []map[string]any{
				{"name": "manifest.json", "digest": map[string]string{"sha256": otherSum}},
				{"name": "other.json", "digest": map[string]string{"sha256": hexSum}},
			}
		}},
		{name: "missing RFC3161 timestamp", mutate: func(o *syntheticReleaseOpts) { o.omitTimestamp = true }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := validOpts()
			tc.mutate(&opts)
			c, b := buildSyntheticReleaseBundle(t, artifact, opts)
			if _, _, err := c.VerifyGitHubRelease(artifact, b); err == nil {
				t.Fatalf("case %q unexpectedly verified", tc.name)
			}
		})
	}
}

func TestNewGitHubClientWithStateUsesGitHubRepoAndMonotonicTUF(t *testing.T) {
	// Verify default nil previous uses tuf-repo.github.com and compiled tuf-root.json.
	type markerKey struct{}
	rec := &recordingRoundTripper{marker: markerKey{}}
	prevDefault := http.DefaultClient
	http.DefaultClient = &http.Client{Transport: rec}
	t.Cleanup(func() { http.DefaultClient = prevDefault })

	ctx := context.WithValue(context.Background(), markerKey{}, "github-tuf")
	if c, s, err := sigstore.NewGitHubClientWithState(ctx, nil); err == nil || c != nil || s != nil {
		t.Fatalf("expected failure without network, got c=%v s=%v err=%v", c, s, err)
	}
	rec.mu.Lock()
	urls := append([]string(nil), rec.urls...)
	marked := append([]bool(nil), rec.marked...)
	rec.mu.Unlock()
	if len(urls) == 0 {
		t.Fatal("expected at least one TUF request")
	}
	// Compiled tuf-root.json is version 3, so TUF asks for 4.root.json on tuf-repo.github.com.
	if urls[0] != "https://tuf-repo.github.com/4.root.json" {
		t.Fatalf("first TUF request = %q, want https://tuf-repo.github.com/4.root.json", urls[0])
	}
	if !marked[0] {
		t.Fatal("TUF request did not carry caller context")
	}

	// Verify monotonic TUF state enforcement on NewGitHubClientWithState.
	repo := newTestTUFRepo(t)
	goodRoot := sigstore.EmbeddedGitHubTrustedRoot()
	emptyRoot := editJSON(t, goodRoot, func(r map[string]any) {
		r["certificateAuthorities"] = []any{}
	})
	v2 := repo.snapshot(t, 2, goodRoot)
	v3 := repo.snapshot(t, 3, emptyRoot)
	v4 := repo.snapshot(t, 4, goodRoot)

	transport := installMemoryTUFTransport(t, v3)
	manifest := readPrivatemodeFixture(t, "manifest-v1.69.0.json")
	bundle := readPrivatemodeFixture(t, "bundle-v1.69.0.json")

	c3, s3, err := sigstore.NewGitHubClientWithState(context.Background(), sigstore.TUFStateFromRoot(repo.anchorBytes))
	if err != nil || c3 == nil || s3 == nil {
		t.Fatalf("v3 fetch failed: %v", err)
	}
	if _, _, err := c3.VerifyGitHubRelease(manifest, bundle); err == nil {
		t.Fatal("v3 empty CA root verified real bundle")
	}

	// Rollback to v2 must be refused.
	transport.setFiles(v2)
	if c, s, err := sigstore.NewGitHubClientWithState(context.Background(), s3); err == nil || c != nil || s != nil {
		t.Fatalf("rollback to v2 was accepted: c=%v s=%v err=%v", c, s, err)
	}

	// Forward to v4 succeeds and verifies the real bundle again.
	transport.setFiles(v4)
	c4, s4, err := sigstore.NewGitHubClientWithState(context.Background(), s3)
	if err != nil || c4 == nil || s4 == nil {
		t.Fatalf("v4 fetch failed: %v", err)
	}
	if tag, _, err := c4.VerifyGitHubRelease(manifest, bundle); err != nil || tag != "v1.69.0" {
		t.Fatalf("v4 root failed to verify v1.69.0: tag=%q err=%v", tag, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func makeHTTPResponse(status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func makeAttestationsJSON(t *testing.T, bundles ...json.RawMessage) []byte {
	t.Helper()
	type entry struct {
		Bundle json.RawMessage `json:"bundle,omitempty"`
	}
	payload := struct {
		Attestations []entry `json:"attestations"`
	}{}
	for _, b := range bundles {
		payload.Attestations = append(payload.Attestations, entry{Bundle: b})
	}
	out, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPrivatemodeReleaseWatcherPollVerifyCacheAndEndpoint(t *testing.T) {
	m68 := readPrivatemodeFixture(t, "manifest-v1.68.0.json")
	b68 := readPrivatemodeFixture(t, "bundle-v1.68.0.json")
	m69 := readPrivatemodeFixture(t, "manifest-v1.69.0.json")
	b69 := readPrivatemodeFixture(t, "bundle-v1.69.0.json")
	sum68 := sha256.Sum256(m68)
	hex68 := hex.EncodeToString(sum68[:])
	sum69 := sha256.Sum256(m69)
	hex69 := hex.EncodeToString(sum69[:])

	var mu sync.Mutex
	cdnManifest := m68
	cdnStatus := http.StatusOK
	ghStatus := http.StatusOK
	// Include a null bundle and a mismatched bundle before the real one to test trying each inline bundle.
	ghBody := makeAttestationsJSON(t, json.RawMessage("null"), json.RawMessage(b69), json.RawMessage(b68))
	ghCalls := 0

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "" {
				t.Errorf("unexpected Authorization header on %s", r.URL)
			}
			if r.Header.Get("User-Agent") == "" {
				t.Errorf("missing User-Agent on %s", r.URL)
			}
			mu.Lock()
			defer mu.Unlock()
			switch r.URL.String() {
			case privatemodeManifestURL:
				if _, ok := r.Context().Deadline(); !ok {
					t.Error("manifest fetch has no timeout deadline")
				}
				return makeHTTPResponse(cdnStatus, cdnManifest), nil
			case privatemodeAttestationsPrefix + hex68, privatemodeAttestationsPrefix + hex69:
				ghCalls++
				return makeHTTPResponse(ghStatus, ghBody), nil
			default:
				return nil, fmt.Errorf("unexpected URL: %s", r.URL)
			}
		}),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	var logBuf bytes.Buffer
	prevWriter := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevWriter) })

	w := newPrivatemodeReleaseWatcherFrom(
		sigstore.EmbeddedGitHubTrustedRoot(),
		func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
			return nil, nil, errors.New("no TUF in test")
		},
		client,
	)

	// Before first poll, endpoint returns 503 with fixed reason.
	rec := httptest.NewRecorder()
	w.handle(rec, httptest.NewRequest(http.MethodGet, "/privatemode-release", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), privatemodeReasonUnavailable) {
		t.Fatalf("initial status=%d body=%q", rec.Code, rec.Body.String())
	}

	// Non-GET refused.
	rec = httptest.NewRecorder()
	w.handle(rec, httptest.NewRequest(http.MethodPost, "/privatemode-release", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status=%d, want 405", rec.Code)
	}

	// First poll verifies v1.68.0.
	if err := w.pollOnce(context.Background()); err != nil {
		t.Fatalf("first poll failed: %v", err)
	}
	if ghCalls != 1 {
		t.Fatalf("ghCalls = %d, want 1", ghCalls)
	}
	if strings.Count(logBuf.String(), "privatemode release: verified") != 1 {
		t.Fatalf("expected 1 verification log line, got %q", logBuf.String())
	}

	// Endpoint returns 200 with base64 manifest, sha256, tag, signed_at.
	rec = httptest.NewRecorder()
	w.handle(rec, httptest.NewRequest(http.MethodGet, "/privatemode-release?ignored=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	var got privatemodeReleaseResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(got.Manifest)
	if err != nil || !bytes.Equal(decoded, m68) {
		t.Fatal("returned manifest bytes mismatch")
	}
	if got.SHA256 != hex68 || got.Tag != "v1.68.0" || got.SignedAt.IsZero() {
		t.Fatalf("unexpected response: %+v", got)
	}

	// Second poll with unchanged manifest must NOT hit GitHub API and must NOT log again.
	if err := w.pollOnce(context.Background()); err != nil {
		t.Fatalf("unchanged poll failed: %v", err)
	}
	if ghCalls != 1 {
		t.Fatalf("unchanged poll called GitHub API (%d calls)", ghCalls)
	}
	if strings.Count(logBuf.String(), "privatemode release: verified") != 1 {
		t.Fatalf("unchanged poll logged again: %q", logBuf.String())
	}

	// Failed update (e.g. CDN returns v1.69.0 but GitHub returns 404) keeps v1.68.0!
	mu.Lock()
	cdnManifest = m69
	ghStatus = http.StatusNotFound
	mu.Unlock()
	if err := w.pollOnce(context.Background()); err == nil {
		t.Fatal("expected poll error on GitHub 404")
	}
	rec = httptest.NewRecorder()
	w.handle(rec, httptest.NewRequest(http.MethodGet, "/privatemode-release", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("after failed update status=%d, want 200 with previous verified release", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Tag != "v1.68.0" || got.SHA256 != hex68 {
		t.Fatalf("previous verified release was not kept: %+v", got)
	}

	// Next poll succeeds with v1.69.0 and logs once on change.
	mu.Lock()
	ghStatus = http.StatusOK
	ghBody = makeAttestationsJSON(t, json.RawMessage(b69))
	mu.Unlock()
	if err := w.pollOnce(context.Background()); err != nil {
		t.Fatalf("v1.69.0 poll failed: %v", err)
	}
	if strings.Count(logBuf.String(), "privatemode release: verified") != 2 {
		t.Fatalf("expected 2 verification log lines after change, got %q", logBuf.String())
	}
	rec = httptest.NewRecorder()
	w.handle(rec, httptest.NewRequest(http.MethodGet, "/privatemode-release", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Tag != "v1.69.0" || got.SHA256 != hex69 {
		t.Fatalf("updated release mismatch: %+v", got)
	}
}

func TestPrivatemodeReleaseWatcherLimitsRedirectsAndBackoff(t *testing.T) {
	m69 := readPrivatemodeFixture(t, "manifest-v1.69.0.json")
	sum69 := sha256.Sum256(m69)
	hex69 := hex.EncodeToString(sum69[:])

	// 1. Redirect on CDN refused.
	t.Run("cdn redirect refused", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				resp := makeHTTPResponse(http.StatusFound, nil)
				resp.Header.Set("Location", "https://evil.example/manifest.json")
				return resp, nil
			}),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		w := newPrivatemodeReleaseWatcherFrom(sigstore.EmbeddedGitHubTrustedRoot(), nil, client)
		if err := w.pollOnce(context.Background()); err == nil {
			t.Fatal("CDN redirect was accepted")
		}
	})

	// 2. Oversized manifest (> 64 KiB) refused.
	t.Run("oversized manifest refused", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return makeHTTPResponse(http.StatusOK, bytes.Repeat([]byte("a"), privatemodeManifestMaxBytes+1)), nil
			}),
		}
		w := newPrivatemodeReleaseWatcherFrom(sigstore.EmbeddedGitHubTrustedRoot(), nil, client)
		if err := w.pollOnce(context.Background()); err == nil {
			t.Fatal("oversized manifest was accepted")
		}
	})

	// 3. Oversized attestations (> 1 MiB) refused.
	t.Run("oversized attestations refused", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() == privatemodeManifestURL {
					return makeHTTPResponse(http.StatusOK, m69), nil
				}
				if r.URL.String() == privatemodeAttestationsPrefix+hex69 {
					return makeHTTPResponse(http.StatusOK, bytes.Repeat([]byte(" "), privatemodeAttestationsMaxBytes+1)), nil
				}
				return nil, fmt.Errorf("unexpected url %s", r.URL)
			}),
		}
		w := newPrivatemodeReleaseWatcherFrom(sigstore.EmbeddedGitHubTrustedRoot(), nil, client)
		if err := w.pollOnce(context.Background()); err == nil {
			t.Fatal("oversized attestations response was accepted")
		}
	})

	// 4. Backoff grows from 2m to 10m on failures and resets to 2m+jitter on success.
	t.Run("backoff 2m to 10m and jitter", func(t *testing.T) {
		b69 := readPrivatemodeFixture(t, "bundle-v1.69.0.json")
		var mu sync.Mutex
		fail := true
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				mu.Lock()
				shouldFail := fail
				mu.Unlock()
				if shouldFail {
					return makeHTTPResponse(http.StatusServiceUnavailable, nil), nil
				}
				if r.URL.String() == privatemodeManifestURL {
					return makeHTTPResponse(http.StatusOK, m69), nil
				}
				return makeHTTPResponse(http.StatusOK, makeAttestationsJSON(t, json.RawMessage(b69))), nil
			}),
		}
		w := newPrivatemodeReleaseWatcherFrom(sigstore.EmbeddedGitHubTrustedRoot(), nil, client)
		w.jitter = func(time.Duration) time.Duration { return 5 * time.Second }

		waits := make(chan time.Duration, 10)
		fire := make(chan time.Time)
		w.pollAfter = func(d time.Duration) <-chan time.Time {
			waits <- d
			return fire
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			w.pollLoop(ctx)
			close(done)
		}()

		wantFailures := []time.Duration{
			2*time.Minute + 5*time.Second,
			4*time.Minute + 5*time.Second,
			8*time.Minute + 5*time.Second,
			10 * time.Minute,
			10 * time.Minute,
		}
		for i, want := range wantFailures {
			got := <-waits
			if got != want {
				t.Fatalf("failure %d wait = %s, want %s", i+1, got, want)
			}
			if i == len(wantFailures)-1 {
				mu.Lock()
				fail = false
				mu.Unlock()
			}
			fire <- time.Time{}
		}

		// After recovery, backoff resets to 2m + jitter.
		got := <-waits
		if want := 2*time.Minute + 5*time.Second; got != want {
			t.Fatalf("post-recovery wait = %s, want %s", got, want)
		}
		cancel()
		<-done
	})
}

func TestPrivatemodeReleaseWatcherOnDemandTUFPause(t *testing.T) {
	m69 := readPrivatemodeFixture(t, "manifest-v1.69.0.json")
	b69 := readPrivatemodeFixture(t, "bundle-v1.69.0.json")
	badRoot := editJSON(t, sigstore.EmbeddedGitHubTrustedRoot(), func(r map[string]any) {
		r["certificateAuthorities"] = []any{}
	})
	goodClient := githubCompiledClient(t)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var tufCalls int
	var tufMu sync.Mutex
	tufFetch := func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
		tufMu.Lock()
		tufCalls++
		call := tufCalls
		tufMu.Unlock()
		if call == 1 {
			return nil, nil, errors.New("temporary TUF failure")
		}
		return goodClient, sigstore.TUFStateFromRoot([]byte("state")), nil
	}

	ghCalls := 0
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() == privatemodeManifestURL {
				return makeHTTPResponse(http.StatusOK, m69), nil
			}
			ghCalls++
			return makeHTTPResponse(http.StatusOK, makeAttestationsJSON(t, json.RawMessage(b69))), nil
		}),
	}

	w := newPrivatemodeReleaseWatcherFrom(badRoot, tufFetch, client)
	w.root.now = getNow
	w.root.after = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

	// First verification fails -> triggers on-demand TUF fetch #1 (which fails).
	if err := w.pollOnce(context.Background()); err == nil {
		t.Fatal("expected failure when TUF fetch #1 fails")
	}
	if tufCalls != 1 || ghCalls != 1 {
		t.Fatalf("tufCalls=%d ghCalls=%d, want 1, 1", tufCalls, ghCalls)
	}

	// Within 10-minute pause -> second failure must NOT trigger another TUF fetch.
	advance(5 * time.Minute)
	if err := w.pollOnce(context.Background()); err == nil {
		t.Fatal("expected failure inside 10-minute pause")
	}
	if tufCalls != 1 {
		t.Fatalf("tufCalls=%d inside pause, want 1", tufCalls)
	}

	// After 10-minute pause -> triggers on-demand TUF fetch #2, returns good root,
	// and retries the already-fetched bundle without another GitHub API call.
	advance(6 * time.Minute)
	ghBefore := ghCalls
	if err := w.pollOnce(context.Background()); err != nil {
		t.Fatalf("expected verification to succeed after on-demand TUF refresh: %v", err)
	}
	if tufCalls != 2 {
		t.Fatalf("tufCalls=%d, want 2", tufCalls)
	}
	if ghCalls != ghBefore+1 {
		t.Fatalf("expected exactly 1 GitHub API call (no extra fetch on TUF retry), got %d", ghCalls-ghBefore)
	}
	if rel := w.snapshot(); rel == nil || rel.tag != "v1.69.0" {
		t.Fatalf("unexpected verified release: %+v", rel)
	}
}

func TestPrivatemodeReleaseIsWiredAndReadsNoEnvironment(t *testing.T) {
	mainSource, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"\tprivatemodeRelease := newPrivatemodeReleaseWatcher()\n",
		"\tgo privatemodeRelease.root.refreshLoop(ctx)\n",
		"\tgo privatemodeRelease.pollLoop(ctx)\n",
		"\tmux.HandleFunc(\"/privatemode-release\", privatemodeRelease.handle)\n",
	} {
		if strings.Count(string(mainSource), line) != 1 {
			t.Errorf("main.go does not hold exactly one %q", strings.TrimSpace(line))
		}
	}
	source, err := os.ReadFile("privatemode_release.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{`"os"`, `"flag"`, "os.Getenv", "os.LookupEnv", "os.Environ"} {
		if strings.Contains(string(source), forbidden) {
			t.Errorf("privatemode_release.go uses %s; release verification must use compiled constants only", forbidden)
		}
	}
}
