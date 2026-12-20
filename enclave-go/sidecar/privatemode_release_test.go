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

	// 4. Backoff grows from 2m to 10m with half-to-full jitter and resets to 2m+jitter on success.
	t.Run("backoff 2m to 10m with half-to-full jitter", func(t *testing.T) {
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
		// Return 5s on every jitter call: failure waits become backoff/2 + 5s,
		// and post-recovery success wait becomes 2m + 5s.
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
			1*time.Minute + 5*time.Second, // [1m, 2m]
			2*time.Minute + 5*time.Second, // [2m, 4m]
			4*time.Minute + 5*time.Second, // [4m, 8m]
			5*time.Minute + 5*time.Second, // [5m, 10m]
			5*time.Minute + 5*time.Second, // [5m, 10m]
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

func TestPrivatemodeReleaseWatcherRateLimitHeadersAndHalfToFullJitter(t *testing.T) {
	m69 := readPrivatemodeFixture(t, "manifest-v1.69.0.json")
	baseNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	t.Run("spreadBackoff covers half to full interval", func(t *testing.T) {
		w := newPrivatemodeReleaseWatcherFrom(sigstore.EmbeddedGitHubTrustedRoot(), nil, nil)
		// Min edge (jitter = 0) -> interval / 2.
		w.jitter = func(time.Duration) time.Duration { return 0 }
		if got := w.spreadBackoff(10 * time.Minute); got != 5*time.Minute {
			t.Fatalf("min spreadBackoff(10m) = %s, want 5m", got)
		}
		// Max edge (jitter = limit - 1) -> interval.
		w.jitter = func(limit time.Duration) time.Duration { return limit - 1 }
		if got := w.spreadBackoff(10 * time.Minute); got != 10*time.Minute {
			t.Fatalf("max spreadBackoff(10m) = %s, want 10m", got)
		}
		// Real cryptoRandDuration stays within [interval/2, interval] and spreads values.
		w.jitter = cryptoRandDuration
		seen := make(map[time.Duration]bool)
		for range 128 {
			got := w.spreadBackoff(10 * time.Minute)
			if got < 5*time.Minute || got > 10*time.Minute {
				t.Fatalf("crypto spreadBackoff(10m) = %s out of [5m, 10m]", got)
			}
			seen[got] = true
		}
		if len(seen) < 2 {
			t.Fatalf("spreadBackoff produced no jitter variation: %v", seen)
		}
	})

	t.Run("403 and 429 honour Retry-After and X-RateLimit-Reset clamped to [normal backoff, 60m]", func(t *testing.T) {
		type step struct {
			name       string
			status     int
			headers    map[string]string
			wantWait   time.Duration
			wantReason string
		}
		steps := []step{
			{
				name:       "429 Retry-After seconds > normal backoff",
				status:     http.StatusTooManyRequests,
				headers:    map[string]string{"Retry-After": "180"},
				wantWait:   3 * time.Minute,
				wantReason: privatemodeReasonAttestationsRateLimited,
			},
			{
				name:       "403 X-RateLimit-Reset > normal backoff",
				status:     http.StatusForbidden,
				headers:    map[string]string{"X-RateLimit-Reset": fmt.Sprintf("%d", baseNow.Add(25*time.Minute).Unix())},
				wantWait:   25 * time.Minute,
				wantReason: privatemodeReasonAttestationsRateLimited,
			},
			{
				name:       "429 Retry-After HTTP-date > normal backoff",
				status:     http.StatusTooManyRequests,
				headers:    map[string]string{"Retry-After": baseNow.Add(12 * time.Minute).UTC().Format(http.TimeFormat)},
				wantWait:   12 * time.Minute,
				wantReason: privatemodeReasonAttestationsRateLimited,
			},
			{
				name:       "403 Retry-After smaller than normal backoff uses normal backoff",
				status:     http.StatusForbidden,
				headers:    map[string]string{"Retry-After": "30"},
				wantWait:   5 * time.Minute, // backoff reached 10m cap; jitter=0 -> 5m
				wantReason: privatemodeReasonAttestationsRateLimited,
			},
			{
				name:       "429 Retry-After above 60m capped at 60m",
				status:     http.StatusTooManyRequests,
				headers:    map[string]string{"Retry-After": "7200"},
				wantWait:   60 * time.Minute,
				wantReason: privatemodeReasonAttestationsRateLimited,
			},
			{
				name:       "403 X-RateLimit-Reset above 60m capped at 60m",
				status:     http.StatusForbidden,
				headers:    map[string]string{"X-RateLimit-Reset": fmt.Sprintf("%d", baseNow.Add(2*time.Hour).Unix())},
				wantWait:   60 * time.Minute,
				wantReason: privatemodeReasonAttestationsRateLimited,
			},
			{
				name:   "403 both headers honours the larger one",
				status: http.StatusForbidden,
				headers: map[string]string{
					"Retry-After":       "300",
					"X-RateLimit-Reset": fmt.Sprintf("%d", baseNow.Add(20*time.Minute).Unix()),
				},
				wantWait:   20 * time.Minute,
				wantReason: privatemodeReasonAttestationsRateLimited,
			},
			{
				name:       "404 ignores Retry-After and uses normal backoff",
				status:     http.StatusNotFound,
				headers:    map[string]string{"Retry-After": "1800"},
				wantWait:   5 * time.Minute,
				wantReason: privatemodeReasonAttestationsFetch,
			},
		}

		var mu sync.Mutex
		idx := 0
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() == privatemodeManifestURL {
					return makeHTTPResponse(http.StatusOK, m69), nil
				}
				mu.Lock()
				st := steps[idx]
				mu.Unlock()
				resp := makeHTTPResponse(st.status, nil)
				for k, v := range st.headers {
					resp.Header.Set(k, v)
				}
				return resp, nil
			}),
		}

		w := newPrivatemodeReleaseWatcherFrom(sigstore.EmbeddedGitHubTrustedRoot(), nil, client)
		w.now = func() time.Time { return baseNow }
		w.jitter = func(time.Duration) time.Duration { return 0 }

		waits := make(chan time.Duration, len(steps)+1)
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

		for i, st := range steps {
			got := <-waits
			if got != st.wantWait {
				t.Fatalf("step %d (%s): wait = %s, want %s", i, st.name, got, st.wantWait)
			}
			_, _, lastCheck, _ := w.responseSnapshot()
			if lastCheck != st.wantReason {
				t.Fatalf("step %d (%s): last_check = %q, want %q", i, st.name, lastCheck, st.wantReason)
			}
			if i+1 < len(steps) {
				mu.Lock()
				idx = i + 1
				mu.Unlock()
				fire <- time.Time{}
			}
		}

		cancel()
		<-done
	})
}

func TestPrivatemodeAutoReleaseOffDisablesSidecarPollingAndTUFRoot(t *testing.T) {
	// Variable can ONLY disable when exact "off".
	for _, val := range []string{"", "on", "true", "1", "OFF", "https://evil.example"} {
		t.Setenv("QUILL_PRIVATEMODE_AUTO_RELEASE", val)
		if !privatemodeAutoReleaseEnabled() {
			t.Fatalf("QUILL_PRIVATEMODE_AUTO_RELEASE=%q unexpectedly disabled auto release", val)
		}
	}
	t.Setenv("QUILL_PRIVATEMODE_AUTO_RELEASE", "off")
	if privatemodeAutoReleaseEnabled() {
		t.Fatal("QUILL_PRIVATEMODE_AUTO_RELEASE=off did not disable auto release")
	}

	httpCalls := 0
	tufCalls := 0
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			httpCalls++
			return makeHTTPResponse(http.StatusOK, nil), nil
		}),
	}
	w := newPrivatemodeReleaseWatcherFrom(
		sigstore.EmbeddedGitHubTrustedRoot(),
		func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
			tufCalls++
			return nil, nil, errors.New("should not be called")
		},
		client,
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startPrivatemodeRelease(ctx, w, privatemodeAutoReleaseEnabled())

	if httpCalls != 0 || tufCalls != 0 {
		t.Fatalf("disabled sidecar made network/TUF calls: http=%d tuf=%d", httpCalls, tufCalls)
	}
	rec := httptest.NewRecorder()
	w.handle(rec, httptest.NewRequest(http.MethodGet, "/privatemode-release", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled status=%d, want 503", rec.Code)
	}
	var body privatemodeReleaseUnavailableResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.LastCheck != privatemodeReasonDisabled {
		t.Fatalf("disabled last_check=%q, want %q", body.LastCheck, privatemodeReasonDisabled)
	}
}

func buildSyntheticMultiTagReleaseSet(t *testing.T, artifact []byte, tags ...string) ([]byte, [][]byte) {
	t.Helper()
	signedAt := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	notBefore := signedAt.Add(-24 * time.Hour)
	notAfter := signedAt.Add(24 * time.Hour)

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

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sanURI, err := url.Parse("https://dotcom.releases.github.com")
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{Organization: []string{"Test GitHub"}, CommonName: "Attester"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs:         []*url.URL{sanURI},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(artifact)
	hexSum := hex.EncodeToString(sum[:])
	payloadType := "application/vnd.in-toto+json"

	var tsaEntries []any
	var bundles [][]byte
	for i, tag := range tags {
		stmt := map[string]any{
			"_type": "https://in-toto.io/Statement/v1",
			"subject": []map[string]any{
				{"name": "manifest.json", "digest": map[string]string{"sha256": hexSum}},
			},
			"predicateType": "https://in-toto.io/attestation/release/v0.2",
			"predicate": map[string]any{
				"repository":   "edgelesssys/privatemode-public",
				"repositoryId": "934881228",
				"ownerId":      "58512657",
				"tag":          tag,
				"purl":         "pkg:github/edgelesssys/privatemode-public@" + tag,
			},
		}
		payloadBytes, err := json.Marshal(stmt)
		if err != nil {
			t.Fatal(err)
		}
		pae := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payloadBytes))
		paeBytes := append([]byte(pae), payloadBytes...)
		paeDigest := sha256.Sum256(paeBytes)
		sigBytes, err := ecdsa.SignASN1(rand.Reader, leafKey, paeDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		tsTime := signedAt.Add(time.Duration(i) * time.Minute)
		tsaResp, tsaLeafDER, tsaRootDER := testTimestampResponse(t, sigBytes, tsTime)
		tsaEntries = append(tsaEntries, map[string]any{
			"subject": map[string]any{"organization": "Test GitHub", "commonName": fmt.Sprintf("Test TSA %d", i)},
			"uri":     fmt.Sprintf("timestamp-%d.test.invalid", i),
			"certChain": map[string]any{"certificates": []any{
				map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(tsaLeafDER)},
				map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(tsaRootDER)},
			}},
			"validFor": map[string]any{"start": notBefore.Format(time.RFC3339)},
		})
		bundleJSON, err := json.Marshal(map[string]any{
			"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
			"verificationMaterial": map[string]any{
				"certificate": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(leafDER)},
				"timestampVerificationData": map[string]any{
					"rfc3161Timestamps": []any{
						map[string]any{"signedTimestamp": base64.StdEncoding.EncodeToString(tsaResp)},
					},
				},
			},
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
		bundles = append(bundles, bundleJSON)
	}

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
		"timestampAuthorities": tsaEntries,
	})
	if err != nil {
		t.Fatal(err)
	}
	return trustedRootJSON, bundles
}

func TestPrivatemodeReleaseWatcherHighestTagAndSixHourRecheck(t *testing.T) {
	artifact := []byte(`{"synthetic":"same-bytes-multi-tag"}`)
	rootJSON, bundles := buildSyntheticMultiTagReleaseSet(t, artifact, "v1.9.0", "v1.10.0")
	bLow, bHigh := bundles[0], bundles[1]

	// 1. Regardless of bundle ordering, highest semver tag (v1.10.0 > v1.9.0) wins.
	rootClient, err := sigstore.NewClientFromJSON(rootJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, order := range [][][]byte{{bLow, bHigh}, {bHigh, bLow}} {
		tag, _, err := verifyHighestGitHubReleaseBundle(rootClient, artifact, order)
		if err != nil {
			t.Fatalf("verifyHighestGitHubReleaseBundle failed: %v", err)
		}
		if tag != "v1.10.0" {
			t.Fatalf("selected tag = %q, want v1.10.0", tag)
		}
	}

	// 2. Cached digest is re-checked every 6 hours; failure there changes nothing,
	// and a newer tag published for identical bytes is discovered on the recheck.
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

	var mu sync.Mutex
	ghStatus := http.StatusOK
	ghBody := makeAttestationsJSON(t, json.RawMessage(bLow))
	ghCalls := 0

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() == privatemodeManifestURL {
				return makeHTTPResponse(http.StatusOK, artifact), nil
			}
			mu.Lock()
			ghCalls++
			st := ghStatus
			body := bytes.Clone(ghBody)
			mu.Unlock()
			return makeHTTPResponse(st, body), nil
		}),
	}

	var logBuf bytes.Buffer
	prevWriter := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevWriter) })

	w := newPrivatemodeReleaseWatcherFrom(rootJSON, nil, client)
	w.now = getNow

	// T=0: caches v1.9.0.
	if err := w.pollOnce(context.Background()); err != nil {
		t.Fatalf("initial poll failed: %v", err)
	}
	if rel := w.snapshot(); rel == nil || rel.tag != "v1.9.0" {
		t.Fatalf("initial release = %+v, want v1.9.0", rel)
	}
	if ghCalls != 1 {
		t.Fatalf("ghCalls = %d, want 1", ghCalls)
	}

	// T=5h59m: before 6h interval -> NO GitHub call.
	advance(5*time.Hour + 59*time.Minute)
	if err := w.pollOnce(context.Background()); err != nil {
		t.Fatalf("pre-6h poll failed: %v", err)
	}
	if ghCalls != 1 {
		t.Fatalf("pre-6h poll hit GitHub: ghCalls=%d, want 1", ghCalls)
	}
	_, _, checkBefore, checkAtBefore := w.responseSnapshot()

	// T=6h: recheck triggers, GitHub fails with 500 -> returns nil and changes NOTHING!
	advance(time.Minute)
	mu.Lock()
	ghStatus = http.StatusInternalServerError
	mu.Unlock()
	logBefore := logBuf.String()
	if err := w.pollOnce(context.Background()); err != nil {
		t.Fatalf("failed 6h recheck returned error %v, want nil (changes nothing)", err)
	}
	if ghCalls != 2 {
		t.Fatalf("6h recheck did not query GitHub: ghCalls=%d, want 2", ghCalls)
	}
	relAfterFail, _, checkAfterFail, checkAtAfterFail := w.responseSnapshot()
	if relAfterFail == nil || relAfterFail.tag != "v1.9.0" ||
		checkAfterFail != checkBefore || checkAtAfterFail != checkAtBefore ||
		logBuf.String() != logBefore {
		t.Fatalf("failed 6h recheck mutated state: rel=%+v check=%q->%q at=%q->%q logs=%q",
			relAfterFail, checkBefore, checkAfterFail, checkAtBefore, checkAtAfterFail, logBuf.String())
	}

	// T=11h59m: failed recheck does not spam GitHub every 2m.
	advance(5*time.Hour + 59*time.Minute)
	if err := w.pollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ghCalls != 2 {
		t.Fatalf("recheck retried before next 6h window: ghCalls=%d, want 2", ghCalls)
	}

	// T=12h: recheck succeeds with both bundles [v1.9.0, v1.10.0] -> promotes to v1.10.0!
	advance(time.Minute)
	mu.Lock()
	ghStatus = http.StatusOK
	ghBody = makeAttestationsJSON(t, json.RawMessage(bLow), json.RawMessage(bHigh))
	mu.Unlock()
	if err := w.pollOnce(context.Background()); err != nil {
		t.Fatalf("12h recheck failed: %v", err)
	}
	if ghCalls != 3 {
		t.Fatalf("ghCalls = %d, want 3", ghCalls)
	}
	if rel := w.snapshot(); rel == nil || rel.tag != "v1.10.0" {
		t.Fatalf("post-recheck release = %+v, want v1.10.0", rel)
	}
	if !strings.Contains(logBuf.String(), "verified tag=v1.10.0") {
		t.Fatalf("missing promoted tag log: %q", logBuf.String())
	}
}

func TestPrivatemodeReleaseWatcherFailureLoggingAndLastCheckVisibility(t *testing.T) {
	m68 := readPrivatemodeFixture(t, "manifest-v1.68.0.json")
	b68 := readPrivatemodeFixture(t, "bundle-v1.68.0.json")
	m69 := readPrivatemodeFixture(t, "manifest-v1.69.0.json")
	m67 := readPrivatemodeFixture(t, "manifest-v1.67.0.json")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	cdnStatus := http.StatusOK
	cdnBody := m68
	ghStatus := http.StatusOK
	ghBody := makeAttestationsJSON(t, json.RawMessage(b68))

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			mu.Lock()
			defer mu.Unlock()
			if r.URL.String() == privatemodeManifestURL {
				return makeHTTPResponse(cdnStatus, bytes.Clone(cdnBody)), nil
			}
			return makeHTTPResponse(ghStatus, bytes.Clone(ghBody)), nil
		}),
	}

	var logBuf bytes.Buffer
	prevWriter := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevWriter) })

	w := newPrivatemodeReleaseWatcherFrom(sigstore.EmbeddedGitHubTrustedRoot(), nil, client)
	w.now = func() time.Time { return now }

	// 1. Initial verified check sets last_check="ok" and last_check_at.
	if err := w.pollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	w.handle(rec, httptest.NewRequest(http.MethodGet, "/privatemode-release", nil))
	var resp privatemodeReleaseResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.LastCheck != "ok" || resp.LastCheckAt != "2026-12-20T12:00:00Z" {
		t.Fatalf("initial last_check=%q at=%q", resp.LastCheck, resp.LastCheckAt)
	}

	// 2. Subsequent failure on new digest m69 (GitHub 404) keeps m68, logs ONCE, exposes last_check!
	now = now.Add(2 * time.Minute)
	mu.Lock()
	cdnBody = m69
	ghStatus = http.StatusNotFound
	mu.Unlock()
	if err := w.pollOnce(context.Background()); err == nil {
		t.Fatal("expected error on GitHub 404")
	}
	if strings.Count(logBuf.String(), "check failed") != 1 {
		t.Fatalf("expected 1 failure log, got %q", logBuf.String())
	}
	rec = httptest.NewRecorder()
	w.handle(rec, httptest.NewRequest(http.MethodGet, "/privatemode-release", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200 with previous release", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Tag != "v1.68.0" || resp.LastCheck != privatemodeReasonAttestationsFetch || resp.LastCheckAt != "2026-12-20T12:02:00Z" {
		t.Fatalf("after 404 response = %+v", resp)
	}

	// 3. Same failure (same reason + same digest m69) does NOT log again, updates last_check_at!
	now = now.Add(2 * time.Minute)
	if err := w.pollOnce(context.Background()); err == nil {
		t.Fatal("expected repeated 404 error")
	}
	if strings.Count(logBuf.String(), "check failed") != 1 {
		t.Fatalf("duplicate failure logged again: %q", logBuf.String())
	}

	// 4. Reason changes (verification failed on SAME digest m69) -> logs ONCE more!
	now = now.Add(2 * time.Minute)
	mu.Lock()
	ghStatus = http.StatusOK
	ghBody = makeAttestationsJSON(t) // empty bundles -> verification failed
	mu.Unlock()
	if err := w.pollOnce(context.Background()); err == nil {
		t.Fatal("expected verification failure")
	}
	if strings.Count(logBuf.String(), "check failed") != 2 {
		t.Fatalf("reason change did not log once: %q", logBuf.String())
	}

	// 5. Digest changes (m67 with SAME reason verification failed) -> logs ONCE more!
	now = now.Add(2 * time.Minute)
	mu.Lock()
	cdnBody = m67
	mu.Unlock()
	if err := w.pollOnce(context.Background()); err == nil {
		t.Fatal("expected verification failure on m67")
	}
	if strings.Count(logBuf.String(), "check failed") != 3 {
		t.Fatalf("digest change did not log once: %q", logBuf.String())
	}

	// 6. Recovery back to cached m68 resets last_check to "ok" and allows future failure to log again.
	now = now.Add(2 * time.Minute)
	mu.Lock()
	cdnBody = m68
	mu.Unlock()
	if err := w.pollOnce(context.Background()); err != nil {
		t.Fatalf("recovery failed: %v", err)
	}
	rec = httptest.NewRecorder()
	w.handle(rec, httptest.NewRequest(http.MethodGet, "/privatemode-release", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.LastCheck != "ok" || resp.LastCheckAt != "2026-12-20T12:10:00Z" {
		t.Fatalf("recovered response = %+v", resp)
	}

	// 7. Before any release verifies, 503 response also carries last_check and last_check_at.
	failClient := &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return makeHTTPResponse(http.StatusInternalServerError, nil), nil
		}),
	}
	wFresh := newPrivatemodeReleaseWatcherFrom(sigstore.EmbeddedGitHubTrustedRoot(), nil, failClient)
	wFresh.now = func() time.Time { return time.Date(2026, 12, 20, 12, 15, 0, 0, time.UTC) }
	if err := wFresh.pollOnce(context.Background()); err == nil {
		t.Fatal("expected manifest fetch error")
	}
	rec = httptest.NewRecorder()
	wFresh.handle(rec, httptest.NewRequest(http.MethodGet, "/privatemode-release", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("fresh failed status=%d, want 503", rec.Code)
	}
	var unavail privatemodeReleaseUnavailableResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &unavail); err != nil {
		t.Fatal(err)
	}
	if unavail.LastCheck != privatemodeReasonManifestFetch || unavail.LastCheckAt != "2026-12-20T12:15:00Z" {
		t.Fatalf("503 visibility = %+v", unavail)
	}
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
		"\tstartPrivatemodeRelease(ctx, privatemodeRelease, privatemodeAutoReleaseEnabled())\n",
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
