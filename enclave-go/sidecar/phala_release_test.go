package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	tinfoilclient "github.com/tinfoilsh/tinfoil-go/verifier/client"
	"github.com/tinfoilsh/tinfoil-go/verifier/sigstore"
)

// Captured from Phala's Rapid gateway on 2026-12-15 (see testdata/README.md).
const (
	phalaFixtureDir     = "testdata/phala-2026-12-15/"
	phalaRapidCompose   = "7ffaf8a9d9f4bf2986fbc1211aa7646c960744479ec3188c6a81c080f5c3cd34"
	phalaRapidTagPrefix = "gateway-rapid-"
)

func readPhalaFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(phalaFixtureDir + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The public-good root compiled into the verifier fork; the bundles verify
// at the log's integrated time without the network.
func phalaSigstoreClient(t *testing.T) *sigstore.Client {
	t.Helper()
	client, err := sigstore.NewClientFromJSON(tinfoilclient.EmbeddedTrustedRoot())
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// phalaReleaseBundles is the attestation proxy's answer for the rapid
// release: the measurements statement, the release statement and GitHub's
// own release attestation.
func phalaReleaseBundles(t *testing.T) []json.RawMessage {
	t.Helper()
	var listing struct {
		Attestations []struct {
			Bundle json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(readPhalaFixture(t, "release-attestations.json"), &listing); err != nil {
		t.Fatal(err)
	}
	bundles := make([]json.RawMessage, 0, len(listing.Attestations))
	for _, attestation := range listing.Attestations {
		bundles = append(bundles, attestation.Bundle)
	}
	return bundles
}

func TestPhalaReleaseAcceptsOnlyTheSignedMeasurements(t *testing.T) {
	client := phalaSigstoreClient(t)
	var accepted []*phalaGatewayRelease
	for _, bundle := range phalaReleaseBundles(t) {
		if release, err := verifyPhalaRelease(client, bundle, phalaRapidCompose, phalaRapidTagPrefix); err == nil {
			accepted = append(accepted, release)
		}
	}
	if len(accepted) != 1 || accepted[0].Release != "gateway-rapid-2026-12-15" ||
		accepted[0].App.AppID != "62cd912177da86a54a98a01cab6a5425c96eb127" {
		t.Fatalf("accepted %+v", accepted)
	}
	for _, test := range []struct{ compose, prefix, want string }{
		{phalaRapidCompose, phalaStableTagPrefix, "not a gateway-stable release"},
		{strings.Repeat("ab", 32), phalaRapidTagPrefix, "signature"},
	} {
		for _, bundle := range phalaReleaseBundles(t) {
			if _, err := verifyPhalaRelease(client, bundle, test.compose, test.prefix); err == nil {
				t.Fatalf("%+v accepted", test)
			}
		}
	}
}
