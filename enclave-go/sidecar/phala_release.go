package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/tinfoilsh/tinfoil-go/verifier/sigstore"
)

// Phala signs each gateway release in public Sigstore from gateway-release.yml
// in Dstack-TEE/private-ai-gateway. The statement names the release's
// app_compose.json, whose digest is the dstack compose hash, and carries the
// release's measurements.json as its predicate.
const (
	phalaReleaseSignerIssuer   = "https://token.actions.githubusercontent.com"
	phalaReleaseSignerPattern  = `^https://github\.com/Dstack-TEE/private-ai-gateway/\.github/workflows/gateway-release\.yml@refs/(heads/main|tags/[a-z0-9.-]+)$`
	phalaMeasurementsPredicate = "https://github.com/Dstack-TEE/private-ai-gateway/gateway-measurements/v2"
	phalaReleaseAttestationURL = "https://gh-attestation-proxy.tinfoil.sh/repos/Dstack-TEE/private-ai-gateway/attestations/sha256:"
	phalaStableTagPrefix       = "gateway-stable-"
)

var phalaReleaseSigner = regexp.MustCompile(phalaReleaseSignerPattern)

// phalaGatewayRelease is the part of measurements.json the quote is checked
// against.
type phalaGatewayRelease struct {
	Release string `json:"release"`
	App     struct {
		ComposeHash string `json:"compose_hash"`
		AppID       string `json:"app_id"`
	} `json:"app"`
	OS nearAIBootMeasurements `json:"os"`
}

// verifyPhalaRelease checks one bundle: signed by the release workflow on a
// GitHub-hosted runner, logged in Rekor, naming composeHash, and carrying the
// release's measurements.
func verifyPhalaRelease(client *sigstore.Client, bundle []byte, composeHash, tagPrefix string) (*phalaGatewayRelease, error) {
	if client == nil {
		return nil, errors.New("Phala gateway release: no Sigstore trusted root is loaded")
	}
	compose, err := strictHex32(composeHash, "Phala gateway compose hash")
	if err != nil {
		return nil, err
	}
	result, err := client.VerifyInTotoAttestation(bundle, compose, phalaReleaseSignerPattern, phalaReleaseSignerIssuer)
	if err != nil {
		return nil, fmt.Errorf("Phala gateway release signature: %w", err)
	}
	if result.Signature.Certificate.RunnerEnvironment != "github-hosted" {
		return nil, errors.New("Phala gateway release was not signed on a GitHub-hosted runner")
	}
	if result.Statement.GetPredicateType() != phalaMeasurementsPredicate {
		return nil, errors.New("Phala gateway release attestation does not carry measurements")
	}
	measurements, err := result.Statement.GetPredicate().MarshalJSON()
	if err != nil {
		return nil, err
	}
	signerRef := phalaReleaseSigner.FindStringSubmatch(result.Signature.Certificate.SubjectAlternativeName)[1]
	return phalaReleaseFromMeasurements(measurements, signerRef, composeHash, tagPrefix)
}

// phalaReleaseFromMeasurements reads the signed measurements. A signature
// made on publication names its tag, which must be this release's.
func phalaReleaseFromMeasurements(measurements []byte, signerRef, composeHash, tagPrefix string) (*phalaGatewayRelease, error) {
	var release phalaGatewayRelease
	if err := json.Unmarshal(measurements, &release); err != nil {
		return nil, fmt.Errorf("Phala gateway release measurements: %w", err)
	}
	if !strings.HasPrefix(release.Release, tagPrefix) {
		return nil, fmt.Errorf("Phala gateway release is not a %s release", strings.TrimSuffix(tagPrefix, "-"))
	}
	if signerRef != "heads/main" && signerRef != "tags/"+release.Release {
		return nil, errors.New("Phala gateway release was signed for another tag")
	}
	if release.App.ComposeHash != composeHash {
		return nil, errors.New("Phala gateway release names another compose hash")
	}
	return &release, nil
}

// fetchPhalaReleaseBundles returns the bundles GitHub holds for a compose
// hash, through the attestation proxy the Tinfoil check already uses.
func fetchPhalaReleaseBundles(ctx context.Context, httpc *http.Client, composeHash string) ([]json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, phalaReleaseAttestationURL+composeHash, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch Phala gateway release: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Phala gateway release attestations returned HTTP %d", resp.StatusCode)
	}
	var listing struct {
		Attestations []struct {
			Bundle json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&listing); err != nil {
		return nil, fmt.Errorf("decode Phala gateway release attestations: %w", err)
	}
	bundles := make([]json.RawMessage, 0, len(listing.Attestations))
	for _, attestation := range listing.Attestations {
		bundles = append(bundles, attestation.Bundle)
	}
	return bundles, nil
}
