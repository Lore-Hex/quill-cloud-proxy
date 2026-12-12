package sigstore

import (
	"fmt"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"google.golang.org/protobuf/encoding/protojson"
)

// VerifyInTotoAttestation verifies a v0.3 bundle holding a DSSE envelope over
// an in-toto statement that names artifactSHA256, with the same verifier
// options as VerifyBlob. The issuer is exact; the SAN matches identityPattern.
func (c *Client) VerifyInTotoAttestation(bundleJSON, artifactSHA256 []byte, identityPattern, issuer string) (*verify.VerificationResult, error) {
	if c.trustRoot == nil {
		return nil, fmt.Errorf("trust root is not set")
	}
	decoded := new(protobundle.Bundle)
	if err := protojson.Unmarshal(bundleJSON, decoded); err != nil {
		return nil, fmt.Errorf("parsing bundle: %w", err)
	}
	if decoded.GetMediaType() != blobBundleMediaType || decoded.GetDsseEnvelope() == nil {
		return nil, fmt.Errorf("bundle is not a %s DSSE bundle", blobBundleMediaType)
	}
	b, err := bundle.NewBundle(decoded)
	if err != nil {
		return nil, fmt.Errorf("validating bundle: %w", err)
	}
	verifier, err := verify.NewVerifier(c.trustRoot,
		verify.WithSignedCertificateTimestamps(1), verify.WithTransparencyLog(1), verify.WithIntegratedTimestamps(1))
	if err != nil {
		return nil, fmt.Errorf("creating verifier: %w", err)
	}
	certID, err := verify.NewShortCertificateIdentity(issuer, "", "", identityPattern)
	if err != nil {
		return nil, fmt.Errorf("creating certificate identity: %w", err)
	}
	return verifier.Verify(b, verify.NewPolicy(verify.WithArtifactDigest("sha256", artifactSHA256), verify.WithCertificateIdentity(certID)))
}
