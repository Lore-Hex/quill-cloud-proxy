package sigstore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	// blobBundleMediaType is the one bundle format VerifyBlob accepts: the
	// Sigstore protobuf bundle, version 0.3, in its JSON encoding. It is what
	// `cosign sign-blob --new-bundle-format` writes.
	blobBundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"

	// logTimestampType is the type sigstore-go gives a verified timestamp that
	// is the integrated time of a transparency log entry.
	logTimestampType = "Tlog"
)

// VerifyBlob verifies a Sigstore bundle that holds a message signature over
// artifact.
//
// The bundle must be the protobuf bundle in JSON with the media type
// application/vnd.dev.sigstore.bundle.v0.3+json, spelled exactly so, and must
// hold a message signature. A legacy cosign bundle, a bundle of another
// version and a bundle that holds a DSSE envelope are refused before any
// verification, the last also when the envelope names the artifact's digest.
//
// The signing certificate's subject alternative name must equal identity and
// its OIDC issuer must equal issuer. Both are compared as whole strings;
// neither is a pattern. The verifier requires one signed certificate timestamp,
// one transparency log entry and one integrated time of the transparency log.
// A timestamp from a timestamp authority is not looked at and cannot stand in
// for the log's time.
//
// It returns the integrated times that sigstore-go verified: for each one the
// log's signed entry timestamp, which covers the integrated time, was checked
// against the log's key in the trust root. They come from the verification
// result, not from a second reading of the bundle.
func (c *Client) VerifyBlob(artifact, bundleJSON []byte, identity, issuer string) ([]time.Time, error) {
	if c.trustRoot == nil {
		return nil, fmt.Errorf("trust root is not set")
	}

	// The same strict decoding that bundle.UnmarshalJSON does, taken apart so
	// that the format checks run on the decoded message before sigstore-go
	// validates or verifies anything.
	decoded := new(protobundle.Bundle)
	if err := protojson.Unmarshal(bundleJSON, decoded); err != nil {
		if legacyCosignBundle(bundleJSON) {
			return nil, fmt.Errorf("bundle is a legacy cosign bundle (base64Signature, cert, rekorBundle), not a Sigstore protobuf bundle")
		}
		return nil, fmt.Errorf("parsing bundle: %w", err)
	}
	if decoded.GetMediaType() != blobBundleMediaType {
		return nil, fmt.Errorf("bundle media type %q is not accepted, only %q is", decoded.GetMediaType(), blobBundleMediaType)
	}
	if decoded.GetDsseEnvelope() != nil {
		return nil, fmt.Errorf("bundle holds a DSSE envelope, not a message signature")
	}
	if decoded.GetMessageSignature() == nil {
		return nil, fmt.Errorf("bundle holds no message signature")
	}
	b, err := bundle.NewBundle(decoded)
	if err != nil {
		return nil, fmt.Errorf("validating bundle: %w", err)
	}

	verifier, err := verify.NewVerifier(
		c.trustRoot,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		// The bundle must carry a transparency log entry with a signed entry
		// timestamp, which is a Rekor v1 entry. A bundle logged only in a log
		// that gives no integrated time cannot verify here. So the signing
		// tool's version is pinned in the publish workflow, and a change of it
		// must ship in the gateway first.
		verify.WithIntegratedTimestamps(1),
	)
	if err != nil {
		return nil, fmt.Errorf("creating verifier: %w", err)
	}

	// The values go in as exact strings. The pattern arguments stay empty.
	certID, err := verify.NewShortCertificateIdentity(issuer, "", identity, "")
	if err != nil {
		return nil, fmt.Errorf("creating certificate identity: %w", err)
	}

	result, err := verifier.Verify(
		b,
		verify.NewPolicy(
			verify.WithArtifact(bytes.NewReader(artifact)),
			verify.WithCertificateIdentity(certID),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("verifying: %w", err)
	}

	var logTimes []time.Time
	for _, timestamp := range result.VerifiedTimestamps {
		if timestamp.Type == logTimestampType {
			logTimes = append(logTimes, timestamp.Timestamp)
		}
	}
	return logTimes, nil
}

// legacyCosignBundle reports whether data is a JSON object with top-level keys
// of the older cosign bundle format. It only picks the wording of a refusal;
// nothing is accepted on its word.
func legacyCosignBundle(data []byte) bool {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return false
	}
	_, hasSignature := keys["base64Signature"]
	_, hasRekorBundle := keys["rekorBundle"]
	return hasSignature || hasRekorBundle
}
