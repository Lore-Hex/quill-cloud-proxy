package sigstore

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

//go:embed github-trusted-root.json
var embeddedGitHubTrustedRoot []byte

//go:embed tuf-root.json
var embeddedGitHubTUFRoot []byte

const (
	// GitHubTUFRepoURL is the TUF repository that distributes GitHub's
	// Sigstore trusted_root.json for GitHub-signed attestations.
	GitHubTUFRepoURL = "https://tuf-repo.github.com"

	githubReleaseBundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	githubReleasePayloadType     = "application/vnd.in-toto+json"
	githubReleaseStatementType   = "https://in-toto.io/Statement/v1"
	githubReleasePredicateType   = "https://in-toto.io/attestation/release/v0.2"

	// Exact certificate identity for GitHub's immutable release attester.
	// GitHub's release signing certificates carry no Fulcio OIDC issuer
	// extension, so the issuer matcher uses "^$" (as strict as possible,
	// matching GitHub CLI's pkg/cmd/release verification) to refuse any
	// certificate that carries an OIDC issuer.
	githubReleaseSAN         = "https://dotcom.releases.github.com"
	githubReleaseIssuerRegex = "^$"

	githubReleaseRepository   = "edgelesssys/privatemode-public"
	githubReleaseRepositoryID = "934881228"
	githubReleaseOwnerID      = "58512657"
	githubReleaseSubjectName  = "manifest.json"
	githubReleasePURLPrefix   = "pkg:github/" + githubReleaseRepository + "@"

	tsaTimestampType = "TimestampAuthority"
)

var strictReleaseTagPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// EmbeddedGitHubTrustedRoot returns a copy of GitHub's Sigstore trusted root
// compiled into this package from github-trusted-root.json.
func EmbeddedGitHubTrustedRoot() []byte {
	return bytes.Clone(embeddedGitHubTrustedRoot)
}

// EmbeddedGitHubTUFRoot returns a copy of GitHub's initial TUF root compiled
// into this package from tuf-root.json.
func EmbeddedGitHubTUFRoot() []byte {
	return bytes.Clone(embeddedGitHubTUFRoot)
}

// VerifyGitHubRelease verifies a GitHub immutable release attestation bundle
// over artifact against the client's trusted root (expected to be GitHub's
// trusted root, not the public Sigstore root).
//
// Only a v0.3 Sigstore protobuf bundle carrying an in-toto DSSE envelope and
// at least one verified RFC 3161 signed timestamp is accepted. GitHub's CA
// issues no SCTs and writes no transparency log entry. The leaf certificate
// must have exact SAN https://dotcom.releases.github.com and no OIDC issuer
// extension. The statement must attest an immutable release of
// edgelesssys/privatemode-public (repositoryId 934881228, ownerId 58512657)
// with predicateType https://in-toto.io/attestation/release/v0.2, strict
// vMAJOR.MINOR.PATCH tag matching purl, and exactly one subject named
// manifest.json whose sha256 digest equals artifact's.
func (c *Client) VerifyGitHubRelease(artifact, bundleJSON []byte) (string, time.Time, error) {
	if c == nil || c.trustRoot == nil {
		return "", time.Time{}, fmt.Errorf("trust root is not set")
	}

	decoded := new(protobundle.Bundle)
	if err := protojson.Unmarshal(bundleJSON, decoded); err != nil {
		return "", time.Time{}, fmt.Errorf("parsing bundle: %w", err)
	}
	if decoded.GetMediaType() != githubReleaseBundleMediaType {
		return "", time.Time{}, fmt.Errorf("bundle media type %q is not accepted, only %q is", decoded.GetMediaType(), githubReleaseBundleMediaType)
	}
	if decoded.GetMessageSignature() != nil {
		return "", time.Time{}, fmt.Errorf("bundle holds a message signature, not a DSSE envelope")
	}
	dsseEnv := decoded.GetDsseEnvelope()
	if dsseEnv == nil {
		return "", time.Time{}, fmt.Errorf("bundle holds no DSSE envelope")
	}
	if dsseEnv.GetPayloadType() != githubReleasePayloadType {
		return "", time.Time{}, fmt.Errorf("DSSE payload type %q is not accepted, only %q is", dsseEnv.GetPayloadType(), githubReleasePayloadType)
	}

	b, err := bundle.NewBundle(decoded)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("validating bundle: %w", err)
	}

	vc, err := b.VerificationContent()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("reading verification content: %w", err)
	}
	leafCert := vc.Certificate()
	if leafCert == nil {
		return "", time.Time{}, fmt.Errorf("bundle is not signed with a certificate")
	}
	if len(leafCert.URIs) != 1 || leafCert.URIs[0].String() != githubReleaseSAN ||
		len(leafCert.EmailAddresses) != 0 || len(leafCert.DNSNames) != 0 || len(leafCert.IPAddresses) != 0 {
		return "", time.Time{}, fmt.Errorf("certificate SAN does not match %q exclusively", githubReleaseSAN)
	}

	verifier, err := verify.NewVerifier(
		c.trustRoot,
		verify.WithSignedTimestamps(1),
	)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("creating verifier: %w", err)
	}

	certID, err := verify.NewShortCertificateIdentity("", githubReleaseIssuerRegex, githubReleaseSAN, "")
	if err != nil {
		return "", time.Time{}, fmt.Errorf("creating certificate identity: %w", err)
	}

	sum := sha256.Sum256(artifact)
	artifactSHA256 := hex.EncodeToString(sum[:])

	result, err := verifier.Verify(
		b,
		verify.NewPolicy(
			verify.WithArtifactDigest("sha256", sum[:]),
			verify.WithCertificateIdentity(certID),
		),
	)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("verifying: %w", err)
	}

	if result.Signature == nil || result.Signature.Certificate == nil {
		return "", time.Time{}, fmt.Errorf("verification result has no certificate")
	}
	if result.Signature.Certificate.Issuer != "" {
		return "", time.Time{}, fmt.Errorf("certificate has unexpected OIDC issuer %q", result.Signature.Certificate.Issuer)
	}
	if result.Signature.Certificate.SubjectAlternativeName != githubReleaseSAN {
		return "", time.Time{}, fmt.Errorf("certificate SAN %q does not match %q", result.Signature.Certificate.SubjectAlternativeName, githubReleaseSAN)
	}

	signedAt, err := earliestVerifiedTSATime(result.VerifiedTimestamps)
	if err != nil {
		return "", time.Time{}, err
	}

	tag, err := verifyGitHubReleaseStatement(result, artifactSHA256)
	if err != nil {
		return "", time.Time{}, err
	}

	return tag, signedAt, nil
}

func earliestVerifiedTSATime(timestamps []verify.TimestampVerificationResult) (time.Time, error) {
	var earliest time.Time
	found := false
	for _, ts := range timestamps {
		if ts.Type != tsaTimestampType {
			continue
		}
		if !found || ts.Timestamp.Before(earliest) {
			earliest = ts.Timestamp
			found = true
		}
	}
	if !found {
		return time.Time{}, fmt.Errorf("bundle has no verified RFC 3161 timestamp")
	}
	if earliest.Unix() <= 0 {
		return time.Time{}, fmt.Errorf("bundle has unusable RFC 3161 timestamp")
	}
	return earliest.UTC(), nil
}

func verifyGitHubReleaseStatement(result *verify.VerificationResult, artifactSHA256 string) (string, error) {
	stmt := result.Statement
	if stmt == nil {
		return "", fmt.Errorf("bundle has no in-toto statement")
	}
	if stmt.GetType() != githubReleaseStatementType {
		return "", fmt.Errorf("unexpected statement type %q", stmt.GetType())
	}
	if stmt.GetPredicateType() != githubReleasePredicateType {
		return "", fmt.Errorf("unexpected predicate type %q", stmt.GetPredicateType())
	}
	pred := stmt.GetPredicate()
	if pred == nil {
		return "", fmt.Errorf("statement has no predicate")
	}
	fields := pred.GetFields()

	repo, err := strictStringField(fields, "repository")
	if err != nil || repo != githubReleaseRepository {
		return "", fmt.Errorf("unexpected predicate.repository %q", repo)
	}
	repoID, err := strictStringField(fields, "repositoryId")
	if err != nil || repoID != githubReleaseRepositoryID {
		return "", fmt.Errorf("unexpected predicate.repositoryId %q", repoID)
	}
	ownerID, err := strictStringField(fields, "ownerId")
	if err != nil || ownerID != githubReleaseOwnerID {
		return "", fmt.Errorf("unexpected predicate.ownerId %q", ownerID)
	}

	tag, err := strictStringField(fields, "tag")
	if err != nil || !isStrictReleaseTag(tag) {
		return "", fmt.Errorf("invalid predicate.tag %q", tag)
	}
	purl, err := strictStringField(fields, "purl")
	if err != nil {
		return "", fmt.Errorf("missing predicate.purl")
	}
	if !strings.HasPrefix(purl, githubReleasePURLPrefix) {
		return "", fmt.Errorf("unexpected predicate.purl %q", purl)
	}
	purlTag := strings.TrimPrefix(purl, githubReleasePURLPrefix)
	if purlTag != tag {
		return "", fmt.Errorf("predicate.tag %q does not match purl tag %q", tag, purlTag)
	}

	manifestSubjects := 0
	var matchedDigest string
	for _, sub := range stmt.GetSubject() {
		if sub == nil || sub.GetName() != githubReleaseSubjectName {
			continue
		}
		manifestSubjects++
		matchedDigest = sub.GetDigest()["sha256"]
	}
	if manifestSubjects != 1 {
		return "", fmt.Errorf("expected exactly 1 subject named %q, found %d", githubReleaseSubjectName, manifestSubjects)
	}
	if matchedDigest != artifactSHA256 {
		return "", fmt.Errorf("subject %q sha256 does not match artifact", githubReleaseSubjectName)
	}

	return tag, nil
}

func strictStringField(fields map[string]*structpb.Value, key string) (string, error) {
	val, ok := fields[key]
	if !ok || val == nil {
		return "", fmt.Errorf("missing %s", key)
	}
	str, ok := val.GetKind().(*structpb.Value_StringValue)
	if !ok {
		return "", fmt.Errorf("%s is not a string", key)
	}
	return str.StringValue, nil
}

func isStrictReleaseTag(tag string) bool {
	parts := strictReleaseTagPattern.FindStringSubmatch(tag)
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts[1:] {
		if _, err := strconv.ParseUint(p, 10, 64); err != nil {
			return false
		}
	}
	return true
}
