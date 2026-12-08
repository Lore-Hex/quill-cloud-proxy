// Package cstoken verifies Google Confidential Space attestation tokens: the
// RS256-signed JWTs that the launcher gives a workload.
//
// A gateway instance uses it on another instance's token before it hands that
// instance a sealing-key seed, and before it takes one. Verify accepts a token
// only when Google signed it and every claim rule holds, so "accepted" means:
// a production Confidential Space instance on Confidential Computing hardware
// in the production project, running as the workload service account, asked
// its launcher for this token with this audience and this one nonce, at most
// two hours ago. The image digest that comes back says which image that
// instance runs; whether that image may have the seed is the caller's
// question, answered from the release list.
//
// Nothing here reads the environment, bootstrap data or instance metadata.
// The limits and the claim rules are constants, not fields a caller can
// loosen. The package logs nothing, and a refusal names its rule with a fixed
// word and carries no part of the token.
package cstoken

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
	"time"
)

const (
	// maxTokenBytes is checked before any part of a token is decoded.
	maxTokenBytes = 64 << 10

	// minKeyBits is the smallest RSA modulus a signature is checked against.
	minKeyBits = 2048
	// maxKeyBits bounds the work of one check. The issuer's keys are 2048 bits.
	maxKeyBits = 8192
)

// The production values. They are the ones the workload identity provider
// already pins before the cloud key service releases the batch key (see
// tools/provision-gcp-batch-resources.sh), and a test compares them with that
// script.
const (
	productionIssuer         = "https://confidentialcomputing.googleapis.com"
	productionProjectNumber  = "44325983244"
	productionServiceAccount = "quill-workload@quill-cloud-proxy.iam.gserviceaccount.com"
)

// Claims is what a verified token asserts.
type Claims struct {
	// ImageDigest is submods.container.image_digest: "sha256:" and 64
	// lowercase hex digits.
	ImageDigest string
	// Nonce is the token's single eat_nonce value, decoded from 64 lowercase
	// hex digits. The caller compares it with the binding it computed.
	Nonce [32]byte
	// Audience is the token's audience, which is the one Verify was asked for.
	Audience string
	// IssuedAt and ExpiresAt are the iat and exp claims.
	IssuedAt, ExpiresAt time.Time
	// ProjectNumber, InstanceID, Zone and HWModel are submods.gce.project_number,
	// submods.gce.instance_id, submods.gce.zone and hwmodel. They are for
	// log lines. ProjectNumber always equals the policy's; Zone is empty when
	// the token has none.
	ProjectNumber, InstanceID, Zone, HWModel string
}

// Policy names the deployment whose tokens a Verifier accepts.
type Policy struct {
	// Issuer is the exact iss claim. It has no trailing slash.
	Issuer string
	// ProjectNumber is the exact submods.gce.project_number claim.
	ProjectNumber string
	// ServiceAccount must be one of google_service_accounts.
	ServiceAccount string
}

// ProductionPolicy returns the compiled production values. Custody code uses
// nothing else.
func ProductionPolicy() Policy {
	return Policy{
		Issuer:         productionIssuer,
		ProjectNumber:  productionProjectNumber,
		ServiceAccount: productionServiceAccount,
	}
}

// KeySource finds the issuer's signing key with the given key id. An error
// means the key cannot be had right now; Verify then refuses the token.
type KeySource interface {
	Key(ctx context.Context, kid string) (*rsa.PublicKey, error)
}

// Verifier checks tokens against one policy. It keeps no state of its own and
// may be used from several goroutines when Keys allows that.
type Verifier struct {
	// Keys supplies the issuer's public keys. Without it every token is
	// refused.
	Keys KeySource
	// Policy must have every field set, or every token is refused.
	Policy Policy
	// Now is the clock for the time rules. Nil means time.Now.
	Now func() time.Time
}

// Reasons a token is refused. Each is a fixed word, safe to log.
const (
	// ReasonMalformed: not a compact JWS of three canonical unpadded
	// base64url parts within the size limit; a header or payload that is not
	// one strict JSON object; a header without a key id or with a crit member;
	// a time claim that is not a whole number of seconds; a missing instance
	// id; or a zone that is not a string.
	ReasonMalformed = "malformed"
	// ReasonAlgorithm: the header's alg is not exactly the string RS256.
	ReasonAlgorithm = "algorithm"
	// ReasonKeyUnavailable: the key source has no key for the header's kid,
	// or could not be asked.
	ReasonKeyUnavailable = "key_unavailable"
	// ReasonKeySize: the key is smaller than 2048 or larger than 8192 bits.
	ReasonKeySize = "key_size"
	// ReasonSignature: the signature does not verify under the key.
	ReasonSignature = "signature"
	// ReasonIssuer: iss is not the policy's issuer.
	ReasonIssuer = "issuer"
	// ReasonAudience: aud is not the expected audience, alone.
	ReasonAudience = "audience"
	// ReasonExpired: exp is not in the future.
	ReasonExpired = "expired"
	// ReasonNotYetValid: iat or nbf is more than 60 seconds ahead.
	ReasonNotYetValid = "not_yet_valid"
	// ReasonTooOld: iat is more than two hours back.
	ReasonTooOld = "too_old"
	// ReasonNonce: eat_nonce is not exactly one value of 64 lowercase hex
	// digits.
	ReasonNonce = "nonce"
	// ReasonNotProduction: swname is not CONFIDENTIAL_SPACE, or the image is
	// not a STABLE Confidential Space image.
	ReasonNotProduction = "not_production"
	// ReasonDebug: dbgstat is not disabled-since-boot.
	ReasonDebug = "debug"
	// ReasonHardware: hwmodel does not name a Confidential Computing
	// technology.
	ReasonHardware = "hardware"
	// ReasonProject: the instance is not in the policy's project.
	ReasonProject = "project"
	// ReasonServiceAccount: the instance does not run as the policy's service
	// account.
	ReasonServiceAccount = "service_account"
	// ReasonDigest: submods.container.image_digest is not a well-formed
	// digest.
	ReasonDigest = "digest"
	// ReasonPolicy: the Verifier's own policy is incomplete. No token was
	// looked at.
	ReasonPolicy = "policy"
)

// Refusal is the error Verify, SelfImageDigest and SelfClaims return for a
// token they do not accept. Reason is one of the Reason constants. Neither it
// nor the error text contains anything read from the token.
type Refusal struct {
	Reason string
	cause  error
}

func (r *Refusal) Error() string { return "cstoken: token refused: " + r.Reason }

// Unwrap returns what stopped the key source, if that is why the token was
// refused: for example the caller's own context error.
func (r *Refusal) Unwrap() error { return r.cause }

func refuse(reason string) error { return &Refusal{Reason: reason} }

// Verify checks token and returns what it asserts. audience is the audience
// the token must have been minted for.
//
// The order is fixed. The size and the three-part shape come first, then the
// header, then the signature under the issuer's key for the header's kid. The
// payload is not decoded, let alone read, until that signature has verified.
// Then every claim rule must hold; see readClaims for the list. A token that
// breaks several rules is refused for the first one in that order.
func (v *Verifier) Verify(ctx context.Context, token []byte, audience string) (Claims, error) {
	if v == nil || v.Keys == nil {
		return Claims{}, refuse(ReasonKeyUnavailable)
	}
	if v.Policy.Issuer == "" || v.Policy.ProjectNumber == "" || v.Policy.ServiceAccount == "" {
		return Claims{}, refuse(ReasonPolicy)
	}
	if audience == "" {
		return Claims{}, refuse(ReasonAudience)
	}
	parts, ok := splitToken(token)
	if !ok {
		return Claims{}, refuse(ReasonMalformed)
	}
	kid, reason := readHeader(parts.header)
	if reason != "" {
		return Claims{}, refuse(reason)
	}
	signature, err := decodeSegment(parts.signature)
	if err != nil {
		return Claims{}, refuse(ReasonMalformed)
	}
	key, err := v.Keys.Key(ctx, kid)
	if err != nil || key == nil {
		return Claims{}, &Refusal{Reason: ReasonKeyUnavailable, cause: err}
	}
	if !acceptableModulus(key.N) {
		return Claims{}, refuse(ReasonKeySize)
	}
	digest := sha256.Sum256(parts.signed)
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return Claims{}, refuse(ReasonSignature)
	}

	// Google signed these exact bytes. Only now is the payload decoded.
	payload, err := decodeSegment(parts.payload)
	if err != nil {
		return Claims{}, refuse(ReasonMalformed)
	}
	claims, err := decodeObject(payload)
	if err != nil {
		return Claims{}, refuse(ReasonMalformed)
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	verified, reason := readClaims(claims, v.Policy, audience, now())
	if reason != "" {
		return Claims{}, refuse(reason)
	}
	return verified, nil
}

// SelfImageDigest reads submods.container.image_digest from a token WITHOUT
// checking its signature or any other claim. It is only for the token an
// instance has just received from its own launcher, which is how the instance
// learns its own image digest. Never call it on a token that came from
// anywhere else: use Verify.
func SelfImageDigest(token []byte) (string, error) {
	claims, err := selfPayload(token)
	if err != nil {
		return "", err
	}
	digest := imageDigest(claims)
	if digest == "" {
		return "", refuse(ReasonDigest)
	}
	return digest, nil
}

// SelfClaims reads three claims from a token WITHOUT checking its signature
// or any other claim: submods.container.image_digest, submods.gce.zone and
// submods.gce.instance_id. Like SelfImageDigest it is only for the token an
// instance has just received from its own launcher, which is how the instance
// learns which image it runs and which virtual machine it is. Never call it
// on a token that came from anywhere else: use Verify.
//
// The token's size and three-part shape are checked and its payload is parsed
// as strictly as Verify parses one; the header and the signature part are not
// looked at. The three claims are read at the same paths under the same rules:
// a well-formed digest, an instance id that is a non-empty string, and a zone
// that is a non-empty string when the token has one. A token without a zone
// gives "".
func SelfClaims(token []byte) (digest, zone, instanceID string, err error) {
	claims, err := selfPayload(token)
	if err != nil {
		return "", "", "", err
	}
	digest = imageDigest(claims)
	if digest == "" {
		return "", "", "", refuse(ReasonDigest)
	}
	instanceID, zone, ok := instanceAndZone(claims)
	if !ok {
		return "", "", "", refuse(ReasonMalformed)
	}
	return digest, zone, instanceID, nil
}

// selfPayload returns the claims of a token whose signature nobody checks,
// parsed under the rules Verify has for a payload: the size limit, exactly
// two dots, canonical base64url and one strict JSON object.
func selfPayload(token []byte) (map[string]any, error) {
	parts, ok := splitToken(token)
	if !ok {
		return nil, refuse(ReasonMalformed)
	}
	payload, err := decodeSegment(parts.payload)
	if err != nil {
		return nil, refuse(ReasonMalformed)
	}
	claims, err := decodeObject(payload)
	if err != nil {
		return nil, refuse(ReasonMalformed)
	}
	return claims, nil
}

// acceptableModulus reports whether an RSA modulus is within the size bounds.
func acceptableModulus(n *big.Int) bool {
	return n != nil && n.BitLen() >= minKeyBits && n.BitLen() <= maxKeyBits
}
