package cstoken

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"
)

const (
	// maxClockAhead is how far ahead of the clock iat and nbf may be.
	maxClockAhead = 60 * time.Second
	// maxTokenAge is how far behind the clock iat may be.
	maxTokenAge = 2 * time.Hour
)

// What a production Confidential Space token says about its platform. These
// are the literals of the workload identity provider's condition.
const (
	confidentialSpaceName = "CONFIDENTIAL_SPACE"
	debugDisabled         = "disabled-since-boot"
	stableImage           = "STABLE"
)

// isConfidentialHardware reports whether model names a Confidential Computing
// technology. Google documents one more value, GCP_SHIELDED_VM, for a VM whose
// memory is not encrypted; it is left out on purpose. A token captured from
// the fleet carries GCP_INTEL_TDX; the other two are the names Google's
// reference of token claims gives AMD SEV and AMD SEV-ES.
//
// The list is compiled into every instance that holds the key, and a holder
// refuses a peer whose hardware model it does not list. A change to another
// hardware family therefore takes two releases: the one that accepts the new
// value must be running everywhere before the first instance of that family
// starts. Otherwise no holder hands that instance the key.
func isConfidentialHardware(model string) bool {
	switch model {
	case "GCP_AMD_SEV", "GCP_AMD_SEV_ES", "GCP_INTEL_TDX":
		return true
	default:
		return false
	}
}

// readClaims applies every claim rule to the payload of a token whose
// signature has already verified, in this order, and returns the reason of
// the first rule that does not hold:
//
//	iss        is exactly the policy's issuer
//	aud        is exactly the expected audience: a string, or a list of that
//	           one string
//	exp        is in the future; iat, and nbf if present, are at most 60
//	           seconds ahead; iat is at most two hours back
//	eat_nonce  is one string, or a list of one string, of 64 lowercase hex
//	           digits
//	swname     is CONFIDENTIAL_SPACE
//	dbgstat    is disabled-since-boot
//	submods.confidential_space.support_attributes
//	           contains STABLE
//	hwmodel    names a Confidential Computing technology
//	submods.gce.project_number
//	           is the policy's project number, as a string
//	google_service_accounts
//	           contains the policy's service account
//	submods.container.image_digest
//	           is "sha256:" and 64 lowercase hex digits
//	submods.gce.instance_id
//	           is a non-empty string
//	submods.gce.zone
//	           if present, is a non-empty string
//
// Every claim is read at exactly the path written here. No rule is satisfied
// by a member of the same name anywhere else in the payload. A claim that is
// absent or has another JSON type breaks its rule like a wrong value does:
// the helpers below read it as empty, and no rule accepts an empty value
// (Verify has already refused an empty audience and an incomplete policy).
func readClaims(claims map[string]any, policy Policy, audience string, now time.Time) (Claims, string) {
	if text(claims, "iss") != policy.Issuer {
		return Claims{}, ReasonIssuer
	}
	if oneString(claims["aud"]) != audience {
		return Claims{}, ReasonAudience
	}

	expires, ok := unixSeconds(claims["exp"])
	if !ok {
		return Claims{}, ReasonMalformed
	}
	issued, ok := unixSeconds(claims["iat"])
	if !ok {
		return Claims{}, ReasonMalformed
	}
	notBefore, hasNotBefore := claims["nbf"]
	var validFrom time.Time
	if hasNotBefore {
		if validFrom, ok = unixSeconds(notBefore); !ok {
			return Claims{}, ReasonMalformed
		}
	}
	if !expires.After(now) {
		return Claims{}, ReasonExpired
	}
	if issued.After(now.Add(maxClockAhead)) {
		return Claims{}, ReasonNotYetValid
	}
	if hasNotBefore && validFrom.After(now.Add(maxClockAhead)) {
		return Claims{}, ReasonNotYetValid
	}
	if issued.Before(now.Add(-maxTokenAge)) {
		return Claims{}, ReasonTooOld
	}

	var nonce [32]byte
	nonceText := oneString(claims["eat_nonce"])
	if len(nonceText) != 2*len(nonce) || !lowerHex(nonceText) {
		return Claims{}, ReasonNonce
	}
	if _, err := hex.Decode(nonce[:], []byte(nonceText)); err != nil {
		return Claims{}, ReasonNonce // not reached: the text is 64 hex digits
	}

	if text(claims, "swname") != confidentialSpaceName {
		return Claims{}, ReasonNotProduction
	}
	if text(claims, "dbgstat") != debugDisabled {
		return Claims{}, ReasonDebug
	}
	submods, _ := claims["submods"].(map[string]any)
	space, _ := submods["confidential_space"].(map[string]any)
	if !slices.Contains(stringList(space["support_attributes"]), stableImage) {
		return Claims{}, ReasonNotProduction
	}
	hardware := text(claims, "hwmodel")
	if !isConfidentialHardware(hardware) {
		return Claims{}, ReasonHardware
	}

	gce, _ := submods["gce"].(map[string]any)
	project := text(gce, "project_number")
	if project != policy.ProjectNumber {
		return Claims{}, ReasonProject
	}
	if !slices.Contains(stringList(claims["google_service_accounts"]), policy.ServiceAccount) {
		return Claims{}, ReasonServiceAccount
	}
	digest := imageDigest(claims)
	if digest == "" {
		return Claims{}, ReasonDigest
	}

	instance, zone, ok := instanceAndZone(claims)
	if !ok {
		return Claims{}, ReasonMalformed
	}

	return Claims{
		ImageDigest:   digest,
		Nonce:         nonce,
		Audience:      audience,
		IssuedAt:      issued,
		ExpiresAt:     expires,
		ProjectNumber: project,
		InstanceID:    instance,
		Zone:          zone,
		HWModel:       hardware,
	}, ""
}

// imageDigest returns submods.container.image_digest when it is "sha256:"
// followed by 64 lowercase hex digits, and "" otherwise. It looks nowhere
// else: not at a top-level image_digest, and not at any other member of that
// name.
func imageDigest(claims map[string]any) string {
	const prefix = "sha256:"
	submods, _ := claims["submods"].(map[string]any)
	container, _ := submods["container"].(map[string]any)
	digest := text(container, "image_digest")
	if len(digest) != len(prefix)+64 || digest[:len(prefix)] != prefix || !lowerHex(digest[len(prefix):]) {
		return ""
	}
	return digest
}

// instanceAndZone returns submods.gce.instance_id and submods.gce.zone. The
// instance id must be a non-empty string: the provider's attribute mapping
// builds its subject from it, so a token without one is refused there too.
// The zone is passed on when the token has one, and must then be a non-empty
// string as well; a token without a zone gives "".
func instanceAndZone(claims map[string]any) (instance, zone string, ok bool) {
	submods, _ := claims["submods"].(map[string]any)
	gce, _ := submods["gce"].(map[string]any)
	instance = text(gce, "instance_id")
	if instance == "" {
		return "", "", false
	}
	zone = text(gce, "zone")
	if _, present := gce["zone"]; present && zone == "" {
		return "", "", false
	}
	return instance, zone, true
}

// text returns the member of object with this exact name when it is a JSON
// string, and "" when it is absent or anything else.
func text(object map[string]any, name string) string {
	value, _ := object[name].(string)
	return value
}

// oneString returns the value of a claim that must be a single string: a
// JSON string, or a list holding exactly one JSON string. For anything else,
// a list of two included, it returns "".
func oneString(value any) string {
	if list, isList := value.([]any); isList {
		if len(list) != 1 {
			return ""
		}
		value = list[0]
	}
	single, _ := value.(string)
	return single
}

// stringList returns the value of a claim that must be a list of strings. A
// list with any other kind of element is not one: the result is then empty,
// like for a value that is no list at all.
func stringList(value any) []string {
	list, _ := value.([]any)
	texts := make([]string, 0, len(list))
	for _, element := range list {
		single, isString := element.(string)
		if !isString {
			return nil
		}
		texts = append(texts, single)
	}
	return texts
}

// unixSeconds reads a time claim: a JSON number written as one to twelve
// decimal digits and nothing else. A fraction, an exponent, a sign or a
// string is refused, not rounded.
func unixSeconds(value any) (time.Time, bool) {
	number, _ := value.(json.Number) // empty for anything but a JSON number
	if len(number) == 0 || len(number) > 12 {
		return time.Time{}, false
	}
	var seconds int64
	for i := 0; i < len(number); i++ {
		digit := number[i]
		if digit < '0' || digit > '9' {
			return time.Time{}, false
		}
		seconds = seconds*10 + int64(digit-'0')
	}
	return time.Unix(seconds, 0).UTC(), true
}

// lowerHex reports whether digits consists only of the characters 0-9 and
// a-f.
func lowerHex(digits string) bool {
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
