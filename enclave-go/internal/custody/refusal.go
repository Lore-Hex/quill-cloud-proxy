package custody

import "errors"

// Reasons of a Refusal. They are stable strings, so a caller can count and
// log refusals (custody.handoff_refused, custody.list_refused,
// custody.capacity) without reading error text.
const (
	// ReasonTooLarge: a message or a list is over its size limit.
	ReasonTooLarge = "too_large"
	// ReasonMalformed: a message or a list does not parse strictly.
	ReasonMalformed = "malformed"

	// ReasonOwnRequest: the request is this instance's own.
	ReasonOwnRequest = "own_request"
	// ReasonReplayed: this holder has already answered the request id, or
	// is answering it now.
	ReasonReplayed = "replayed"
	// ReasonBusy: the holder remembers as many answered requests as it may.
	ReasonBusy = "busy"
	// ReasonStale: a request's created_at is not within ten minutes of the
	// holder's clock, or a response names a request published more than ten
	// minutes ago.
	ReasonStale = "stale"
	// ReasonTokenInvalid: the peer's attestation token does not verify for
	// the peer audience.
	ReasonTokenInvalid = "token_invalid"
	// ReasonBindingMismatch: the token's nonce is not the binding of the
	// card it came in.
	ReasonBindingMismatch = "binding_mismatch"
	// ReasonSignatureInvalid: a message's signature does not verify under
	// the card's identity key, or a custody list's signature does not
	// verify.
	ReasonSignatureInvalid = "signature_invalid"
	// ReasonNoAcceptedList: this instance has accepted no custody list.
	ReasonNoAcceptedList = "no_accepted_list"
	// ReasonListExpired: the custody list has passed expires_at. An expired
	// accepted list authorizes nothing.
	ReasonListExpired = "list_expired"
	// ReasonDigestNotListed: the peer's image digest is not in this
	// instance's accepted custody list.
	ReasonDigestNotListed = "digest_not_listed"
	// ReasonRuleUnknown: every epoch that could go out is bound to a rule
	// this build does not implement.
	ReasonRuleUnknown = "rule_unknown"
	// ReasonRuleDenied: the rule of every epoch that could go out denies
	// this recipient.
	ReasonRuleDenied = "rule_denied"
	// ReasonSealFailed: the bundle could not be sealed to the requester's
	// hand-off key.
	ReasonSealFailed = "seal_failed"
	// ReasonNotOurs: a response names a request this instance did not
	// publish.
	ReasonNotOurs = "not_ours"
	// ReasonOpenFailed: a response's ciphertext does not open under this
	// instance's hand-off key with the expected info.
	ReasonOpenFailed = "open_failed"
	// ReasonBundleMalformed: a response's plaintext does not parse strictly
	// or holds an ill-formed epoch.
	ReasonBundleMalformed = "bundle_malformed"
	// ReasonListUnverified: the custody list inside a bundle does not
	// verify or does not parse.
	ReasonListUnverified = "list_unverified"
	// ReasonListNotAdopted: the custody list inside a bundle is newer than
	// this instance's and could not be accepted.
	ReasonListNotAdopted = "list_not_adopted"

	// ReasonIssuedAheadOfLog: a custody list's issued_at is more than five
	// minutes ahead of the log's integrated time of its own signature.
	ReasonIssuedAheadOfLog = "issued_ahead_of_log"
	// ReasonListNotYetValid: a custody list's issued_at is more than five
	// minutes ahead of this instance's clock.
	ReasonListNotYetValid = "list_not_yet_valid"
	// ReasonSelfNotListed: the custody list does not name this instance's
	// own image digest. The first list an instance accepts must, and so must
	// its accepted list at the moment it makes an epoch.
	ReasonSelfNotListed = "self_not_listed"
	// ReasonListTransitional: the accepted custody list names an image
	// besides this instance's own, which is the state of the list while a
	// release replaces instances; no epoch is made under it.
	ReasonListTransitional = "list_transitional"
	// ReasonListStale: a custody list's issued_at is below the accepted
	// list's.
	ReasonListStale = "list_stale"
	// ReasonListConflict: a custody list has the accepted list's issued_at
	// and different bytes.
	ReasonListConflict = "list_conflict"

	// ReasonCapacity: the keyring holds as many epochs as it may. A held
	// epoch is never dropped to make room.
	ReasonCapacity = "capacity"
	// ReasonDraining: the instance is in the drain state and makes no epoch.
	ReasonDraining = "draining"
	// ReasonEpochConflict: an incoming epoch has the id of a held epoch and
	// a different seed or record. The held epoch stays.
	ReasonEpochConflict = "epoch_conflict"
	// ReasonEpochExpired: an incoming epoch is at or past open_not_after.
	ReasonEpochExpired = "epoch_expired"
	// ReasonEpochNotYetValid: an incoming epoch's created_at is more than
	// five minutes ahead of this instance's clock.
	ReasonEpochNotYetValid = "epoch_not_yet_valid"
	// ReasonEpochUnusable: no key could be derived from an incoming epoch.
	ReasonEpochUnusable = "epoch_unusable"

	// ReasonBootHold: the instance is under boot hold and makes no epoch.
	ReasonBootHold = "boot_hold"
	// ReasonBootHoldContextMismatch: a boot-hold permit or context refresh
	// does not match or advance the trusted release context.
	ReasonBootHoldContextMismatch = "boot_hold_context_mismatch"
	// ReasonBootHoldIdentityMismatch: a boot-hold permit does not match this
	// instance's verified identity claims or pinned boot id.
	ReasonBootHoldIdentityMismatch = "boot_hold_identity_mismatch"
	// ReasonBootHoldChallengeInvalid: no fresh matching local challenge is
	// pending for the boot-hold permit.
	ReasonBootHoldChallengeInvalid = "boot_hold_challenge_invalid"
	// ReasonBootHoldNotYetValid: a boot-hold permit's not_before is in the
	// future relative to this instance's clock.
	ReasonBootHoldNotYetValid = "boot_hold_not_yet_valid"
	// ReasonBootHoldExpired: a boot-hold permit has reached or passed
	// expires_at.
	ReasonBootHoldExpired = "boot_hold_expired"
	// ReasonBootHoldMissingEpoch: at least one required epoch named in a
	// boot-hold permit is not currently live and held by the keyring.
	ReasonBootHoldMissingEpoch = "boot_hold_missing_epoch"
	// ReasonBootHoldEpochMismatch: a boot-hold permit omits one or more live
	// epochs currently held by the keyring at apply time.
	ReasonBootHoldEpochMismatch = "boot_hold_epoch_mismatch"
	// ReasonBootHoldWindow: a boot-hold permit's validity window lies outside
	// its challenge window.
	ReasonBootHoldWindow = "boot_hold_window"
	// ReasonBootHoldRevoked: boot hold was explicitly revoked for the current
	// trusted generation and requires a strictly higher trusted generation.
	ReasonBootHoldRevoked = "boot_hold_revoked"
)

// ErrNothingNew is returned by Answer when every check passed and this
// holder has no unexpired epoch that the requester does not already list in
// have. The holder then writes nothing. It is not a refusal.
var ErrNothingNew = errors.New("custody: nothing to hand over that the requester does not hold")

// Refusal is the error returned when a hand-off message, a custody list or
// an epoch is refused. Its text is fixed for each reason: it never holds
// anything read from a message. The text of an error from a token verifier
// or a list verifier is never part of it either; that error stays reachable
// through Unwrap only.
type Refusal struct {
	// Reason is one of the Reason constants.
	Reason string

	cause error
	// own marks a cause made by this package, whose text is fixed and may
	// be shown.
	own bool
}

// Error returns "custody: refused: <reason>", followed by the cause when the
// cause is one of this package's own fixed-text errors.
func (r *Refusal) Error() string {
	if r.own && r.cause != nil {
		return "custody: refused: " + r.Reason + ": " + r.cause.Error()
	}
	return "custody: refused: " + r.Reason
}

// Unwrap returns the error behind the refusal, if any.
func (r *Refusal) Unwrap() error { return r.cause }

// RefusalReason returns the reason of the Refusal in err's chain, or "" if
// err is not a refusal.
func RefusalReason(err error) string {
	var refusal *Refusal
	if errors.As(err, &refusal) {
		return refusal.Reason
	}
	return ""
}

// refuse makes a refusal with no cause.
func refuse(reason string) error {
	return &Refusal{Reason: reason}
}

// refuseOwn makes a refusal whose cause is one of this package's own errors.
func refuseOwn(reason string, cause error) error {
	return &Refusal{Reason: reason, cause: cause, own: true}
}

// refuseForeign makes a refusal whose cause came from a verifier. Its text
// is kept out of the refusal's own text.
func refuseForeign(reason string, cause error) error {
	return &Refusal{Reason: reason, cause: cause}
}
