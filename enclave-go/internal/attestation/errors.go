package attestation

import "errors"

// ErrIssuerUnavailable is temporary issuance failure, never valid evidence.
var ErrIssuerUnavailable = errors.New("attestation issuer unavailable")

// ErrBoundTokenBusy means another MintBoundToken call is already waiting for
// the launcher or minting. At most one runs at a time, so the caller mints
// its tokens one after another and tries again later.
var ErrBoundTokenBusy = errors.New("attestation: a bound token is already being minted")

// ErrRawEvidenceUnsupported means this instance cannot produce the requested
// raw hardware evidence at all (the platform service does not offer it), as
// opposed to being busy. It is never a reason to answer with another format.
var ErrRawEvidenceUnsupported = errors.New("attestation: raw hardware evidence unsupported on this instance")
