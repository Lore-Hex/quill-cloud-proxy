package attestation

import "errors"

// ErrIssuerUnavailable is temporary issuance failure, never valid evidence.
var ErrIssuerUnavailable = errors.New("attestation issuer unavailable")

// ErrBoundTokenBusy means another MintBoundToken call is already waiting for
// the launcher or minting. At most one runs at a time, so the caller mints
// its tokens one after another and tries again later.
var ErrBoundTokenBusy = errors.New("attestation: a bound token is already being minted")
