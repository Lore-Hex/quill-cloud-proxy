package enclavetls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

// leafCurve is the curve of every TLS leaf key this package generates: the
// DNS-01 issuer (serving renewer and pre-issue) and the self-signed fallback.
//
// P-384 matches the Let's Encrypt ECDSA hierarchy (YE1/YE2, Root YE, ISRG
// Root X2 are all P-384), so the leaf is no longer the weakest link, and it is
// what LE recommends ACME clients request by default
// (https://letsencrypt.org/2026/12/03/crypto-algorithms). The CA issues
// whatever curve the CSR carries; nothing is negotiated with it.
//
// Two limits that this constant does NOT cover:
//
//   - autocert generates its own P-256 key when it issues for a name absent
//     from the cache (TLS-ALPN-01 bootstrap). It has no option to change that.
//   - autocert renewals reuse the key already in the cache, so an existing
//     P-256 entry stays P-256 until the DNS-01 renewer replaces it with a
//     freshly generated key from here.
//
// ACME account keys are unrelated to the served certificate and stay P-256.
func leafCurve() elliptic.Curve { return elliptic.P384() }

func newLeafKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(leafCurve(), rand.Reader)
}
