package enclavetls

import (
	"crypto/tls"
	"net"
	"slices"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/apihosts"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
	"golang.org/x/crypto/acme"
)

// tls12Suites are the only TLS 1.2 suites we accept: ephemeral ECDH (forward
// secrecy) with an AEAD cipher. No static RSA, CBC, or RC4. The list does not
// affect TLS 1.3, whose suites Go does not let us configure.
var tls12Suites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
}

// extendedMasterSecret is RFC 7627, which ties the TLS 1.2 master secret to the
// handshake transcript as 1.3 always does.
const extendedMasterSecret = 0x0017

// TLS 1.2 exists for clients that cannot speak 1.3, chiefly programs on macOS
// whose HTTP library uses Apple's older Secure Transport. A client that offers
// 1.3 never reaches this path, so its settings are exactly what they were.
//
// Such a connection cannot be attested: SelectedExporter refuses below 1.3, so
// /attestation answers 503. Hosts whose name promises more stay on 1.3, here by
// SNI and again in serveOneRequest by the HTTP Host header.

func offersTLS13(hello *tls.ClientHelloInfo) bool {
	return slices.Contains(hello.SupportedVersions, uint16(tls.VersionTLS13))
}

// IsTLS12 reports whether conn negotiated the TLS 1.2 exception. Wrappers must
// preserve this accessor, as they do SelectedServerName.
func IsTLS12(conn net.Conn) bool {
	if reader, ok := conn.(interface{ IsTLS12() bool }); ok {
		return reader.IsTLS12()
	}
	reader, ok := conn.(tlsConnectionStateReader)
	return ok && reader.ConnectionState().Version == tls.VersionTLS12
}

// asciiName reports whether an SNI value is plain ASCII, as RFC 6066 requires.
// Go accepts any UTF-8 there and autocert then maps it with IDNA, so
// "api.confidential.trustedrouter\u3002com" would pass our own name checks and
// still be served the confidential host's certificate.
func asciiName(name string) bool {
	return !strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' })
}

// allowsTLS12 decides from the ClientHello alone, before any certificate
// lookup, so an unsuitable old client cannot cause cache or ACME work. With
// P-256, an ECDSA suite and an ECDSA signature scheme all present, autocert
// looks up the ECDSA leaf and never falls back to ordering an RSA one.
func allowsTLS12(hello *tls.ClientHelloInfo) bool {
	return slices.Contains(hello.SupportedVersions, uint16(tls.VersionTLS12)) &&
		hello.ServerName != "" && asciiName(hello.ServerName) &&
		!apihosts.Confidential(hello.ServerName) && !apihosts.Trusted(hello.ServerName) &&
		(len(hello.SupportedProtos) == 0 || slices.Contains(hello.SupportedProtos, "http/1.1")) &&
		!slices.Contains(hello.SupportedProtos, acme.ALPNProto) &&
		!slices.Contains(hello.SupportedProtos, pqtransport.Protocol) &&
		slices.Contains(hello.Extensions, extendedMasterSecret) &&
		slices.Contains(hello.SupportedCurves, tls.CurveP256) &&
		slices.ContainsFunc(hello.CipherSuites, func(suite uint16) bool {
			return slices.Contains(tls12Suites, suite)
		}) &&
		slices.ContainsFunc(hello.SignatureSchemes, func(scheme tls.SignatureScheme) bool {
			// SHA-2 only: offersECDSAScheme also counts ECDSA with SHA-1.
			return scheme == tls.ECDSAWithP256AndSHA256 || scheme == tls.ECDSAWithP384AndSHA384 ||
				scheme == tls.ECDSAWithP521AndSHA512
		})
}

// tls12Config relaxes one connection's config. MaxVersion must stay above 1.2:
// that is what makes Go put the RFC 8446 downgrade marker in the ServerHello,
// which a 1.3 client checks if someone strips 1.3 from its hello in transit.
//
// Tickets are off because a 1.2 ticket holds the session's master secret under
// a key that lives as long as the leaf, which would undo forward secrecy.
func tls12Config(base *tls.Config) *tls.Config {
	config := base.Clone()
	config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS13
	config.CipherSuites = slices.Clone(tls12Suites)
	config.NextProtos = []string{"http/1.1"}
	config.SessionTicketsDisabled = true
	return config
}
