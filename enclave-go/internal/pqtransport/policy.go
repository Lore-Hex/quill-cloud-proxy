// Package pqtransport defines the versioned strict transport contract.
package pqtransport

import "crypto/tls"

// Protocol carries HTTP/1.1 framing. Its selection acknowledges enforcement
// by the gateway, not just the client's ability to negotiate a hybrid group.
const Protocol = "tr-pq-http11-v1"

func Restrict(config *tls.Config) *tls.Config {
	c := config.Clone()
	c.MinVersion = tls.VersionTLS13
	if c.MaxVersion == 0 || c.MaxVersion > tls.VersionTLS13 {
		c.MaxVersion = tls.VersionTLS13
	}
	c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	c.SessionTicketsDisabled = true
	return c
}

func Accepted(s tls.ConnectionState) bool {
	return s.HandshakeComplete && s.Version == tls.VersionTLS13 && s.CurveID == tls.X25519MLKEM768
}
