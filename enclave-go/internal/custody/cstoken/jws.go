package cstoken

import (
	"bytes"
	"encoding/base64"
	"errors"
)

// segmentEncoding is unpadded base64url that also refuses trailing bits which
// stand for nothing, so that every byte string has exactly one spelling.
var segmentEncoding = base64.RawURLEncoding.Strict()

var errSegment = errors.New("cstoken: not canonical unpadded base64url")

// tokenParts are the three parts of a compact JWS, still encoded, and the
// bytes the signature covers.
type tokenParts struct {
	header, payload, signature []byte
	signed                     []byte // header, the dot, payload
}

// splitToken applies the size limit and cuts a token at its two dots. A
// compact JWS has exactly two: fewer or more is not one. It decodes nothing.
func splitToken(token []byte) (tokenParts, bool) {
	if len(token) > maxTokenBytes {
		return tokenParts{}, false
	}
	if bytes.Count(token, []byte{'.'}) != 2 {
		return tokenParts{}, false
	}
	first, second := bytes.IndexByte(token, '.'), bytes.LastIndexByte(token, '.')
	return tokenParts{
		header:    token[:first],
		payload:   token[first+1 : second],
		signature: token[second+1:],
		signed:    token[:second],
	}, true
}

// decodeSegment decodes one part of a compact JWS, or one base64url member of
// a JWK, in its single canonical spelling.
//
// The alphabet is checked here and not left to the decoder: encoding/base64
// skips CR and LF wherever they appear, and a part that the signature does
// not cover must not have two spellings that verify alike.
func decodeSegment(segment []byte) ([]byte, error) {
	for _, c := range segment {
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if !isLetter && !isDigit && c != '-' && c != '_' {
			return nil, errSegment
		}
	}
	decoded := make([]byte, segmentEncoding.DecodedLen(len(segment)))
	n, err := segmentEncoding.Decode(decoded, segment)
	if err != nil {
		return nil, errSegment
	}
	return decoded[:n], nil
}

// readHeader decodes the JOSE header and returns its key id, or the reason
// the header is refused.
//
// Four members are read. alg must be exactly the string RS256: "none", the
// HMAC algorithms, the other RSA ones and a header without alg are all
// refused here, before any key is looked up. kid must be a non-empty string.
// typ, if present, must be the string JWT. crit, present in any form, is
// refused: it names extensions a verifier must understand, and this one
// implements none.
//
// Every other member is ignored and never used. In particular the key that
// checks the signature always comes from the issuer's key set, by kid: a
// header that carries a key or points at one (jwk, jku, x5u, x5c) gains
// nothing by it. Ignoring what is not understood, and not refusing it, is
// deliberate. If the issuer ever added a header member, a verifier that
// refused it would refuse every token, those of the release that fixes it
// included.
func readHeader(segment []byte) (kid string, reason string) {
	raw, err := decodeSegment(segment)
	if err != nil {
		return "", ReasonMalformed
	}
	header, err := decodeObject(raw)
	if err != nil {
		return "", ReasonMalformed
	}
	if text(header, "alg") != "RS256" {
		return "", ReasonAlgorithm
	}
	kid = text(header, "kid")
	if kid == "" {
		return "", ReasonMalformed
	}
	if _, present := header["typ"]; present && text(header, "typ") != "JWT" {
		return "", ReasonMalformed
	}
	if _, present := header["crit"]; present {
		return "", ReasonMalformed
	}
	return kid, ""
}
