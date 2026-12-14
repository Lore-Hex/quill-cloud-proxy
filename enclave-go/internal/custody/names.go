package custody

// Labels of the canonical structures (design, Appendix A). Each is used for
// exactly one purpose.
const (
	// labelEpoch: the epoch record, hashed into the HKDF salt.
	labelEpoch = "trustedrouter-sealed-v1/epoch"
	// labelKeyID: the key id of a public key.
	labelKeyID = "trustedrouter-sealed-v1/key-id"
	// labelPeerCard: the binding of an instance's hand-off keys.
	labelPeerCard = "trustedrouter-sealed-v1/peer-card"
	// labelHandoffRequest: the request hash, which the requester signs.
	labelHandoffRequest = "trustedrouter-sealed-v1/handoff-request"
	// labelHandoffResponse: the HPKE info of a response.
	labelHandoffResponse = "trustedrouter-sealed-v1/handoff-response"
	// labelHandoffResponseSig: the bytes a responder signs.
	labelHandoffResponseSig = "trustedrouter-sealed-v1/handoff-response-sig"
	// labelDocument: the binding of the published document.
	labelDocument = "trustedrouter-sealed-v1/sealing-key-document"
	// labelPossession: the message an epoch's possession key signs.
	labelPossession = "trustedrouter-sealed-v1/possession"
	// labelPossessionAnswer: the bytes of a possession answer that the
	// identity key signs.
	labelPossessionAnswer = "trustedrouter-sealed-v1/possession-answer"
	// labelShadowFacts: the bytes of a shadow fact snapshot that the
	// identity key signs (Appendix B).
	labelShadowFacts = "trustedrouter-sealed-v1/shadow-facts"
	// labelBootHoldPermit: the bytes of a boot-hold clearance permit signed
	// by the pinned independent Ed25519 authority.
	labelBootHoldPermit = "trustedrouter-sealed-v1/boot-hold-permit"
	// labelBootHoldChallenge: the canonical input hashed to derive a locally
	// generated single-use boot-hold challenge nonce.
	labelBootHoldChallenge = "trustedrouter-sealed-v1/boot-hold-challenge"
)

// HKDF info labels, one for each key derived from an epoch.
const (
	// deriveX25519: the X25519 key pair.
	deriveX25519 = "trustedrouter-sealed-v1/epoch/hpke-x25519"
	// deriveXWing: the X-Wing key pair.
	deriveXWing = "trustedrouter-sealed-v1/epoch/hpke-xwing"
	// deriveDEKWrap: the AES-256-GCM key that wraps batch data keys.
	deriveDEKWrap = "trustedrouter-sealed-v1/epoch/dek-wrap"
	// deriveResultSign: the Ed25519 result-signing key.
	deriveResultSign = "trustedrouter-sealed-v1/epoch/result-sign"
	// deriveRecordMAC: the HMAC-SHA-256 job record key.
	deriveRecordMAC = "trustedrouter-sealed-v1/epoch/record-mac"
	// derivePossession: the Ed25519 possession key.
	derivePossession = "trustedrouter-sealed-v1/epoch/possession"
)

// Names that appear in records, documents and attestation tokens.
const (
	// RuleReleaseListV1 is the recipient rule under which a seed goes only
	// to an image digest named in the holder's accepted custody list.
	RuleReleaseListV1 = "release-list-v1"

	// SuiteX25519 names HPKE with DHKEM(X25519), HKDF-SHA-256 and AES-256-GCM.
	SuiteX25519 = "x25519-hkdf-sha256-aes-256-gcm"
	// SuiteXWing names HPKE with X-Wing, HKDF-SHA-256 and AES-256-GCM.
	SuiteXWing = "xwing-hkdf-sha256-aes-256-gcm"

	// AudienceSealingKey is the audience of the token that attests the
	// published sealing-key document.
	AudienceSealingKey = "trustedrouter-sealing-key-v1" // gitleaks:allow -- a public audience name, not a credential.
	// AudiencePeer is the audience of the token in a peer card.
	AudiencePeer = "trustedrouter-custody-peer-v1"

	// AttestationKind names the token format in the sealing-key envelope.
	AttestationKind = "gcp-cs-jwt"

	// signatureAlgorithm names an epoch's Ed25519 keys in the document.
	signatureAlgorithm = "Ed25519"

	// custodyListSchema and custodyListPlane are the only schema and plane
	// of a custody list this build reads.
	custodyListSchema = "tr.custody-accepted/1"
	custodyListPlane  = "gcp"
)
