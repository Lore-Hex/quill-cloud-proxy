package types

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Gemini 3 signs the first function call of a response, and answers 400 to a
// later request whose history lacks a signature. OpenAI and Anthropic clients
// have no field that is sure to come back, so the signature travels inside the
// tool call ID, after a marker naming the Google host that issued it: Vertex and
// AI Studio do not promise to accept each other's. ":" is not a base64
// character, so neither marker can occur in a signature. Clients' histories
// contain these markers, so they must not change.
const (
	VertexSignatureMarker   = "::gts::"
	AIStudioSignatureMarker = "::gas::"
)

// PlainToolID replaces an ID that carries a signature with a short one, for
// models that cannot read it. Other IDs stay as they are. A hash of the whole ID
// keeps a call and its result paired, and two turns apart even though Vertex
// calls are numbered from 1 in every response.
func PlainToolID(id string) string {
	if !strings.Contains(id, VertexSignatureMarker) && !strings.Contains(id, AIStudioSignatureMarker) {
		return id
	}
	return "call_" + ShortToolHash(id, 12)
}

func ShortToolHash(value string, size int) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:size])
}
