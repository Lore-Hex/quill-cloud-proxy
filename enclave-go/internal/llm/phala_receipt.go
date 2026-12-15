//go:build llm_multi && cloud_gcp && !cloud_aws && !cloud_azure

package llm

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"time"
)

const (
	phalaRevision = "/hub/models--Qwen--Qwen3-Embedding-8B/snapshots/1d8ad4ca9b3dd8059ad90a75d4983776a23d44af"
	// Public SPKI fingerprint from the signed gateway-stable-2026-12-07 measurements.
	phalaFrontSPKISHA256 = "506c4c558fb9e1c9555c773777838196f04ccdaab012709306eddeee85e17775"
)

var phalaReceiptID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,180}$`)

type phalaProof struct {
	Session   string `json:"session_id"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Digest    string `json:"digest"`
	NotAfter  int64  `json:"not_after"`
	SPKI      string `json:"spki"`
}

func phalaHash(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

// ACI receipt v1 uses only ASCII field names and integer timestamps.
// Restrict the signed domain so Go's sorted encoding equals JCS. Interpret
// only the exact fields of that same map (no case-folded struct decoding).
func phalaJCS(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, item := range x {
			for _, c := range k {
				if c < 0x20 || c > 0x7e {
					return false
				}
			}
			if !phalaJCS(item) {
				return false
			}
		}
	case []any:
		for _, item := range x {
			if !phalaJCS(item) {
				return false
			}
		}
	case json.Number:
		n, err := x.Int64()
		return err == nil && n >= 0 && n < 1<<53 && x.String() != "-0"
	case string:
		for _, c := range x {
			if c < 0x20 || c > 0x7e {
				return false
			}
		}
	case nil, bool:
	default:
		return false
	}
	return true
}

// Only report a field mismatch after verifying the entire signed document.
// Never return the mismatching value, a body hash or a signature.
func (p phalaProof) verifyReceipt(raw []byte, rid string, req, res []byte, started, now time.Time) error {
	var r map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if !json.Valid(raw) || dec.Decode(&r) != nil || !phalaJCS(r) || !phalaReceiptID.MatchString(rid) {
		return phalaReceiptFormat
	}
	sigHex, _ := r["signature"].(string)
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return phalaReceiptSignature
	}
	delete(r, "signature")
	pub, err := hex.DecodeString(p.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return phalaReceiptKey
	}
	var canon bytes.Buffer
	enc := json.NewEncoder(&canon)
	enc.SetEscapeHTML(false)
	if enc.Encode(r) != nil || !ed25519.Verify(pub, bytes.TrimSuffix(canon.Bytes(), []byte{'\n'}), sig) {
		return phalaReceiptSignature
	}
	if r["key_id"] != p.KeyID {
		return phalaReceiptKey
	}
	if r["workload_keyset_digest"] != p.Digest {
		return phalaReceiptKeyset
	}
	if r["api_version"] != "aci/1" || r["receipt_id"] != rid || r["method"] != "POST" || r["endpoint"] != "/v1/embeddings" {
		return phalaReceiptScope
	}
	if r["model"] != phalaEmbeddingModel {
		return phalaReceiptModel
	}
	stamp, _ := r["served_at"].(json.Number)
	served, err := stamp.Int64()
	switch {
	case err != nil:
		return phalaReceiptStamp
	case served < started.Unix()-3:
		return phalaReceiptEarly
	case served >= p.NotAfter || now.Unix() >= p.NotAfter:
		return phalaReceiptExpired
	}
	events, _ := r["event_log"].([]any)
	expected := []string{"request.received", "middleware.forwarded", "route.selected", "request.forwarded", "upstream.verified", "response.received", "response.returned"}
	if len(events) != len(expected) {
		return phalaReceiptEvents
	}
	for i, name := range expected {
		ev, ok := events[i].(map[string]any)
		if !ok || ev["type"] != name {
			return phalaReceiptEvents
		}
	}
	up := events[4].(map[string]any)
	switch {
	case events[0].(map[string]any)["body_hash"] != phalaHash(req):
		return phalaReceiptRequest
	case events[2].(map[string]any)["target_route_id"] != "phala-434:"+phalaEmbeddingModel:
		return phalaReceiptRoute
	case up["session_id"] != p.Session:
		return phalaReceiptSession
	case up["model_id"] != phalaRevision:
		return phalaReceiptRevision
	case up["result"] != "verified" || up["required"] != true:
		return phalaReceiptUpstream
	case events[6].(map[string]any)["body_hash"] != phalaHash(res):
		return phalaReceiptResponse
	case served > now.Unix()+3:
		// Only a fully authenticated exchange may trigger a clock check.
		return phalaReceiptLate
	}
	return nil
}
