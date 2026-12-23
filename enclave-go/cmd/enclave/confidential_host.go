package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func validateConfidentialHostRequest(method, path string, body []byte, gateway *trustedrouter.Client) *trustedrouter.ControlPlaneError {
	return validatePrivacyHostRequest(trustedrouter.WithConfidentialOnly(context.Background()), method, path, body, gateway)
}

func validatePrivacyHostRequest(ctx context.Context, method, path string, body []byte, gateway *trustedrouter.Client) *trustedrouter.ControlPlaneError {
	return validatePrivacyHostRequestWithCustodyMode(ctx, method, path, body, gateway, sealedCustodyMode)
}

func validatePrivacyHostRequestWithCustodyMode(ctx context.Context, method, path string, body []byte, gateway *trustedrouter.Client, custodyMode string) *trustedrouter.ControlPlaneError {
	if method == "GET" {
		switch path {
		case "/health", "/attestation", "/receipt-attestation", "/receipt-key", "/v1/models", "/v1/key":
			return nil
		}
		if (path == "/sealing-key" || path == "/sealing-key/proof") && custodyMode == "dark" {
			return nil
		}
		if strings.HasPrefix(path, "/v1/models/") {
			return nil
		}
	}
	// Explicit allowlist: new APIs must prove their privacy plumbing before
	// accepting prompts on the confidential origin (including files/batches).
	if trustedrouter.TrustedOnly(ctx) && (method != "POST" || (path != "/v1/chat/completions" && path != "/v1/messages" && path != "/v1/responses")) {
		return &trustedrouter.ControlPlaneError{StatusCode: 400, Type: "trusted_route_unsupported", Message: "This operation is not available on the Trusted-only hostname."}
	}
	if method == "POST" && path == "/v1/audio/transcriptions" {
		// Multipart routing settings are parsed inside the transcription handler.
		// AuthorizeWithRoute enforces the context's confidential floor before egress.
		if gateway == nil || !gateway.Enabled() {
			return &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "confidential_routing_unavailable", Message: "Confidential route authorization is unavailable."}
		}
		return nil
	}
	if method != "POST" || (path != "/v1/chat/completions" && path != "/v1/responses" && path != "/v1/messages" && path != "/v1/responses/input_tokens" && path != "/v1/embeddings") {
		return &trustedrouter.ControlPlaneError{StatusCode: 400, Type: "confidential_route_unsupported", Message: "This API route is not available on the confidential-only hostname."}
	}
	var request struct {
		Provider *types.ProviderRouting `json:"provider"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		return &trustedrouter.ControlPlaneError{StatusCode: 400, Type: "invalid_request_error", Message: "Invalid JSON request or provider settings."}
	}
	if err := trustedrouter.ValidateHostRouting(ctx, request.Provider); err != nil {
		return err
	}
	if gateway == nil || !gateway.Enabled() {
		return &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "confidential_routing_unavailable", Message: "Confidential route authorization is unavailable."}
	}
	return nil
}

// applyHostPrivacyDefault fills in provider.min_privacy from the hostname's
// floor when a JSON prompt request leaves it out (or sends "provider": null),
// so a standard OpenAI-style client works on the confidential and trusted
// hostnames. Any value the caller does send is kept and validated as before,
// so an explicit lower tier is still refused. Only the provider value is
// rewritten; every other byte of the body is left as the caller sent it.
// Bodies a second reader could interpret differently (a duplicate or
// case-variant "provider" key, or a case-variant min_privacy key) are left
// untouched, so validation sees exactly what the caller sent.
func applyHostPrivacyDefault(ctx context.Context, method, path string, body []byte) []byte {
	if method != "POST" || !trustedrouter.ConfidentialOnly(ctx) {
		return body
	}
	level := "confidential"
	switch path {
	case "/v1/chat/completions", "/v1/responses", "/v1/messages":
	case "/v1/responses/input_tokens", "/v1/embeddings":
		if trustedrouter.TrustedOnly(ctx) {
			// Refused on the trusted hostname anyway; skip the work.
			return body
		}
	default:
		return body
	}
	if trustedrouter.TrustedOnly(ctx) {
		level = "trusted"
	}
	start, end, found, err := topLevelValueSpan(body, "provider")
	if err != nil {
		return body
	}
	if !found {
		open := bytes.IndexByte(body, '{')
		rest := bytes.TrimSpace(body[open+1:])
		separator := ","
		if len(rest) > 0 && rest[0] == '}' {
			separator = ""
		}
		out := make([]byte, 0, len(body)+48)
		out = append(out, body[:open+1]...)
		out = append(out, `"provider":{"min_privacy":"`+level+`"}`+separator...)
		return append(out, body[open+1:]...)
	}
	value := body[start:end]
	var replacement []byte
	if bytes.Equal(value, []byte("null")) {
		replacement = []byte(`{"min_privacy":"` + level + `"}`)
	} else {
		var provider map[string]json.RawMessage
		if json.Unmarshal(value, &provider) != nil || provider == nil {
			return body
		}
		for name := range provider {
			if strings.EqualFold(name, "min_privacy") {
				return body
			}
		}
		trimmed := bytes.TrimSpace(value[1:])
		separator := ","
		if len(trimmed) > 0 && trimmed[0] == '}' {
			separator = ""
		}
		replacement = append([]byte(`{"min_privacy":"`+level+`"`+separator), value[1:]...)
	}
	out := make([]byte, 0, len(body)-(end-start)+len(replacement))
	out = append(out, body[:start]...)
	out = append(out, replacement...)
	return append(out, body[end:]...)
}

// skipJSONValue lets the decoder validate and step over a value without a
// second copy: json.Decoder hands UnmarshalJSON a view of its own buffer. The
// decoder still buffers the body once (at most maxRequestBodyBytes).
type skipJSONValue struct{}

func (*skipJSONValue) UnmarshalJSON([]byte) error { return nil }

// topLevelValueSpan returns the byte span of the top-level value for key. A
// duplicate key is an error: encoding/json merges repeated objects into one
// value, and other readers keep the first or last copy, so no single span
// would match every reader.
func topLevelValueSpan(body []byte, key string) (start, end int, found bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return 0, 0, false, errors.New("not a JSON object")
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return 0, 0, false, err
		}
		name, _ := tok.(string)
		before := int(dec.InputOffset())
		if name != key && strings.EqualFold(name, key) {
			// encoding/json matches keys case-insensitively; leave such bodies
			// to validation rather than guess which spelling a reader uses.
			return 0, 0, false, errors.New("ambiguous key spelling")
		}
		if name != key {
			if err := dec.Decode(&skipJSONValue{}); err != nil {
				return 0, 0, false, err
			}
			continue
		}
		if found {
			return 0, 0, false, errors.New("duplicate key")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return 0, 0, false, err
		}
		after := int(dec.InputOffset())
		offset := bytes.Index(body[before:after], raw)
		if offset < 0 {
			return 0, 0, false, errors.New("value not found")
		}
		start, end, found = before+offset, before+offset+len(raw), true
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return 0, 0, false, errors.New("unterminated JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return 0, 0, false, errors.New("trailing data after JSON object")
	}
	return start, end, found, nil
}

func writeConfidentialHostError(w io.Writer, path string, err *trustedrouter.ControlPlaneError) {
	errorType := "invalid_request_error"
	if err.StatusCode >= 500 {
		errorType = "server_error"
		if path == "/v1/messages" {
			errorType = "api_error"
		}
	}
	errorBody := map[string]any{"error": map[string]any{
		"type": errorType, "code": err.Type, "message": err.Message,
		"status": err.StatusCode, "source": "router",
	}}
	if path == "/v1/messages" {
		errorBody["type"] = "error"
	}
	body, _ := json.Marshal(errorBody)
	writeJSONResponse(w, err.StatusCode, body)
}
