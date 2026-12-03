package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"regexp"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const pqChatPath = "/v1/pq/chat/completions"

type pqProviderKey struct{}

// Check the whole route plan before credential resolution or candidate retries.
func validatePQAuthorization(ctx context.Context, a *trustedrouter.Authorization) error {
	p, strict := ctx.Value(pqProviderKey{}).(string)
	if !strict {
		return nil
	}
	denied := errors.New("authorization does not match strict PQ route")
	prepaid := func(s string) bool { return strings.EqualFold(s, "credits") || strings.EqualFold(s, "prepaid") }
	if a == nil || a.Provider == "" || (p != "" && a.Provider != p) || !prepaid(a.UsageType) || a.BYOKProvider != "" || a.BYOKSecretRef != "" || a.BYOKCacheKey != "" || a.BYOKEncryptedSecret != nil || len(a.RouteCandidates) > 1 {
		return denied
	}
	for _, c := range a.RouteCandidates {
		if (c.Provider != "" && c.Provider != a.Provider) || (c.UsageType != "" && !prepaid(c.UsageType)) || c.BYOKProvider != "" || c.BYOKSecretRef != "" || c.BYOKCacheKey != "" || c.BYOKEncryptedSecret != nil {
			return denied
		}
	}
	return nil
}

type pqClientFactory interface {
	StrictPQClient(path, provider string) llm.Client
}

func pqSocket(conn net.Conn) (selected, valid bool) {
	c, ok := conn.(interface{ ConnectionState() tls.ConnectionState })
	if !ok {
		return false, false
	}
	s := c.ConnectionState()
	return s.NegotiatedProtocol == pqtransport.Protocol, pqtransport.Accepted(s)
}

var pqModel = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*/[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
var pqProvider = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
var errPQShape = errors.New("route or input not supported by strict PQ transport")

type pqPin struct {
	Only           []string `json:"only,omitempty"`
	AllowFallbacks bool     `json:"allow_fallbacks"`
	UsageType      string   `json:"usage_type"`
}

// Re-encode a closed request schema. Never pass the original bytes to a
// second, more permissive parser or enable tool, media, or orchestration I/O.
func pqRequestBody(path string, raw []byte) ([]byte, string, error) {
	type target struct {
		Model    string `json:"model"`
		Provider *pqPin `json:"provider,omitempty"`
	}
	type chatInput struct {
		*target
		Messages      []map[string]any `json:"messages"`
		Tools         []map[string]any `json:"tools,omitempty"`
		ToolChoice    any              `json:"tool_choice,omitempty"`
		StreamOptions *struct {
			IncludeUsage bool `json:"include_usage"`
		} `json:"stream_options,omitempty"`
		Stream    bool `json:"stream,omitempty"`
		MaxTokens *int `json:"max_tokens,omitempty"`
	}
	t := &target{}
	var input any
	var validate func() bool
	switch path {
	case pqChatPath, "/v1/chat/completions", "/v1/messages":
		v := &chatInput{target: t}
		input = v
		validate = func() bool {
			if !pqClientTools(path, v.Tools, v.ToolChoice) || (path == "/v1/messages" && v.StreamOptions != nil) {
				return false
			}
			for _, m := range v.Messages {
				if !pqClientMessage(path, m) {
					return false
				}
			}
			return len(v.Messages) > 0
		}
	case "/v1/responses":
		v := &struct {
			*target
			Input           any              `json:"input"`
			Tools           []map[string]any `json:"tools,omitempty"`
			ToolChoice      any              `json:"tool_choice,omitempty"`
			Instructions    string           `json:"instructions,omitempty"`
			Stream          bool             `json:"stream,omitempty"`
			MaxOutputTokens *int             `json:"max_output_tokens,omitempty"`
		}{target: t}
		input, validate = v, func() bool { return pqResponsesInput(v.Input) && pqClientTools(path, v.Tools, v.ToolChoice) }
	case "/v1/embeddings":
		v := &struct {
			*target
			Input      any    `json:"input"`
			Encoding   string `json:"encoding_format,omitempty"`
			Dimensions *int   `json:"dimensions,omitempty"`
			InputType  string `json:"input_type,omitempty"`
		}{target: t}
		input, validate = v, func() bool {
			switch data := v.Input.(type) {
			case string:
				return data != ""
			case []any:
				for _, item := range data {
					if _, ok := item.(string); !ok {
						return false
					}
				}
				return len(data) > 0
			}
			return false
		}
	case "/v1/rerank":
		v := &struct {
			*target
			Query           string   `json:"query"`
			Documents       []string `json:"documents"`
			TopN            *int     `json:"top_n,omitempty"`
			ReturnDocuments *bool    `json:"return_documents,omitempty"`
		}{target: t}
		input, validate = v, func() bool { return v.Query != "" && len(v.Documents) > 0 }
	default:
		return nil, "", errPQShape
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if dec.Decode(input) != nil || dec.Decode(new(any)) != io.EOF || !pqModel.MatchString(t.Model) || !validate() {
		return nil, "", errPQShape
	}
	publisher, _, _ := strings.Cut(t.Model, "/")
	if publisher == "trustedrouter" || publisher == "nyte" {
		return nil, "", errPQShape
	}
	var provider string
	// Do not silently widen the historical direct-only alias for existing callers.
	if path == pqChatPath && (publisher == "openai" || publisher == "anthropic") {
		provider = publisher
	}
	if pin := t.Provider; pin != nil {
		if len(pin.Only) != 1 || !pqProvider.MatchString(pin.Only[0]) || pin.AllowFallbacks || (pin.UsageType != "" && pin.UsageType != "prepaid") {
			return nil, "", errPQShape
		}
		provider = pin.Only[0]
	}
	t.Provider = &pqPin{UsageType: "prepaid"}
	if provider != "" {
		t.Provider.Only = []string{provider}
	}
	out, err := json.Marshal(input)
	return out, provider, err
}
