package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"regexp"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
)

const pqChatPath = "/v1/pq/chat/completions"

type pqClientFactory interface{ StrictPQClient(string) llm.Client }

func pqSocket(conn net.Conn) (selected, valid bool) {
	c, ok := conn.(interface{ ConnectionState() tls.ConnectionState })
	if !ok {
		return false, false
	}
	s := c.ConnectionState()
	return s.NegotiatedProtocol == pqtransport.Protocol, pqtransport.Accepted(s)
}

var pqModel = regexp.MustCompile(`^(openai|anthropic)/[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
var errPQShape = errors.New("strict PQ chat supports only direct OpenAI or Anthropic text messages, stream and max_tokens")

// Re-encode a closed request schema. Never pass the original bytes to a
// second, more permissive parser or enable tool, media, or orchestration I/O.
func pqChatBody(raw []byte) ([]byte, string, error) {
	type msg struct {
		Role    string  `json:"role"`
		Content *string `json:"content"`
	}
	type chatInput struct {
		Model     string `json:"model"`
		Messages  []msg  `json:"messages"`
		Stream    bool   `json:"stream,omitempty"`
		MaxTokens *int   `json:"max_tokens,omitempty"`
	}
	var input chatInput
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || !pqModel.MatchString(input.Model) || len(input.Messages) == 0 {
		return nil, "", errPQShape
	}
	for _, m := range input.Messages {
		if m.Content == nil || (m.Role != "system" && m.Role != "user" && m.Role != "assistant" && m.Role != "developer") {
			return nil, "", errPQShape
		}
	}
	provider, _, _ := strings.Cut(input.Model, "/")
	// The existing authorization path enforces the pin; pqClient checks the
	// actual authorization again immediately before invoking the adapter.
	type pin struct {
		Only           []string `json:"only"`
		AllowFallbacks bool     `json:"allow_fallbacks"`
		UsageType      string   `json:"usage_type"`
	}
	out, err := json.Marshal(struct {
		chatInput
		Provider pin `json:"provider"`
	}{input, pin{[]string{provider}, false, "prepaid"}})
	return out, provider, err
}
