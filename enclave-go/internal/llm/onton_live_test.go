//go:build cloud_gcp && llm_multi && live_provider_wave

package llm

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptrace"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestLiveOntonNeural(t *testing.T) {
	if os.Getenv("TR_LIVE_ONTON") != "1" {
		t.Skip("set TR_LIVE_ONTON=1 for one Onton text call")
	}
	key := os.Getenv("ONTON_API_KEY")
	if key == "" {
		t.Fatal("missing managed key")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	clients := newBootstrapDirectClients(map[string]string{"onton": key})
	m := &multiClient{direct: clients}
	opt := InvokeOptions{Provider: "onton", UsageType: "Credits", Model: ontonNative, UpstreamModel: ontonNative, EndpointID: ontonNative + "@onton/prepaid"}
	body := &qtypes.AnthropicMessagesRequest{
		MaxTokensExplicit: true, MaxTokens: 32,
		Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "Reply with exactly PONG and no other text."}},
	}
	var out bytes.Buffer
	var sends atomic.Int32
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { sends.Add(1) },
	})
	err := m.InvokeStreaming(ctx, ontonPinnedRequest(), body, &out, opt)
	var upstream *upstreamHTTPError
	if errors.As(err, &upstream) {
		t.Fatalf("Onton HTTP %d after %d sends", upstream.status, sends.Load())
	}
	if err != nil {
		t.Fatalf("Onton gateway check failed (%T)", err)
	}
	if sends.Load() != 1 {
		t.Fatalf("expected one Onton send, got %d", sends.Load())
	}
	visible, err := providerWaveVisibleText(out.Bytes())
	if err != nil || strings.TrimSpace(visible) != "PONG" || !strings.Contains(out.String(), "message_stop") {
		t.Fatal("expected text or terminal event missing")
	}
}
