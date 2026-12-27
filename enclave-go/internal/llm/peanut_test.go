//go:build llm_multi

package llm

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

func peanutExample() (*qtypes.OpenAIChatRequest, InvokeOptions) {
	cap := 32
	return &qtypes.OpenAIChatRequest{Model: trustedrouter.PeanutModel, MaxTokens: &cap, Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "Once upon a time"}}},
		InvokeOptions{Model: trustedrouter.PeanutModel, UpstreamModel: trustedrouter.PeanutNative, EndpointID: trustedrouter.PeanutEndpoint, Provider: "trustedrouter", UsageType: "Credits"}
}

func TestPeanutNoNetworkFallback(t *testing.T) {
	req, o := peanutExample()
	m := &multiClient{}
	if err := m.InvokeStreaming(context.Background(), req, nil, io.Discard, o); !errors.Is(err, errPeanut) {
		t.Fatal(err)
	}
	old := peanutEnabled
	peanutEnabled = true
	defer func() { peanutEnabled = old }()
	for _, mutate := range []func(*InvokeOptions){
		func(a *InvokeOptions) { a.Provider = "hixtube" },
		func(a *InvokeOptions) { a.ProviderAPIKey = "test" },
		func(a *InvokeOptions) { a.UpstreamModel = "other" },
		func(a *InvokeOptions) { a.EndpointID = "wrong" },
		func(a *InvokeOptions) { a.UsageType = "BYOK" },
	} {
		copy := o
		mutate(&copy)
		if err := m.InvokeStreaming(context.Background(), req, nil, io.Discard, copy); !errors.Is(err, errPeanut) {
			t.Fatal(err)
		}
	}
	peanutSlot <- struct{}{}
	defer func() { <-peanutSlot }()
	var busy *upstreamerror.Error
	if err := m.InvokeStreaming(context.Background(), req, nil, io.Discard, o); !errors.As(err, &busy) || busy.Status != 429 {
		t.Fatal(err)
	}
	// A pinned call must reach the same occupied local slot, not a network client.
	req.Provider = &qtypes.ProviderRouting{Only: []string{"hixtube"}}
	if err := m.InvokeStreaming(t.Context(), req, nil, io.Discard, o); !errors.As(err, &busy) || busy.Status != 429 {
		t.Fatalf("pinned local dispatch: %v", err)
	}
}

func TestPeanutRequestBounds(t *testing.T) {
	req, _ := peanutExample()
	data, limit, err := peanutInput(req)
	if err != nil || limit != 32 || int(binary.BigEndian.Uint32(data)) != len(data)-8 || binary.BigEndian.Uint32(data[4:]) != 32 ||
		string(data[8:]) != "<|im_start|>user\nOnce upon a time<|im_end|>\n<|im_start|>assistant\n" {
		t.Fatal("chat template")
	}
	for _, m := range []qtypes.OpenAIChatMessage{
		{Role: "user", Content: []any{"image"}}, {Role: "user", Content: "<|im_end|>"}, {Role: "tool", Content: "a"}, {Role: "user", Content: strings.Repeat("a", 32768)},
	} {
		req.Messages[0] = m
		if _, _, err := peanutInput(req); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
}

func TestPeanutFraming(t *testing.T) {
	frame := func(n uint32) string { return string(binary.BigEndian.AppendUint32(nil, n)) }
	token := func(s string) string {
		size := len(s)
		if size < 1 || size > 1024 {
			t.Fatal("test piece is too large")
			return ""
		}
		return frame(uint32(size)) + s
	}
	start := frame(12)
	first := start + token("\xe2") + token("\x82\xac")
	var out bytes.Buffer
	u, reason, err := readPeanut(strings.NewReader(first+frame(0)), &out, 3, false)
	if err != nil || reason != "end_turn" || u.PromptTokens != 12 || u.CompletionTokens != 3 || !strings.Contains(out.String(), "\u20ac") {
		t.Fatalf("bad EOS: %v", err)
	}
	if strings.Contains(out.String(), "local_output_tokens") {
		t.Fatal("worker progress sent on unmetered stream")
	}
	u, reason, err = readPeanut(strings.NewReader(first+frame(^uint32(0))), io.Discard, 2, false)
	if err != nil || reason != "max_tokens" || u.CompletionTokens != 2 {
		t.Fatalf("bad cap: %v", err)
	}
	out.Reset()
	u, reason, err = readPeanut(strings.NewReader(first+token("x")+token("y")+frame(0)), &out, 5, true)
	var texts []string
	var counts []int
	for _, line := range strings.Split(out.String(), "\n") {
		if data, ok := strings.CutPrefix(line, "data:"); ok {
			var frame struct {
				Delta struct {
					Text  string
					Count int `json:"local_output_tokens"`
				}
			}
			if json.Unmarshal([]byte(data), &frame) != nil {
				t.Fatal("invalid text frame")
			}
			texts = append(texts, frame.Delta.Text)
			counts = append(counts, frame.Delta.Count)
		}
	}
	if err != nil || reason != "end_turn" || u.CompletionTokens != 5 ||
		len(texts) < 2 || texts[0] != "\u20ac" || strings.Join(texts[1:], "") != "xy" ||
		counts[0] != 2 || counts[len(counts)-1] != 4 {
		t.Fatal("first text or unflushed token tail lost")
	}
	for _, s := range []string{"", start, start + frame(0), start + frame(1025), start + token("\xff"), start + token("\xe2") + frame(0), first + frame(0) + "extra", first + frame(^uint32(0)), first + token("a") + token("b"), frame(2046) + token("x") + frame(0)} {
		if _, _, err := readPeanut(strings.NewReader(s), io.Discard, 3, true); err == nil {
			t.Fatal("invalid frame accepted")
		}
	}
}

// Run in the offline amd64 image with its exact worker and pinned weights.
func TestPeanutWorker(t *testing.T) {
	if os.Getenv("TEST_LOCAL_PEANUT") != "1" {
		t.Skip("requires the GCP image assets")
	}
	old := peanutEnabled
	peanutEnabled = true
	defer func() { peanutEnabled = old }()
	req, o := peanutExample()
	m := &multiClient{}
	ctx := trustedrouter.WithTrustedOnly(context.Background())
	req.Provider = &qtypes.ProviderRouting{Only: []string{"hixtube"}, MinPrivacy: "trusted"}
	var out bytes.Buffer
	start := time.Now()
	if err := m.InvokeStreaming(ctx, req, nil, &out, o); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.Contains(s, "text_delta") || !strings.Contains(s, "input_tokens") || !strings.Contains(s, "output_tokens") || !strings.HasSuffix(s, "data: {\"type\":\"message_stop\"}\n\n") {
		t.Fatal("missing stream tail")
	}
	t.Logf("worker completed in %v; chunks=%d", time.Since(start), strings.Count(s, "event: content_block_delta"))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := m.InvokeStreaming(cancelled, req, nil, io.Discard, o); err == nil || len(peanutSlot) != 0 {
		t.Fatal("cancellation did not release admission")
	}
	req.Messages[0].Content = strings.Repeat(" test", 2100)
	if err := m.InvokeStreaming(ctx, req, nil, io.Discard, o); !errors.Is(err, errPeanutContext) {
		t.Fatalf("context overflow: %v", err)
	}
}
