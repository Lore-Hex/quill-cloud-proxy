//go:build llm_multi

package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os/exec"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

var (
	peanutEnabled    bool // set only at measured GCP startup, before listeners
	walnutEnabled    bool
	peanutSlot       = make(chan struct{}, 1)
	errPeanut        = errors.New("local inference unavailable")
	errPeanutContext = &upstreamerror.Error{Status: 400, Body: "Local inference requires prompt and output to fit in 2048 tokens"}
	errPeanutInput   = &upstreamerror.Error{Status: 400, Body: "Local inference accepts text chat with max_tokens from 1 to 1024"}
)

func peanutInput(req *qtypes.OpenAIChatRequest) ([]byte, int, error) {
	if req == nil || len(req.Messages) == 0 || len(req.Messages) > 128 || len(req.Tools) > 0 || req.ToolChoice != nil ||
		len(req.ResponseFormat) > 0 || req.Reasoning != nil || req.ReasoningEffort != "" || req.Stop != nil ||
		req.Temperature != nil || req.TopP != nil || req.Seed != nil || req.N != nil && *req.N != 1 ||
		req.TopK != nil || req.TopA != nil || req.MinP != nil || req.RepetitionPenalty != nil || req.FrequencyPenalty != nil ||
		req.PresencePenalty != nil || len(req.LogitBias) > 0 || req.Logprobs != nil || req.TopLogprobs != nil || req.Prediction != nil {
		return nil, 0, errPeanutInput
	}
	cap := 256
	for _, v := range []*int{req.MaxTokens, req.MaxCompletionTokens, req.MaxOutputTokens} {
		if v != nil {
			cap = *v
			break
		}
	}
	var prompt bytes.Buffer
	prompt.Write(make([]byte, 8))
	walnut := req.Model == trustedrouter.WalnutModel
	for i, m := range req.Messages {
		if (m.Role != "system" && m.Role != "user" && m.Role != "assistant") || len(m.ToolCalls) > 0 || m.ToolCallID != "" {
			return nil, 0, errPeanutInput
		}
		text, ok := m.Content.(string)
		if !ok || len(text) > 32768 || strings.Contains(text, "<|") || !utf8.ValidString(text) {
			return nil, 0, errPeanutInput
		}
		if walnut {
			if m.Role == "system" && i != 0 {
				return nil, 0, errPeanutInput
			}
			for _, marker := range []string{"<think>", "</think>", "<tool_call>", "</tool_call>", "<tool_response>", "</tool_response>"} {
				if strings.Contains(text, marker) {
					return nil, 0, errPeanutInput
				}
			}
			text = strings.TrimSpace(text)
			if m.Role == "system" && text == "" {
				continue
			}
		}
		prompt.WriteString("<|im_start|>" + m.Role + "\n" + text + "<|im_end|>\n")
		if prompt.Len() > 32768 {
			return nil, 0, errPeanutContext
		}
	}
	prompt.WriteString("<|im_start|>assistant\n")
	if walnut {
		// TinyBrainBot's reference template with thinking disabled.
		prompt.WriteString("<think>\n\n</think>\n\n")
	}
	buf := prompt.Bytes()
	size := len(buf) - 8
	if size <= 0 || size > 32768 {
		return nil, 0, errPeanutContext
	}
	binary.BigEndian.PutUint32(buf, uint32(size))
	if cap < 1 || cap > trustedrouter.LocalMaxOutputTokens {
		return nil, 0, errPeanutInput
	}
	binary.BigEndian.PutUint32(buf[4:], uint32(cap))
	return buf, cap, nil
}

func invokePeanut(ctx context.Context, req *qtypes.OpenAIChatRequest, out io.Writer, o InvokeOptions) error {
	cpu := localCPU(o.Model)
	if cpu == nil || req == nil || req.Model != o.Model || len(req.Models) != 0 ||
		!trustedrouter.LocalIdentity(o.Provider, o.Model, o.UpstreamModel, o.EndpointID, o.UsageType) || o.ProviderAPIKey != "" {
		return errPeanut
	}
	input, limit, err := peanutInput(req)
	if err != nil {
		return err
	}
	job, err := cpu.claim(ctx, input)
	if err != nil {
		return err
	}
	defer func() { <-peanutSlot }()
	defer job.cancel()
	// An early worker belongs to the request, not the later attempt context.
	stop := context.AfterFunc(ctx, job.cancel)
	defer stop()
	usage, reason, err := readPeanut(job.stdout, out, limit, req.Stream && o.LocalStreamMeter)
	if err != nil {
		job.cancel()
	}
	waitErr := job.wait()
	if err != nil {
		return err
	}
	if waitErr != nil || ctx.Err() != nil || job.ctx.Err() != nil {
		return errPeanut
	}
	if err := writeAnthropicStop(out, reason, usage, nil, nil, nil); err != nil {
		return err
	}
	cpu.remember(ctx)
	return nil
}

func (s *peanutScheduler) command(ctx context.Context) *exec.Cmd {
	var cmd *exec.Cmd
	if s.walnut {
		cmd = exec.CommandContext(ctx, "/peanut", "walnut")
	} else {
		cmd = exec.CommandContext(ctx, "/peanut")
	}
	cmd.Env = []string{}
	return cmd
}

func (s *peanutScheduler) startCold(ctx context.Context, input []byte) (*peanutProcess, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	cmd := s.command(ctx)
	cmd.Stdin = bytes.NewReader(input)
	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		cancel()
		return nil, errPeanut
	}
	return &peanutProcess{ctx: ctx, cancel: cancel, stdout: stdout, wait: cmd.Wait}, nil
}

// Each piece corresponds to exactly one sampled token. An EOS consumes one
// token too. Preserve split UTF-8 characters across piece boundaries, and
// require the terminal marker plus clean process exit before reporting usage.
func readPeanut(src io.Reader, out io.Writer, limit int, metered bool) (*openAIStreamUsage, string, error) {
	r := bufio.NewReader(src)
	word := func() (uint32, error) { var n uint32; err := binary.Read(r, binary.BigEndian, &n); return n, err }
	n, err := word()
	if err != nil {
		return nil, "", errPeanut
	}
	if n == 0 {
		return nil, "", errPeanutContext
	}
	if n > 2048 || int(n)+limit > 2048 {
		return nil, "", errPeanut
	}
	usage := &openAIStreamUsage{PromptTokens: int(n)}
	pending := make([]byte, 0, 1024+utf8.UTFMax)
	visible := false
	var delta bytes.Buffer
	var last time.Time
	pieces := 0
	var deltaTokens int
	flush := func() error {
		if delta.Len() == 0 {
			return nil
		}
		if err := writeTextDelta(out, delta.String(), deltaTokens); err != nil {
			return err
		}
		visible, pieces, last = true, 0, time.Now()
		delta.Reset()
		return nil
	}
	for {
		size, err := word()
		if err != nil {
			return nil, "", errPeanut
		}
		if size == 0 || size == ^uint32(0) {
			length := size != 0
			if !visible || len(pending) != 0 || length != (usage.CompletionTokens == limit) {
				return nil, "", errPeanut
			}
			if _, err = r.ReadByte(); err != io.EOF {
				return nil, "", errPeanut
			}
			if err = flush(); err != nil {
				return nil, "", err
			}
			if length {
				return usage, "max_tokens", nil
			}
			usage.CompletionTokens++
			return usage, "end_turn", nil
		}
		if size > 1024 || usage.CompletionTokens >= limit {
			return nil, "", errPeanut
		}
		start := len(pending)
		pending = pending[:start+int(size)]
		if _, err = io.ReadFull(r, pending[start:]); err != nil {
			return nil, "", errPeanut
		}
		usage.CompletionTokens++
		i := 0
		for i < len(pending) && utf8.FullRune(pending[i:]) {
			ch, width := utf8.DecodeRune(pending[i:])
			if ch == utf8.RuneError && width == 1 {
				return nil, "", errPeanut
			}
			i += width
		}
		if i > 0 {
			if metered {
				// Don't charge a later piece in an earlier semantic slice. An
				// oversized single piece can itself span several slices.
				if delta.Len()+i > adapter.MaxMeterSliceBytes {
					if err := flush(); err != nil {
						return nil, "", err
					}
				}
				// Include all pieces completing a split rune. Only the final
				// usage includes EOS, which carries no text.
				deltaTokens = usage.CompletionTokens
			}
			delta.Write(pending[:i])
			pieces++
			// Always flush first text. Group only subsequent complete UTF-8
			// pieces, without changing the sampled-token accounting.
			if !visible || pieces >= 4 || delta.Len() >= 1024 || time.Since(last) >= 8*time.Millisecond {
				if err := flush(); err != nil {
					return nil, "", err
				}
			}
			pending = pending[:copy(pending, pending[i:])]
		}
	}
}
