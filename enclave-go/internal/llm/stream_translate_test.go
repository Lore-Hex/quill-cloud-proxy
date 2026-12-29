package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestDeepSeekFlashCompletionIntegrity(t *testing.T) {
	const model = "deepseek/deepseek-v4.1-flash-1017"
	const thought = `{"id":"one","choices":[{"index":0,"delta":{"reasoning_content":"planning"}}]}`
	const text = `{"id":"one","choices":[{"index":0,"delta":{"content":"hello"}}]}`
	const tool = `{"id":"one","choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"weather","arguments":"{"}}]}}]}`
	const rest = `{"id":"one","choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"}"}}]}}]}`
	const stop = `{"id":"one","choices":[{"delta":{},"finish_reason":"stop"}]}`
	const tools = `{"id":"one","choices":[{"delta":{},"finish_reason":"tool_calls"}]}`
	const usage = `{"id":"one","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":5}}`
	for _, tc := range []struct {
		name   string
		frames []string
		ok     bool
	}{
		{"text", []string{thought, text, stop, usage, "[DONE]"}, true},
		{"tool only", []string{thought, tool, rest, tools, usage, "[DONE]"}, true},
		{"length", []string{thought, strings.Replace(stop, `"stop"`, `"length"`, 1), "[DONE]"}, true},
		{"filtered", []string{strings.Replace(stop, `"stop"`, `"content_filter"`, 1), "[DONE]"}, true},
		{"no visible answer", []string{thought, stop, "[DONE]"}, false},
		{"unfinished arguments", []string{tool, tools, "[DONE]"}, false},
		{"changed tool id", []string{tool, strings.Replace(rest, `"index":0`, `"index":0,"id":"call_b"`, 1), tools, "[DONE]"}, false},
		{"changed completion", []string{text, strings.Replace(text, `"one"`, `"two"`, 1), stop, "[DONE]"}, false},
		{"wrong choice", []string{strings.Replace(text, `"index":0`, `"index":1`, 1), stop, "[DONE]"}, false},
		{"late content", []string{text, stop, text, "[DONE]"}, false},
		{"malformed", []string{text, `{"choices":`, stop, "[DONE]"}, false},
		{"missing stop", []string{text, usage, "[DONE]"}, false},
		{"truncated", []string{text, stop}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body strings.Builder
			for _, frame := range tc.frames {
				body.WriteString("data: " + frame + "\n\n")
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, body.String())
			}))
			defer server.Close()
			var out bytes.Buffer
			err := invokeOpenAICompatibleStreamingWithClient(t.Context(), server.Client(), "wafer", server.URL, "fixture",
				&qtypes.OpenAIChatRequest{Model: model}, &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}}}, &out, "fixture")
			if (err == nil) != tc.ok || strings.Contains(out.String(), "event: message_stop") != tc.ok {
				t.Fatalf("terminal success=%v error=%v", strings.Contains(out.String(), "event: message_stop"), err)
			}
			if !tc.ok {
				if status, ok := HTTPStatusFromError(err); !ok || status != 502 {
					t.Fatalf("unexpected status %d", status)
				}
			}
			if tc.name == "text" && (!strings.Contains(out.String(), `"text":"hello"`) || strings.Contains(out.String(), `"text":"planning"`)) {
				t.Fatal("visible content and reasoning not separated")
			}
		})
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// Cloudflare Workers AI and Neurometric send the usage trailer with one empty
// choice. Both shapes were captured on December 17.
func TestStrictStreamEmptyChoiceUsageTrailer(t *testing.T) {
	const text = `{"id":"one","choices":[{"index":0,"delta":{"content":"hello"}}]}`
	const stop = `{"id":"one","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`
	const tool = `{"id":"one","choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"weather","arguments":"{}"}}]}}]}`
	const tools = `{"id":"one","choices":[{"delta":{},"finish_reason":"tool_calls"}]}`
	const cloudflare = `{"p":"81","id":"one","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{},"finish_reason":null}],"usage":{"prompt_tokens":37,"completion_tokens":19,"total_tokens":56,"prompt_tokens_details":{"cached_tokens":5},"neurons":3.08}}`
	const neurometric = `{"id":"one","choices":[{"delta":{"content":null,"function_call":null,"refusal":null,"role":null,"tool_calls":null},"finish_reason":null,"index":0,"logprobs":null}],"created":1,"model":"m","object":"chat.completion.chunk","moderation":null,"service_tier":null,"system_fingerprint":null,"usage":{"completion_tokens":19,"prompt_tokens":37,"total_tokens":56,"completion_tokens_details":{"audio_tokens":null,"reasoning_tokens":12},"prompt_tokens_details":{"cached_tokens":5}}}`
	// Cloudflare's earlier chunks carry partial counts, not cumulative ones.
	early := strings.Replace(text, `}}]}`, `}}],"usage":{"prompt_tokens":37,"completion_tokens":0,"total_tokens":37}}`, 1)
	late := strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":0,"completion_tokens":4,"total_tokens":4}}`, 1)
	change := func(old, replacement string) string {
		if strings.Count(cloudflare, old) != 1 {
			t.Fatalf("bad replacement %q", old)
		}
		return strings.Replace(cloudflare, old, replacement, 1)
	}
	runForModel := func(provider, model string, policy chatStreamPolicy, lines ...string) (string, error) {
		var out bytes.Buffer
		err := translateChatStreamForModel(strings.NewReader(strings.Join(lines, "\n\n")+"\n\n"), &out, provider, policy, model)
		return out.String(), err
	}
	run := func(provider string, policy chatStreamPolicy, lines ...string) (string, error) {
		return runForModel(provider, "", policy, lines...)
	}
	data := func(frames ...string) []string {
		lines := make([]string, 0, len(frames)+1)
		for _, frame := range append(frames, "[DONE]") {
			lines = append(lines, "data: "+frame)
		}
		return lines
	}
	wantUsage := func(t *testing.T, out string, input, output, cached int) {
		t.Helper()
		var got struct {
			Usage struct {
				Input  int `json:"input_tokens"`
				Output int `json:"output_tokens"`
				Cached int `json:"cache_read_input_tokens"`
			} `json:"usage"`
		}
		_, tail, _ := strings.Cut(out, "event: message_delta\ndata: ")
		line, _, _ := strings.Cut(tail, "\n")
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatal(err)
		}
		if got.Usage.Input != input || got.Usage.Output != output || got.Usage.Cached != cached {
			t.Fatalf("billed %+v, want %d/%d/%d", got.Usage, input, output, cached)
		}
	}
	for name, tc := range map[string]struct {
		provider string
		frames   []string
	}{
		"cloudflare":            {"cloudflare-workers-ai", []string{early, late, cloudflare}},
		"cloudflare tool call":  {"cloudflare-workers-ai", []string{tool, tools, cloudflare}},
		"neurometric":           {"neurometric", []string{text, stop, neurometric}},
		"neurometric tool call": {"neurometric", []string{tool, tools, neurometric}},
		"zero extra counters":   {"neurometric", []string{text, stop, strings.Replace(neurometric, `"audio_tokens":null`, `"audio_tokens":0`, 1)}},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := run(tc.provider, strictChatStream, data(tc.frames...)...)
			if err != nil || !strings.Contains(out, "event: message_stop") {
				t.Fatalf("rejected a complete answer: %v", err)
			}
			wantUsage(t, out, 37, 19, 5)
		})
	}
	for name, trailer := range map[string]string{
		"content":              change(`"delta":{}`, `"delta":{"content":"more"}`),
		"reasoning_content":    change(`"delta":{}`, `"delta":{"reasoning_content":"more"}`),
		"reasoning":            change(`"delta":{}`, `"delta":{"reasoning":"more"}`),
		"tool call":            change(`"delta":{}`, `"delta":{"tool_calls":[{"index":0,"id":"call_a"}]}`),
		"function call":        change(`"delta":{}`, `"delta":{"function_call":{"name":"weather"}}`),
		"refusal":              change(`"delta":{}`, `"delta":{"refusal":"no"}`),
		"message":              change(`"delta":{}`, `"delta":{},"message":{"content":"more"}`),
		"search results":       change(`"model":"m"`, `"model":"m","search_results":[{"url":"https://example.com"}]`),
		"decision":             change(`"model":"m"`, `"model":"m","decision":{"a":1}`),
		"second finish":        change(`"finish_reason":null`, `"finish_reason":"stop"`),
		"other choice":         change(`"index":0`, `"index":1`),
		"no usage":             stop[:strings.Index(stop, `"stop"`)] + `null}]}`,
		"empty usage":          change(`"prompt_tokens":37,"completion_tokens":19,"total_tokens":56,`, ``),
		"total only":           change(`"prompt_tokens":37,"completion_tokens":19,`, ``),
		"wrong total":          change(`"total_tokens":56`, `"total_tokens":57`),
		"negative output":      change(`"completion_tokens":19,"total_tokens":56`, `"completion_tokens":-1,"total_tokens":36`),
		"cached exceeds input": change(`"cached_tokens":5`, `"cached_tokens":38`),
		"negative cached":      change(`"cached_tokens":5`, `"cached_tokens":-1`),
		"orchestration output": change(`"neurons":3.08`, `"completion_tokens_details":{"orchestration_output_tokens":1000}`),
		"orchestration input":  change(`"cached_tokens":5`, `"cached_tokens":5,"orchestration_input_tokens":1000`),
		"usage error":          change(`"neurons":3.08`, `"error":"failed"`),
		"null usage":           stop[:strings.Index(stop, `"stop"`)] + `null}],"usage":null}`,
		"null usage only":      `{"choices":[{"delta":{}}],"usage":null}`,
		"invalid neurons":      change(`"neurons":3.08`, `"neurons":{"error":"failed"}`),
		"negative creation":    change(`"cached_tokens":5`, `"cached_tokens":5,"created_cache_tokens":-1`),
		"cached in other case": change(`"cached_tokens":5`, `"cached_tokens":5,"Cached_Tokens":0`),
		"index in other case":  change(`"index":0`, `"index":1,"Index":0`),
		"unknown zero field":   change(`"model":"m"`, `"model":"m","extra":0`),
		"zero output":          change(`"completion_tokens":19,"total_tokens":56`, `"completion_tokens":0,"total_tokens":37`),
		"overflowing counters": change(`"prompt_tokens":37,"completion_tokens":19,"total_tokens":56`, `"prompt_tokens":9223372036854775807,"completion_tokens":1,"total_tokens":-9223372036854775808`),
		"repeated delta":       change(`"delta":{}`, `"delta":{"content":"late"},"delta":{}`),
		"repeated delta tool":  change(`"delta":{}`, `"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"weather","arguments":"{}"}}]},"delta":{}`),
		"key in other case":    change(`"delta":{}`, `"delta":{"Content":"late"}`),
	} {
		t.Run("reject "+name, func(t *testing.T) {
			out, err := run("cloudflare-workers-ai", strictChatStream, data(text, stop, trailer)...)
			if status, ok := HTTPStatusFromError(err); !ok || status != 502 || strings.Contains(out, "event: message_stop") {
				t.Fatalf("status=%d error=%v", status, err)
			}
		})
	}
	higher := strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":50,"total_tokens":150}}`, 1)
	for name, lines := range map[string][]string{
		"lower than an earlier report":       data(text, higher, cloudflare),
		"chunk after the trailer":            data(text, stop, cloudflare, `{"id":"one","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`),
		"trailer before any finish":          data(text, cloudflare),
		"lower than an earlier total":        data(text, strings.Replace(higher, `"prompt_tokens":100,"completion_tokens":50,"total_tokens":150`, `"prompt_tokens":37,"completion_tokens":19,"total_tokens":156`, 1), cloudflare),
		"fewer cached tokens":                data(text, strings.Replace(higher, `"prompt_tokens":100,"completion_tokens":50,"total_tokens":150`, `"prompt_tokens":37,"completion_tokens":1,"total_tokens":38,"prompt_tokens_details":{"cached_tokens":30}`, 1), cloudflare),
		"named error":                        {"data: " + text, "data: " + stop, "event: error\ndata: " + cloudflare, "data: [DONE]"},
		"named response.failed":              {"data: " + text, "data: " + stop, "event: response.failed\ndata: " + cloudflare, "data: [DONE]"},
		"error name after the data":          {"data: " + text, "data: " + stop, "data: " + cloudflare + "\nevent: error", "data: [DONE]"},
		"carriage return in the payload":     data(text, stop, change(`"usage":`, "\"usage\"\r:")),
		"lower than a partial total":         data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"completion_tokens":4,"total_tokens":156}}`, 1), cloudflare),
		"partial orchestration output":       data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"completion_tokens":4,"completion_tokens_details":{"orchestration_output_tokens":50}}}`, 1), cloudflare),
		"more cached than a total implies":   data(text, strings.Replace(higher, `"prompt_tokens":100,"completion_tokens":50,"total_tokens":150`, `"prompt_tokens":37,"total_tokens":56,"prompt_tokens_details":{"cached_tokens":1}`, 1), cloudflare),
		"earlier orchestration input":        data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"completion_tokens":19,"total_tokens":56,"prompt_tokens_details":{"orchestration_input_tokens":37}}}`, 1), cloudflare),
		"earlier overflowing output":         data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"completion_tokens":4,"completion_tokens_details":{"orchestration_output_tokens":9223372036854775807}}}`, 1), cloudflare),
		"earlier negative count":             data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":37,"completion_tokens":-4,"total_tokens":33}}`, 1), cloudflare),
		"earlier reasoning above the output": data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"total_tokens":50,"completion_tokens_details":{"reasoning_tokens":30}}}`, 1), cloudflare),
		"earlier reasoning without a total":  data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":37,"completion_tokens_details":{"reasoning_tokens":30}}}`, 1), cloudflare),
		"earlier reasoning above its total":  data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"total_tokens":10,"completion_tokens_details":{"reasoning_tokens":15}}}`, 1), cloudflare),
		"earlier negative cached_tokens":     data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":37,"total_tokens":37,"cached_tokens":-1}}`, 1), cloudflare),
		"earlier negative cache hits":        data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":37,"total_tokens":37,"prompt_cache_hit_tokens":-1}}`, 1), cloudflare),
		"earlier total below the input":      data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":37,"total_tokens":1}}`, 1), cloudflare),
		"earlier missing prompt count":       data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"completion_tokens":4,"total_tokens":41}}`, 1), cloudflare),
		"earlier zero total":                 data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":37,"completion_tokens":0,"total_tokens":0}}`, 1), cloudflare),
		"earlier masked cache hits":          data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":37,"completion_tokens":0,"total_tokens":37,"prompt_cache_hit_tokens":38,"prompt_tokens_details":{"cached_tokens":5}}}`, 1), cloudflare),
		"earlier negative creation":          data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":37,"completion_tokens":0,"total_tokens":37,"prompt_tokens_details":{"created_cache_tokens":-1}}}`, 1), cloudflare),
		"earlier cached plus created":        data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":37,"completion_tokens":0,"total_tokens":37,"prompt_tokens_details":{"cached_tokens":5,"created_cache_tokens":33}}}`, 1), cloudflare),
		"earlier repeated orchestration":     data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":0,"completion_tokens":4,"total_tokens":4,"completion_tokens_details":{"orchestration_output_tokens":100,"orchestration_output_tokens":0}}}`, 1), cloudflare),
		"earlier count in other case":        data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":0,"completion_tokens":100,"Completion_Tokens":1,"total_tokens":100}}`, 1), cloudflare),
		"earlier report in other case":       data(early, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":0,"completion_tokens":100,"total_tokens":100},"Usage":null}`, 1), cloudflare),
		"filtered text without output": data(text, strings.Replace(stop, `"stop"`, `"content_filter"`, 1),
			change(`"completion_tokens":19,"total_tokens":56`, `"completion_tokens":0,"total_tokens":37`)),
		"filtered space without output": data(strings.Replace(text, "hello", " ", 1), strings.Replace(stop, `"stop"`, `"content_filter"`, 1),
			change(`"completion_tokens":19,"total_tokens":56`, `"completion_tokens":0,"total_tokens":37`)),
		"created tokens turned into hits":    data(text, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":37,"completion_tokens":0,"total_tokens":37,"prompt_tokens_details":{"cached_tokens":5,"created_cache_tokens":32}}}`, 1), change(`"cached_tokens":5`, `"cached_tokens":37`)),
		"more hits than an input report":     data(text, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":37,"completion_tokens":0,"total_tokens":37,"prompt_tokens_details":{"cached_tokens":5}}}`, 1), change(`"cached_tokens":5`, `"cached_tokens":37`)),
		"less reasoning than before":         data(text, strings.Replace(stop, `"stop"}]}`, `"stop"}],"usage":{"prompt_tokens":0,"completion_tokens":12,"total_tokens":12,"completion_tokens_details":{"reasoning_tokens":12}}}`, 1), cloudflare),
		"finish in the same event":           {"data: " + text, "data: " + stop + "\ndata: " + cloudflare, "data: [DONE]"},
		"hidden error name":                  {"data: " + text, "data: " + stop, "data: " + cloudflare + "\n: comment\revent: error", "data: [DONE]"},
		"end marker in the same event":       {"data: " + text, "data: " + stop, "data: " + cloudflare + "\ndata: [DONE]"},
		"more cached than a complete report": data(text, strings.Replace(higher, `"prompt_tokens":100,"completion_tokens":50,"total_tokens":150`, `"prompt_tokens":37,"completion_tokens":19,"total_tokens":56`, 1), cloudflare),
		"after an ordinary trailer":          data(text, stop, change(`[{"index":0,"delta":{},"finish_reason":null}]`, `[]`), cloudflare),
		"cached plus created":                data(text, stop, change(`"cached_tokens":5`, `"cached_tokens":5,"created_cache_tokens":33`)),
		"changed service tier":               data(strings.Replace(text, `{`, `{"service_tier":"default",`, 1), stop, change(`"model":"m"`, `"model":"m","service_tier":"priority"`)),
	} {
		t.Run("reject "+name, func(t *testing.T) {
			if out, err := run("cloudflare-workers-ai", strictChatStream, lines...); err == nil || strings.Contains(out, "event: message_stop") {
				t.Fatal("accepted an invalid stream")
			}
		})
	}
	for name, lines := range map[string][]string{
		"error event without data":  {"data: " + text, "data: " + stop, "event: error", "data: " + cloudflare, "data: [DONE]"},
		"windows line endings":      {"data: " + text + "\r", "data: " + stop + "\r\n\r\ndata: " + cloudflare + "\r\n\r", "data: [DONE]"},
		"comment between events":    {"data: " + text, "data: " + stop, ": ping", "data: " + cloudflare, ": ping", "data: [DONE]"},
		"input counted first":       data(`{"id":"one","choices":[],"usage":{"prompt_tokens":37,"completion_tokens":0,"total_tokens":37}}`, text, stop, cloudflare),
		"tier in other case":        data(strings.Replace(text, `{`, `{"service_tier":" STANDARD ",`, 1), stop, change(`"model":"m"`, `"model":"m","service_tier":"default"`)),
		"first tier on the trailer": data(text, stop, change(`"model":"m"`, `"model":"m","service_tier":"default"`)),
		"equivalent tier":           data(strings.Replace(text, `{`, `{"service_tier":"standard",`, 1), stop, change(`"model":"m"`, `"model":"m","service_tier":"default"`)),
	} {
		t.Run(name, func(t *testing.T) {
			out, err := run("cloudflare-workers-ai", strictChatStream, lines...)
			if err != nil {
				t.Fatal(err)
			}
			wantUsage(t, out, 37, 19, 5)
		})
	}
	t.Run("filtered without output", func(t *testing.T) {
		out, err := run("cloudflare-workers-ai", strictChatStream, data(strings.Replace(stop, `"stop"`, `"content_filter"`, 1),
			change(`"completion_tokens":19,"total_tokens":56`, `"completion_tokens":0,"total_tokens":37`))...)
		if err != nil {
			t.Fatal(err)
		}
		wantUsage(t, out, 37, 0, 5)
	})
	t.Run("reject filtered without a count", func(t *testing.T) {
		for _, missing := range []string{`"completion_tokens":null,"total_tokens":37`, `"total_tokens":37`} {
			if _, err := run("cloudflare-workers-ai", strictChatStream, data(strings.Replace(stop, `"stop"`, `"content_filter"`, 1),
				change(`"completion_tokens":19,"total_tokens":56`, missing))...); err == nil {
				t.Fatalf("accepted %s", missing)
			}
		}
	})
	t.Run("returns at the end marker", func(t *testing.T) {
		// The reader fails the test if it is read again after [DONE].
		body := strings.Join(data(text, stop, cloudflare), "\n\n") + "\n"
		reader := io.MultiReader(strings.NewReader(body), readerFunc(func([]byte) (int, error) {
			t.Error("read past the end marker")
			return 0, io.EOF
		}))
		if err := translateChatStream(reader, io.Discard, "cloudflare-workers-ai", strictChatStream); err != nil {
			t.Fatal(err)
		}
	})
	// No other strict stream gets the exception.
	for _, tc := range []struct {
		provider, model string
		policy          chatStreamPolicy
	}{
		{"wafer", "m", strictChatStream}, {"confidential-ai", confAINative, strictChatStream},
		{"confidential-ai", confAINative1214, strictChatStream},
		{"onton", ontonNative, standardChatStream}, {"maple", "m", mapleToolStream},
	} {
		t.Run("reject for "+tc.provider, func(t *testing.T) {
			start := strings.Replace(text, `{`, `{"model":"`+tc.model+`",`, 1)
			end := strings.Replace(stop, `{`, `{"model":"`+tc.model+`",`, 1)
			trailer := change(`"model":"m"`, `"model":"`+tc.model+`"`)
			usage := strings.Replace(trailer, `[{"index":0,"delta":{},"finish_reason":null}]`, `[]`, 1)
			if _, err := runForModel(tc.provider, tc.model, tc.policy, data(start, end, usage)...); err != nil {
				t.Fatalf("rejected the ordinary trailer: %v", err)
			}
			if out, err := runForModel(tc.provider, tc.model, tc.policy, data(start, end, trailer)...); err == nil || strings.Contains(out, "event: message_stop") {
				t.Fatal("accepted the empty-choice trailer")
			}
		})
	}
}

// TestTranslateOpenAIStreamRelaysUsage locks in the usage relay: the
// final stream_options.include_usage chunk (choices: []) from an OpenAI-
// compatible upstream must land on the synthetic message_delta so the
// adapter can bill REAL token counts instead of chars/4 estimates. The
// pre-fix behavior silently skipped usage-only chunks (len(choices)==0)
// — exactly why reasoning models' hidden tokens were never billed.
func TestTranslateOpenAIStreamRelaysUsage(t *testing.T) {
	upstream := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"Hello"},"finish_reason":null}]}`,
		`data: {"choices":[{"delta":{},"finish_reason":"stop"}]}`,
		`data: {"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":907,"total_tokens":919,"completion_tokens_details":{"reasoning_tokens":880}}}`,
		`data: [DONE]`,
		``,
	}, "\n")

	var out bytes.Buffer
	if err := translateOpenAIStreamToAnthropic(strings.NewReader(upstream), &out); err != nil {
		t.Fatalf("translateOpenAIStreamToAnthropic: %v", err)
	}

	body := out.String()
	if !strings.Contains(body, `"text":"Hello"`) {
		t.Fatalf("content delta lost: %s", body)
	}
	deltaLine := ""
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "data: ") && strings.Contains(line, `"message_delta"`) {
			deltaLine = strings.TrimPrefix(line, "data: ")
		}
	}
	if deltaLine == "" {
		t.Fatalf("no message_delta in output: %s", body)
	}
	var delta struct {
		Usage map[string]int `json:"usage"`
	}
	if err := json.Unmarshal([]byte(deltaLine), &delta); err != nil {
		t.Fatalf("unmarshal message_delta %q: %v", deltaLine, err)
	}
	if delta.Usage["input_tokens"] != 12 || delta.Usage["output_tokens"] != 907 || delta.Usage["reasoning_tokens"] != 880 {
		t.Fatalf("relayed usage = %#v, want 12/907/880", delta.Usage)
	}
}

func TestTranslateOpenAIStreamRelaysActualServiceTier(t *testing.T) {
	upstream := strings.Join([]string{
		`data: {"service_tier":"default","choices":[{"delta":{"content":"PONG"},"finish_reason":"stop"}]}`,
		`data: {"service_tier":"default","choices":[],"usage":{"prompt_tokens":7,"completion_tokens":2,"total_tokens":9}}`,
		`data: [DONE]`,
		``,
	}, "\n")

	var out bytes.Buffer
	if err := translateOpenAIStreamToAnthropic(strings.NewReader(upstream), &out); err != nil {
		t.Fatalf("translateOpenAIStreamToAnthropic: %v", err)
	}
	if !strings.Contains(out.String(), `"service_tier":"default"`) {
		t.Fatalf("actual service tier not relayed: %s", out.String())
	}
}

// Perplexity Sonar places source provenance beside choices. The provider
// repeats these fields on streamed chunks, so the OpenAI-to-Anthropic
// normalization boundary must retain them for the public response adapter.
func TestTranslateOpenAIStreamRelaysCitationsAndSearchResults(t *testing.T) {
	upstream := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"The current answer[1]."},"finish_reason":null}],"citations":["https://gov.example/current"],"search_results":[{"title":"Official current page","url":"https://gov.example/current","date":"2026-08-29","snippet":"Current official information."}]}`,
		`data: {"choices":[{"delta":{},"finish_reason":"stop"}],"citations":["https://gov.example/current"]}`,
		`data: [DONE]`,
		``,
	}, "\n")

	var out bytes.Buffer
	if err := translateOpenAIStreamToAnthropic(strings.NewReader(upstream), &out); err != nil {
		t.Fatalf("translateOpenAIStreamToAnthropic: %v", err)
	}
	body := out.String()
	for _, want := range []string{
		`"trustedrouter_citations":["https://gov.example/current"]`,
		`"title":"Official current page"`,
		`"snippet":"Current official information."`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("provider provenance lost; missing %s in translated stream: %s", want, body)
		}
	}
}

func TestTranslateOpenAIStreamInfersUnclassifiedReasoningFromTotalTokens(t *testing.T) {
	upstream := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"PONG"},"finish_reason":"stop"}]}`,
		`data: {"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":2,"total_tokens":93}}`,
		`data: [DONE]`,
		``,
	}, "\n")

	var out bytes.Buffer
	if err := translateOpenAIStreamToAnthropic(strings.NewReader(upstream), &out); err != nil {
		t.Fatalf("translateOpenAIStreamToAnthropic: %v", err)
	}

	body := out.String()
	for _, want := range []string{
		`"input_tokens":7`,
		`"output_tokens":86`,
		`"reasoning_tokens":84`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %s in translated usage: %s", want, body)
		}
	}
}

// TestTranslateOpenAIStreamRelaysCachedTokens: OpenAI-style automatic
// prompt caching reports prompt_tokens_details.cached_tokens; it must
// relay as cache_read_input_tokens on the synthetic message_delta.
func TestTranslateOpenAIStreamRelaysCachedTokens(t *testing.T) {
	upstream := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"Hi"},"finish_reason":"stop"}]}`,
		`data: {"choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":5,"total_tokens":1005,"prompt_tokens_details":{"cached_tokens":900}}}`,
		`data: [DONE]`,
		``,
	}, "\n")
	var out bytes.Buffer
	if err := translateOpenAIStreamToAnthropic(strings.NewReader(upstream), &out); err != nil {
		t.Fatalf("translateOpenAIStreamToAnthropic: %v", err)
	}
	if !strings.Contains(out.String(), `"cache_read_input_tokens":900`) {
		t.Fatalf("cached_tokens not relayed: %s", out.String())
	}
}

// TestTranslateOpenAIStreamNoUsageOmitsUsage: upstreams that never report
// usage produce a bare message_delta — the adapter then falls back to
// estimates, same as before this feature.
func TestTranslateOpenAIStreamNoUsageOmitsUsage(t *testing.T) {
	upstream := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"Hi"},"finish_reason":"stop"}]}`,
		`data: [DONE]`,
		``,
	}, "\n")
	var out bytes.Buffer
	if err := translateOpenAIStreamToAnthropic(strings.NewReader(upstream), &out); err != nil {
		t.Fatalf("translateOpenAIStreamToAnthropic: %v", err)
	}
	if strings.Contains(out.String(), `"usage"`) {
		t.Fatalf("usage present without upstream usage: %s", out.String())
	}
}

func TestTranslateOpenAIStreamMapsContentFilterToInternalStopReason(t *testing.T) {
	upstream := strings.Join([]string{
		`data: {"choices":[{"delta":{},"finish_reason":"content_filter"}]}`,
		`data: [DONE]`,
		``,
	}, "\n")
	var out bytes.Buffer
	if err := translateOpenAIStreamToAnthropic(strings.NewReader(upstream), &out); err != nil {
		t.Fatalf("translateOpenAIStreamToAnthropic: %v", err)
	}
	if !strings.Contains(out.String(), `"stop_reason":"`+qtypes.SyntheticStopReasonContentFilter+`"`) {
		t.Fatalf("content_filter marker not mapped: %s", out.String())
	}
}

func TestTranslateOpenAIStreamPreservesReasoningContentAsThinking(t *testing.T) {
	upstream := strings.Join([]string{
		`data: {"choices":[{"delta":{"reasoning_content":"think first"},"finish_reason":null}]}`,
		`data: {"choices":[{"delta":{"content":"answer"},"finish_reason":"stop"}]}`,
		`data: [DONE]`,
		``,
	}, "\n")
	var out bytes.Buffer
	if err := translateOpenAIStreamToAnthropic(strings.NewReader(upstream), &out); err != nil {
		t.Fatalf("translateOpenAIStreamToAnthropic: %v", err)
	}
	body := out.String()
	if !strings.Contains(body, `"type":"thinking"`) || !strings.Contains(body, `"thinking":"think first"`) || !strings.Contains(body, `"type":"thinking_delta"`) {
		t.Fatalf("reasoning_content was not preserved as thinking: %s", body)
	}
	if !strings.Contains(body, `"type":"text_delta"`) || !strings.Contains(body, `"text":"answer"`) {
		t.Fatalf("visible content lost: %s", body)
	}
	if strings.Contains(body, `"type":"text_delta","text":"think first"`) {
		t.Fatalf("reasoning_content leaked into visible text: %s", body)
	}
}

func TestTranslateMuseStreamKeepsVisibleTextAndDropsEncryptedReasoning(t *testing.T) {
	upstream := strings.Join([]string{
		`data: {"choices":[{"delta":{"reasoning_details":[{"type":"reasoning.encrypted","data":"TOP_SECRET_BLOB"}]},"finish_reason":null}]}`,
		`data: {"choices":[{"delta":{"content":"PONG"},"finish_reason":"stop"}]}`,
		`data: {"choices":[],"usage":{"prompt_tokens":169,"completion_tokens":110,"total_tokens":279,"prompt_tokens_details":{"cached_tokens":165},"completion_tokens_details":{"reasoning_tokens":98}}}`,
		`data: [DONE]`,
		``,
	}, "\n")

	var out bytes.Buffer
	if err := translateOpenAIStreamToAnthropic(strings.NewReader(upstream), &out); err != nil {
		t.Fatalf("translateOpenAIStreamToAnthropic: %v", err)
	}
	body := out.String()
	if !strings.Contains(body, `"text":"PONG"`) {
		t.Fatalf("Muse visible content lost: %s", body)
	}
	if strings.Contains(body, "TOP_SECRET_BLOB") || strings.Contains(body, "reasoning.encrypted") {
		t.Fatalf("encrypted reasoning details leaked downstream: %s", body)
	}
	for _, want := range []string{
		`"input_tokens":169`,
		`"output_tokens":110`,
		`"cache_read_input_tokens":165`,
		`"reasoning_tokens":98`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %s in translated usage: %s", want, body)
		}
	}
}

// TestOpenAICompatibleRequestBody locks in the upstream request shape:
//  1. stream_options.include_usage is ALWAYS requested (feeds settlement
//     + the client-facing include_usage chunk);
//  2. max_tokens is OMITTED when the client never set one — forwarding
//     the adapter's required-for-Anthropic 4096 default truncated
//     reasoning models mid-think while the same prompt sent direct ran
//     to the provider's model-max default (the gateway-vs-direct
//     accounting discrepancy, 2026-06);
//  3. a client-set cap is still forwarded verbatim.
func TestOpenAICompatibleRequestBody(t *testing.T) {
	type captured struct {
		MaxTokens           *int `json:"max_tokens"`
		MaxCompletionTokens *int `json:"max_completion_tokens"`
		StreamOptions       *struct {
			IncludeUsage bool `json:"include_usage"`
		} `json:"stream_options"`
	}

	run := func(t *testing.T, body *qtypes.AnthropicMessagesRequest) captured {
		t.Helper()
		var got captured
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Errorf("decode upstream body: %v", err)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		}))
		defer server.Close()

		req := &qtypes.OpenAIChatRequest{Model: "xiaomi/mimo-v2.5-pro"}
		var out bytes.Buffer
		err := invokeOpenAICompatibleStreamingWithClient(
			context.Background(),
			server.Client(),
			"xiaomi",
			server.URL,
			"test-key",
			req,
			body,
			&out,
			"",
		)
		if err != nil {
			t.Fatalf("invokeOpenAICompatibleStreamingWithClient: %v", err)
		}
		return got
	}

	t.Run("default max_tokens omitted, stream_options sent", func(t *testing.T) {
		got := run(t, &qtypes.AnthropicMessagesRequest{
			Messages:          []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}},
			MaxTokens:         4096, // adapter default — required by Anthropic wire, NOT client intent
			MaxTokensExplicit: false,
		})
		if got.MaxTokens != nil || got.MaxCompletionTokens != nil {
			t.Fatalf("max_tokens forwarded despite client omitting it: %#v", got)
		}
		if got.StreamOptions == nil || !got.StreamOptions.IncludeUsage {
			t.Fatalf("stream_options.include_usage not requested: %#v", got.StreamOptions)
		}
	})

	t.Run("explicit max_tokens forwarded", func(t *testing.T) {
		got := run(t, &qtypes.AnthropicMessagesRequest{
			Messages:          []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}},
			MaxTokens:         123,
			MaxTokensExplicit: true,
		})
		if got.MaxTokens == nil || *got.MaxTokens != 123 {
			t.Fatalf("explicit max_tokens not forwarded: %#v", got)
		}
	})
}

func TestOpenAIStreamUsageCachedTokensPrecedence(t *testing.T) {
	cases := []struct {
		name  string
		usage openAIStreamUsage
		want  int
	}{
		{"openai standard nested", openAIStreamUsage{PromptTokensDetails: &openAIPromptTokenDetails{CachedTokens: 100}}, 100},
		{"moonshot kimi top-level cached_tokens", openAIStreamUsage{CachedTokensTop: 200}, 200},
		{"deepseek prompt_cache_hit_tokens", openAIStreamUsage{PromptCacheHitTokens: 300}, 300},
		{"standard wins over fallbacks", openAIStreamUsage{PromptTokensDetails: &openAIPromptTokenDetails{CachedTokens: 1}, CachedTokensTop: 2, PromptCacheHitTokens: 3}, 1},
		{"none reported", openAIStreamUsage{PromptTokens: 50}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.usage.cachedTokens(); got != tc.want {
				t.Fatalf("cachedTokens() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestOpenAIStreamUsageIncludesSakanaOrchestrationTokens(t *testing.T) {
	usage := openAIStreamUsage{
		PromptTokens:     5,
		CompletionTokens: 22,
		// Sakana documents total_tokens as including orchestration even though
		// its live Chat API excluded it in captures on 2026-08-23. Exercise the
		// documented convention here so orchestration input cannot become output.
		TotalTokens: 1327,
		PromptTokensDetails: &openAIPromptTokenDetails{
			CachedTokens:                   2,
			OrchestrationInputTokens:       1260,
			OrchestrationInputCachedTokens: 1200,
		},
		CompletionTokensDetails: &openAIStreamUsageDetails{
			ReasoningTokens:           3,
			OrchestrationOutputTokens: 40,
		},
	}

	if got := usage.inputTokens(); got != 1265 {
		t.Fatalf("inputTokens() = %d, want 1265", got)
	}
	if got := usage.cachedTokens(); got != 1202 {
		t.Fatalf("cachedTokens() = %d, want 1202", got)
	}
	if got := usage.outputTokens(); got != 62 {
		t.Fatalf("outputTokens() = %d, want 62", got)
	}
	if got := usage.reasoningTokens(); got != 3 {
		t.Fatalf("reasoningTokens() = %d, want 3", got)
	}
}

func TestOpenAIStreamUsageMatchesLiveSakanaChatConvention(t *testing.T) {
	// Metadata-only fixture captured from a live streaming fugu-ultra-v1.1
	// response on 2026-08-23. Chat total_tokens excludes the separately billable
	// orchestration counters, and both cache fields are subsets of their inputs.
	usage := openAIStreamUsage{
		PromptTokens:     6,
		CompletionTokens: 22,
		TotalTokens:      28,
		PromptTokensDetails: &openAIPromptTokenDetails{
			CachedTokens:                   3,
			OrchestrationInputTokens:       1260,
			OrchestrationInputCachedTokens: 1260,
		},
		CompletionTokensDetails: &openAIStreamUsageDetails{},
	}

	if got := usage.inputTokens(); got != 1266 {
		t.Fatalf("inputTokens() = %d, want 1266", got)
	}
	if got := usage.cachedTokens(); got != 1263 {
		t.Fatalf("cachedTokens() = %d, want 1263", got)
	}
	if got := usage.outputTokens(); got != 22 {
		t.Fatalf("outputTokens() = %d, want 22", got)
	}
	if got := usage.reasoningTokens(); got != 0 {
		t.Fatalf("reasoningTokens() = %d, want 0", got)
	}
}

func TestOpenAIStreamUsageConservativelyCountsMalformedCachedOrchestrationTokens(t *testing.T) {
	usage := openAIStreamUsage{
		PromptTokens: 5,
		PromptTokensDetails: &openAIPromptTokenDetails{
			CachedTokens:                   4,
			OrchestrationInputCachedTokens: 100,
		},
	}
	if got := usage.inputTokens(); got != 105 {
		t.Fatalf("inputTokens() = %d, want conservative parent count 105", got)
	}
	if got := usage.cachedTokens(); got != 104 {
		t.Fatalf("cachedTokens() = %d, want 104", got)
	}
}

func TestOpenAIStreamUsageDoesNotCallOrchestrationOutputReasoning(t *testing.T) {
	usage := openAIStreamUsage{
		PromptTokens:     5,
		CompletionTokens: 22,
		TotalTokens:      67,
		CompletionTokensDetails: &openAIStreamUsageDetails{
			OrchestrationOutputTokens: 40,
		},
	}
	if got := usage.outputTokens(); got != 62 {
		t.Fatalf("outputTokens() = %d, want 62", got)
	}
	if got := usage.reasoningTokens(); got != 0 {
		t.Fatalf("reasoningTokens() = %d, want 0", got)
	}
}

func TestOpenAIStreamUsageMalformedOrchestrationPreservesBillingBasis(t *testing.T) {
	usage := openAIStreamUsage{
		PromptTokens:     5,
		CompletionTokens: 22,
		TotalTokens:      27,
		PromptTokensDetails: &openAIPromptTokenDetails{
			CachedTokens:                   7,
			OrchestrationInputTokens:       -100,
			OrchestrationInputCachedTokens: -50,
		},
		CompletionTokensDetails: &openAIStreamUsageDetails{OrchestrationOutputTokens: -40},
	}
	if got := usage.inputTokens(); got != 7 {
		t.Fatalf("inputTokens() = %d, want 7", got)
	}
	if got := usage.reasoningTokens(); got != 0 {
		t.Fatalf("reasoningTokens() = %d, want 0", got)
	}
	usage.PromptTokensDetails.OrchestrationInputCachedTokens = 100
	if got := usage.priceTierInputTokens(); got != 7 {
		t.Fatalf("priceTierInputTokens() = %d, want 7", got)
	}
}

func TestTranslateOpenAIStreamSurfacesSakanaOrchestrationUsage(t *testing.T) {
	var out bytes.Buffer
	in := "data: " + `{"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":22,"total_tokens":1327,"prompt_tokens_details":{"cached_tokens":2,"orchestration_input_tokens":1260,"orchestration_input_cached_tokens":1200},"completion_tokens_details":{"reasoning_tokens":3,"orchestration_output_tokens":40}}}` + "\n\ndata: [DONE]\n\n"
	if err := translateOpenAIStreamToAnthropic(strings.NewReader(in), &out); err != nil {
		t.Fatalf("translate: %v", err)
	}
	for _, want := range []string{
		`"input_tokens":1265`,
		`"output_tokens":62`,
		`"cache_read_input_tokens":1202`,
		`"price_tier_input_tokens":5`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %s in output: %s", want, out.String())
		}
	}
}

// DeepSeek (prompt_cache_hit_tokens) and Moonshot/Kimi (top-level cached_tokens)
// report cache hits in non-OpenAI-standard fields; both must surface as
// cache_read_input_tokens in the translated Anthropic stream.
func TestTranslateOpenAIStreamSurfacesNonStandardCacheFields(t *testing.T) {
	cases := []struct{ name, chunk, wantSub string }{
		{"deepseek", `{"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":80,"completion_tokens":5,"prompt_cache_hit_tokens":64}}`, `"cache_read_input_tokens":64`},
		{"kimi", `{"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":80,"completion_tokens":5,"cached_tokens":70}}`, `"cache_read_input_tokens":70`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			in := "data: " + tc.chunk + "\n\ndata: [DONE]\n\n"
			if err := translateOpenAIStreamToAnthropic(strings.NewReader(in), &out); err != nil {
				t.Fatalf("translate: %v", err)
			}
			if !strings.Contains(out.String(), tc.wantSub) {
				t.Fatalf("missing %s in output: %s", tc.wantSub, out.String())
			}
		})
	}
}

// What a source says has a limit. No character is broken at it.
func TestLongSourceTextsEndWithAWholeCharacter(t *testing.T) {
	long := strings.Repeat("語", 3000) // of three bytes
	results := mergeProviderSearchResults(nil, []qtypes.ProviderSearchResult{{
		URL: "https://example.com/", Title: long, Date: long, LastUpdated: long, Snippet: long, Source: long,
	}})
	if len(results) != 1 {
		t.Fatalf("results = %#v", results)
	}
	for limit, texts := range map[int][]string{
		64: {results[0].Source}, 128: {results[0].Date, results[0].LastUpdated}, 512: {results[0].Title}, 8192: {results[0].Snippet},
	} {
		for _, text := range texts {
			if text != long[:limit/3*3] {
				t.Errorf("limit %d gives %d bytes that end with %q", limit, len(text), text[len(text)-3:])
			}
		}
	}
}

// An address is cut, too, but to the byte: two sources stay two if theirs differ up to
// the limit.
func TestSourcesWithLongAddressesStayApart(t *testing.T) {
	first := "https://example.com/?q=" + strings.Repeat("a", 4072) // a byte less than the limit
	citations := mergeProviderCitations([]string{first + "語"}, []string{first, "https://example.org/"})
	results := mergeProviderSearchResults(nil, []qtypes.ProviderSearchResult{{URL: first + "語"}, {URL: first}})
	if len(citations) != 3 || len(citations[0]) != 4096 || citations[1] != first || citations[2] != "https://example.org/" || len(results) != 2 || len(results[0].URL) != 4096 || results[1].URL != first {
		t.Fatalf("%d citations and %d results", len(citations), len(results))
	}
}
