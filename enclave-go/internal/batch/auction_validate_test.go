package batch

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestAuctionPoolBlockValidForms(t *testing.T) {
	t.Parallel()

	priceCases := []struct {
		raw     string
		wantBPS int
	}{
		{"85%", 8500},
		{"100%", 10000},
		{"112.5%", 11250},
		{"0.01%", 1},
		{"10000%", 1_000_000},
		{"10000.00%", 1_000_000},
		{"0.1%", 10},
		{"50.25%", 5025},
	}
	for _, tc := range priceCases {
		t.Run("price_"+tc.raw, func(t *testing.T) {
			t.Parallel()
			body := fmt.Sprintf(
				`{"endpoint":"/v1/chat/completions","model":"professional","pool":{"max_price":%q,"finish_within":"4h"},"requests":[{"custom_id":"r1","body":{"messages":[{"role":"user","content":"hi"}]}}]}`,
				tc.raw,
			)
			req, apiErr := parseCreate([]byte(body), true)
			if apiErr != nil {
				t.Fatalf("parseCreate(%q): %#v", tc.raw, apiErr)
			}
			if req.pool == nil || req.pool.LimitBPS != tc.wantBPS || req.pool.MaxPrice != tc.raw {
				t.Fatalf("pool = %#v, want LimitBPS=%d MaxPrice=%q", req.pool, tc.wantBPS, tc.raw)
			}
			if req.pool.OnDeadline != "spot" {
				t.Fatalf("default on_deadline = %q, want spot", req.pool.OnDeadline)
			}
		})
	}

	durationCases := []struct {
		raw         string
		onDeadline  string
		wantSecs    int
		wantInstant bool
	}{
		{"60s", "cancel", 60, false},
		{"1m", "cancel", 60, false},
		{"4h", "cancel", 14400, false},
		{"28d", "cancel", 2_419_200, false},
		{"2419200s", "cancel", 2_419_200, false},
		// An Instant batch may only fall back to spot (refusals below).
		{"instant", "spot", 60, true},
	}
	for _, tc := range durationCases {
		t.Run("duration_"+tc.raw, func(t *testing.T) {
			t.Parallel()
			body := fmt.Sprintf(
				`{"endpoint":"/v1/responses","model":"advanced","pool":{"max_price":"90%%","finish_within":%q,"on_deadline":%q},"requests":[{"custom_id":"r1","body":{"input":"hi"}}]}`,
				tc.raw, tc.onDeadline,
			)
			req, apiErr := parseCreate([]byte(body), true)
			if apiErr != nil {
				t.Fatalf("parseCreate(%q): %#v", tc.raw, apiErr)
			}
			if req.pool == nil || req.pool.LifetimeSeconds != tc.wantSecs || req.pool.Instant != tc.wantInstant || req.pool.FinishWithin != tc.raw || req.pool.OnDeadline != tc.onDeadline {
				t.Fatalf("pool = %#v, want LifetimeSeconds=%d Instant=%t FinishWithin=%q OnDeadline=%s", req.pool, tc.wantSecs, tc.wantInstant, tc.raw, tc.onDeadline)
			}
		})
	}

	t.Run("instant_defaults_and_open_privacy", func(t *testing.T) {
		t.Parallel()
		body := `{"endpoint":"/v1/chat/completions","model":"professional","pool":{"max_price":"85%","finish_within":"instant","min_privacy":"open"},"requests":[{"custom_id":"r1","body":{"messages":[{"role":"user","content":"hi"}]}}]}`
		req, apiErr := parseCreate([]byte(body), true)
		if apiErr != nil {
			t.Fatalf("parseCreate(instant open): %#v", apiErr)
		}
		if req.pool == nil || !req.pool.Instant || req.pool.LifetimeSeconds != 60 ||
			req.pool.FinishWithin != "instant" || req.pool.OnDeadline != "spot" || req.pool.MinPrivacy != "open" {
			t.Fatalf("pool = %#v", req.pool)
		}
	})

	// pool may appear in any position before requests; all 3 endpoints and 3 grades pass.
	positions := []struct {
		name string
		raw  string
	}{
		{
			"pool first",
			`{"pool":{"max_price":"85%","finish_within":"1h","on_deadline":"spot"},"endpoint":"/v1/chat/completions","model":"efficient","requests":[{"custom_id":"r1","body":{"messages":[{"role":"user","content":"hi"}]}}]}`,
		},
		{
			"pool between endpoint and model",
			`{"endpoint":"/v1/messages","pool":{"max_price":"85%","finish_within":"1h"},"model":"professional","requests":[{"custom_id":"r1","body":{"messages":[{"role":"user","content":"hi"}]}}]}`,
		},
		{
			"pool between model and requests",
			`{"endpoint":"/v1/responses","model":"advanced","pool":{"max_price":"85%","finish_within":"1h"},"requests":[{"custom_id":"r1","body":{"input":"hi"}}]}`,
		},
	}
	for _, tc := range positions {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, apiErr := parseCreate([]byte(tc.raw), true)
			if apiErr != nil {
				t.Fatalf("parseCreate(%s): %#v", tc.name, apiErr)
			}
			if req.pool == nil {
				t.Fatalf("expected non-nil pool for %s", tc.name)
			}
		})
	}
}

func TestAuctionPoolBlockInvalidForms(t *testing.T) {
	t.Parallel()

	const validReq = `[{"custom_id":"r1","body":{"messages":[{"role":"user","content":"hi"}]}}]`
	wrapPool := func(poolJSON string) string {
		return fmt.Sprintf(`{"endpoint":"/v1/chat/completions","model":"professional","pool":%s,"requests":%s}`, poolJSON, validReq)
	}

	tests := []struct {
		name        string
		body        string
		wantParam   string
		wantMsgPart string
	}{
		{"price 0%", wrapPool(`{"max_price":"0%","finish_within":"1h"}`), "pool.max_price", ""},
		{"price 0.00%", wrapPool(`{"max_price":"0.00%","finish_within":"1h"}`), "pool.max_price", ""},
		{"price 10000.01%", wrapPool(`{"max_price":"10000.01%","finish_within":"1h"}`), "pool.max_price", ""},
		{"price huge overflow", wrapPool(`{"max_price":"999999999999999999999999%","finish_within":"1h"}`), "pool.max_price", ""},
		{"price missing percent", wrapPool(`{"max_price":"85","finish_within":"1h"}`), "pool.max_price", ""},
		{"price three decimals", wrapPool(`{"max_price":"85.123%","finish_within":"1h"}`), "pool.max_price", ""},
		{"price scientific", wrapPool(`{"max_price":"1e2%","finish_within":"1h"}`), "pool.max_price", ""},
		{"price leading space", wrapPool(`{"max_price":" 85%","finish_within":"1h"}`), "pool.max_price", ""},
		{"price trailing dot", wrapPool(`{"max_price":"85.%","finish_within":"1h"}`), "pool.max_price", ""},
		{"price leading dot", wrapPool(`{"max_price":".5%","finish_within":"1h"}`), "pool.max_price", ""},
		{"price negative", wrapPool(`{"max_price":"-10%","finish_within":"1h"}`), "pool.max_price", ""},
		{"price number type", wrapPool(`{"max_price":85,"finish_within":"1h"}`), "pool.max_price", ""},
		{"price null type", wrapPool(`{"max_price":null,"finish_within":"1h"}`), "pool.max_price", ""},
		{"price missing", wrapPool(`{"finish_within":"1h"}`), "pool.max_price", ""},
		{"duration 59s", wrapPool(`{"max_price":"85%","finish_within":"59s"}`), "pool.finish_within", "instant"},
		{"duration 29d", wrapPool(`{"max_price":"85%","finish_within":"29d"}`), "pool.finish_within", "28 days"},
		{"duration 2419201s", wrapPool(`{"max_price":"85%","finish_within":"2419201s"}`), "pool.finish_within", "28 days"},
		{"duration huge overflow", wrapPool(`{"max_price":"85%","finish_within":"9999999999999999999999d"}`), "pool.finish_within", "28 days"},
		{"duration 0s", wrapPool(`{"max_price":"85%","finish_within":"0s"}`), "pool.finish_within", "instant"},
		{"duration 0h", wrapPool(`{"max_price":"85%","finish_within":"0h"}`), "pool.finish_within", "instant"},
		{"duration 1w", wrapPool(`{"max_price":"85%","finish_within":"1w"}`), "pool.finish_within", "instant"},
		{"duration float", wrapPool(`{"max_price":"85%","finish_within":"1.5h"}`), "pool.finish_within", "instant"},
		{"duration leading space", wrapPool(`{"max_price":"85%","finish_within":" 1h"}`), "pool.finish_within", "instant"},
		{"duration empty", wrapPool(`{"max_price":"85%","finish_within":""}`), "pool.finish_within", "instant"},
		{"duration Instant capitalized", wrapPool(`{"max_price":"85%","finish_within":"Instant"}`), "pool.finish_within", "instant"},
		{"duration instant trailing space", wrapPool(`{"max_price":"85%","finish_within":"instant "}`), "pool.finish_within", "instant"},
		{"duration instant leading space", wrapPool(`{"max_price":"85%","finish_within":" instant"}`), "pool.finish_within", "instant"},
		{"duration instants", wrapPool(`{"max_price":"85%","finish_within":"instants"}`), "pool.finish_within", "instant"},
		{"duration number type", wrapPool(`{"max_price":"85%","finish_within":60}`), "pool.finish_within", ""},
		{"duration null type", wrapPool(`{"max_price":"85%","finish_within":null}`), "pool.finish_within", ""},
		{"duration missing", wrapPool(`{"max_price":"85%"}`), "pool.finish_within", ""},
		{"on_deadline invalid", wrapPool(`{"max_price":"85%","finish_within":"1h","on_deadline":"retry"}`), "pool.on_deadline", ""},
		{"on_deadline empty", wrapPool(`{"max_price":"85%","finish_within":"1h","on_deadline":""}`), "pool.on_deadline", ""},
		{"on_deadline null", wrapPool(`{"max_price":"85%","finish_within":"1h","on_deadline":null}`), "pool.on_deadline", ""},
		{"on_deadline number", wrapPool(`{"max_price":"85%","finish_within":"1h","on_deadline":1}`), "pool.on_deadline", ""},
		{"instant with cancel", wrapPool(`{"max_price":"85%","finish_within":"instant","on_deadline":"cancel"}`), "pool.on_deadline", `must be "spot" when pool.finish_within is "instant"`},
		{"instant with cancel named first", wrapPool(`{"on_deadline":"cancel","min_privacy":"open","max_price":"85%","finish_within":"instant"}`), "pool.on_deadline", `must be "spot"`},
		{"repeated key", wrapPool(`{"max_price":"85%","max_price":"90%","finish_within":"1h"}`), "pool.max_price", ""},
		{"unknown key", wrapPool(`{"max_price":"85%","finish_within":"1h","extra":"x"}`), "pool.extra", ""},
		{"pool null", wrapPool(`null`), "pool", ""},
		{"pool array", wrapPool(`[]`), "pool", ""},
		{"pool string", wrapPool(`"fast"`), "pool", ""},
		{
			"pool after requests",
			fmt.Sprintf(`{"endpoint":"/v1/chat/completions","model":"professional","requests":%s,"pool":{"max_price":"85%%","finish_within":"1h"}}`, validReq),
			"pool",
			"",
		},
		{
			"embeddings endpoint",
			`{"endpoint":"/v1/embeddings","model":"professional","pool":{"max_price":"85%","finish_within":"1h"},"requests":[{"custom_id":"r1","body":{"input":"hi"}}]}`,
			"endpoint",
			"",
		},
		{
			"model not a grade",
			`{"endpoint":"/v1/chat/completions","model":"openai/gpt-4o","pool":{"max_price":"85%","finish_within":"1h"},"requests":[{"custom_id":"r1","body":{"messages":[{"role":"user","content":"hi"}]}}]}`,
			"model",
			"",
		},
		{
			"grade with whitespace",
			`{"endpoint":"/v1/chat/completions","model":" professional ","pool":{"max_price":"85%","finish_within":"1h"},"requests":[{"custom_id":"r1","body":{"messages":[{"role":"user","content":"hi"}]}}]}`,
			"model",
			"",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, apiErr := parseCreate([]byte(tc.body), true)
			if apiErr == nil {
				t.Fatalf("expected 400 for %s, got nil error", tc.name)
			}
			if apiErr.Status != 400 {
				t.Fatalf("status = %d, want 400 (err=%#v)", apiErr.Status, apiErr)
			}
			if apiErr.Type != "invalid_request_error" {
				t.Fatalf("type = %q, want invalid_request_error", apiErr.Type)
			}
			if apiErr.Param != tc.wantParam {
				t.Fatalf("param = %q, want %q (message=%q)", apiErr.Param, tc.wantParam, apiErr.Message)
			}
			if tc.wantMsgPart != "" && !strings.Contains(apiErr.Message, tc.wantMsgPart) {
				t.Fatalf("message = %q, want substring %q", apiErr.Message, tc.wantMsgPart)
			}
		})
	}
}

func TestAuctionRequestRulesRefusalsAndAllowed(t *testing.T) {
	t.Parallel()

	// Put the failing item at index 1 with a distinct custom_id so every
	// refusal proves both the index and the custom_id are named.
	makeBatch := func(endpoint, secondBody string) []byte {
		firstBody := `{"messages":[{"role":"user","content":"ok"}]}`
		if endpoint == "/v1/responses" {
			firstBody = `{"input":"ok"}`
		}
		return []byte(fmt.Sprintf(
			`{"endpoint":%q,"model":"professional","pool":{"max_price":"85%%","finish_within":"2h"},"requests":[{"custom_id":"good-0","body":%s},{"custom_id":"bad-item-1","body":%s}]}`,
			endpoint, firstBody, secondBody,
		))
	}

	refused := []struct {
		name            string
		endpoint        string
		body            string
		wantParamPrefix string
	}{
		{"provider object", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"provider":{"order":["chutes"]}}`, "requests[1].body.provider"},
		{"models array", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"models":["a/b"]}`, "requests[1].body.models"},
		{"plugins", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"plugins":[{"id":"web"}]}`, "requests[1].body.plugins"},
		{"web_search_options", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"web_search_options":{}}`, "requests[1].body.web_search_options"},
		{"audio top-level key", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"audio":{"voice":"alloy"}}`, "requests[1].body.audio"},
		{"n equals 2", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"n":2}`, "requests[1].body.n"},
		{"n equals 0", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"n":0}`, "requests[1].body.n"},
		{"n is string", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"n":"1"}`, "requests[1].body.n"},
		{"modalities audio", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"modalities":["text","audio"]}`, "requests[1].body.modalities"},
		{"modalities empty", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"modalities":[]}`, "requests[1].body.modalities"},
		{"non-function tool on chat", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search"}]}`, "requests[1].body.tools[0].type"},
		{"tool without type on chat", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"foo"}]}`, "requests[1].body.tools[0].type"},
		{"custom tool on chat", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"custom","name":"foo"}]}`, "requests[1].body.tools[0].type"},
		{"non-function tool on responses", "/v1/responses", `{"input":"hi","tools":[{"type":"web_search_preview"}]}`, "requests[1].body.tools[0].type"},
		{"non-function tool on messages", "/v1/messages", `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search_20250305","name":"web_search"}]}`, "requests[1].body.tools[0].type"},
		{"tool type given twice", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search","type":"function"}]}`, "requests[1].body.tools[0].type"},
		{"chat image_url part", "/v1/chat/completions", `{"messages":[{"role":"user","content":[{"type":"text","text":"look"},{"type":"image_url","image_url":{"url":"https://example.invalid/a.png"}}]}]}`, "requests[1].body"},
		{"responses input_image part", "/v1/responses", `{"input":[{"role":"user","content":[{"type":"input_text","text":"look"},{"type":"input_image","image_url":"https://example.invalid/a.png"}]}]}`, "requests[1].body"},
		{"messages image part", "/v1/messages", `{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://example.invalid/a.png"}}]}]}`, "requests[1].body"},
		{"input_audio part", "/v1/chat/completions", `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}]}]}`, "requests[1].body"},
		{"file part type", "/v1/chat/completions", `{"messages":[{"role":"user","content":[{"type":"file","file":{"filename":"a.pdf"}}]}]}`, "requests[1].body"},
		{"input_file part type", "/v1/responses", `{"input":[{"role":"user","content":[{"type":"input_file","file_url":"https://example.invalid/a.pdf"}]}]}`, "requests[1].body"},
		{"document part type", "/v1/messages", `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"AAAA"}}]}]}`, "requests[1].body"},
		{"member name file_id", "/v1/responses", `{"input":[{"role":"user","content":[{"type":"text","file_id":"file_123"}]}]}`, "requests[1].body"},
		{"member name file_data", "/v1/chat/completions", `{"messages":[{"role":"user","content":[{"type":"text","file_data":"AAAA"}]}]}`, "requests[1].body"},
		{"member name video_url", "/v1/chat/completions", `{"messages":[{"role":"user","content":[{"type":"text","video_url":"https://example.invalid/v.mp4"}]}]}`, "requests[1].body"},
		{"member name audio_url", "/v1/chat/completions", `{"messages":[{"role":"user","content":[{"type":"text","audio_url":"https://example.invalid/a.mp3"}]}]}`, "requests[1].body"},
		{"part type given twice, image first", "/v1/chat/completions", `{"messages":[{"role":"user","content":[{"type":"image","type":"text","text":"hi"}]}]}`, "requests[1].body"},
		{"unequal caps max_tokens vs max_completion_tokens", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":100,"max_completion_tokens":200}`, "requests[1].body.max_completion_tokens"},
		{"unequal caps max_tokens vs max_output_tokens", "/v1/responses", `{"input":"hi","max_tokens":100,"max_output_tokens":200}`, "requests[1].body.max_output_tokens"},
		{"cap of 0", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":0}`, "requests[1].body.max_tokens"},
		{"negative cap", "/v1/responses", `{"input":"hi","max_output_tokens":-5}`, "requests[1].body.max_output_tokens"},
		{"cap is string", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":"100"}`, "requests[1].body.max_tokens"},
		{"cap is float", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":10.5}`, "requests[1].body.max_tokens"},
		{"cap is null", "/v1/messages", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":null}`, "requests[1].body.max_tokens"},
	}

	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, apiErr := parseCreate(makeBatch(tc.endpoint, tc.body), true)
			if apiErr == nil {
				t.Fatalf("expected 400 for %s, got nil", tc.name)
			}
			if apiErr.Status != 400 {
				t.Fatalf("status = %d, want 400 (err=%#v)", apiErr.Status, apiErr)
			}
			if !strings.HasPrefix(apiErr.Param, tc.wantParamPrefix) {
				t.Fatalf("param = %q, want prefix %q", apiErr.Param, tc.wantParamPrefix)
			}
			if !strings.Contains(apiErr.Message, "bad-item-1") {
				t.Fatalf("message %q does not name custom_id bad-item-1", apiErr.Message)
			}
			if !strings.Contains(apiErr.Message, "1") {
				t.Fatalf("message %q does not name request index 1", apiErr.Message)
			}
		})
	}

	allowed := []struct {
		name     string
		endpoint string
		body     string
	}{
		{
			"chat text with function tool, n=1, modalities=text, equal caps",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}],"n":1,"modalities":["text"],"max_tokens":512,"max_completion_tokens":512,"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object","properties":{"q":{"type":"string"}}}}}]}`,
		},
		{
			"responses text with function tool",
			"/v1/responses",
			`{"input":[{"role":"user","content":[{"type":"input_text","text":"hello"}]}],"max_output_tokens":1024,"tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}]}`,
		},
		{
			"messages text with untyped, custom, and function tools",
			"/v1/messages",
			`{"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}],"max_tokens":256,"tools":[{"name":"untyped_tool","input_schema":{"type":"object"}},{"type":"custom","name":"custom_tool","input_schema":{"type":"object"}},{"type":"function","name":"fn_tool"}]}`,
		},
	}

	for _, tc := range allowed {
		t.Run("allowed_"+tc.name, func(t *testing.T) {
			t.Parallel()
			req, apiErr := parseCreate(makeBatch(tc.endpoint, tc.body), true)
			if apiErr != nil {
				t.Fatalf("unexpected error: %#v", apiErr)
			}
			if len(req.Requests) != 2 || len(req.auctionBounds) != 2 {
				t.Fatalf("requests=%d bounds=%d, want 2", len(req.Requests), len(req.auctionBounds))
			}
		})
	}
}

func TestAuctionRequestBoundsAndDefaultCaps(t *testing.T) {
	t.Parallel()

	tests := []struct {
		endpoint     string
		body         string
		wantCapField string
		wantCapValue int64
		wantAbsent   []string
	}{
		{
			endpoint:     "/v1/chat/completions",
			body:         `{"messages":[{"role":"user","content":"hello"}]}`,
			wantCapField: "max_tokens",
			wantCapValue: 4096,
			wantAbsent:   []string{"max_completion_tokens", "max_output_tokens"},
		},
		{
			endpoint:     "/v1/messages",
			body:         `{"messages":[{"role":"user","content":"hello"}]}`,
			wantCapField: "max_tokens",
			wantCapValue: 4096,
			wantAbsent:   []string{"max_completion_tokens", "max_output_tokens"},
		},
		{
			endpoint:     "/v1/responses",
			body:         `{"input":"hello"}`,
			wantCapField: "max_output_tokens",
			wantCapValue: 4096,
			wantAbsent:   []string{"max_tokens", "max_completion_tokens"},
		},
		{
			endpoint:     "/v1/chat/completions",
			body:         `{"messages":[{"role":"user","content":"hello"}],"max_completion_tokens":300}`,
			wantCapField: "max_completion_tokens",
			wantCapValue: 300,
			wantAbsent:   []string{"max_tokens", "max_output_tokens"},
		},
		{
			endpoint:     "/v1/responses",
			body:         `{"input":"hello","max_output_tokens":777}`,
			wantCapField: "max_output_tokens",
			wantCapValue: 777,
			wantAbsent:   []string{"max_tokens", "max_completion_tokens"},
		},
	}

	for _, tc := range tests {
		name := fmt.Sprintf("%s_%s_%d", tc.endpoint, tc.wantCapField, tc.wantCapValue)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw := fmt.Sprintf(
				`{"endpoint":%q,"model":"efficient","pool":{"max_price":"100%%","finish_within":"1h"},"requests":[{"custom_id":"item-0","body":%s}]}`,
				tc.endpoint, tc.body,
			)
			req, apiErr := parseCreate([]byte(raw), true)
			if apiErr != nil {
				t.Fatalf("parseCreate: %#v", apiErr)
			}
			storedBody := req.Requests[0].Body
			var decoded map[string]any
			if err := json.Unmarshal(storedBody, &decoded); err != nil {
				t.Fatalf("unmarshal stored body: %v", err)
			}
			if decoded["model"] != "efficient" {
				t.Fatalf("stored body model = %#v, want efficient", decoded["model"])
			}
			gotCap, ok := decoded[tc.wantCapField].(float64)
			if !ok || int64(gotCap) != tc.wantCapValue {
				t.Fatalf("stored body[%q] = %#v, want %d (body=%s)", tc.wantCapField, decoded[tc.wantCapField], tc.wantCapValue, string(storedBody))
			}
			for _, absent := range tc.wantAbsent {
				if _, exists := decoded[absent]; exists {
					t.Fatalf("stored body unexpectedly set %q: %s", absent, string(storedBody))
				}
			}
			wantBound := trustedrouter.AuctionRequestBound{int64(len(storedBody)), tc.wantCapValue}
			if req.auctionBounds[0] != wantBound {
				t.Fatalf("bound = %v, want %v (stored body=%s)", req.auctionBounds[0], wantBound, string(storedBody))
			}
		})
	}
}

func TestAuctionGradeSpellingsValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		model     string
		wantGrade string
	}{
		{"advanced", "advanced"},
		{"professional", "professional"},
		{"efficient", "efficient"},
		{"trustedrouter/advanced", "advanced"},
		{"trustedrouter/professional", "professional"},
		{"trustedrouter/efficient", "efficient"},
	} {
		t.Run("valid_"+tc.model, func(t *testing.T) {
			t.Parallel()
			raw := fmt.Sprintf(
				`{"endpoint":"/v1/chat/completions","model":%q,"pool":{"max_price":"85%%","finish_within":"1h"},"requests":[{"custom_id":"r0","body":{"messages":[{"role":"user","content":"hi"}]}},{"custom_id":"r1","body":{"model":%q,"messages":[{"role":"user","content":"hi"}]}}]}`,
				tc.model, tc.model,
			)
			req, apiErr := parseCreate([]byte(raw), true)
			if apiErr != nil {
				t.Fatalf("parseCreate(%q): %#v", tc.model, apiErr)
			}
			if req.Model != tc.model {
				t.Fatalf("req.Model = %q, want %q", req.Model, tc.model)
			}
			if req.pool == nil || req.pool.Grade != tc.wantGrade {
				t.Fatalf("req.pool = %#v, want Grade=%q", req.pool, tc.wantGrade)
			}
			for i, item := range req.Requests {
				var body map[string]any
				if err := json.Unmarshal(item.Body, &body); err != nil {
					t.Fatalf("item %d unmarshal: %v", i, err)
				}
				if body["model"] != tc.model {
					t.Fatalf("item %d stored model = %#v, want %q", i, body["model"], tc.model)
				}
			}
		})
	}

	// Request body model must equal batch model as sent (not the alternate spelling).
	for _, tc := range []struct {
		name       string
		batchModel string
		itemModel  string
	}{
		{"prefixed batch with bare item", "trustedrouter/professional", "professional"},
		{"bare batch with prefixed item", "professional", "trustedrouter/professional"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := fmt.Sprintf(
				`{"endpoint":"/v1/chat/completions","model":%q,"pool":{"max_price":"85%%","finish_within":"1h"},"requests":[{"custom_id":"r0","body":{"model":%q,"messages":[{"role":"user","content":"hi"}]}}]}`,
				tc.batchModel, tc.itemModel,
			)
			_, apiErr := parseCreate([]byte(raw), true)
			if apiErr == nil || apiErr.Status != 400 || apiErr.Code != "model_mismatch" {
				t.Fatalf("apiErr = %#v, want 400 model_mismatch", apiErr)
			}
		})
	}

	for _, bad := range []string{
		"trustedrouter/frontier",
		"Trustedrouter/professional",
		"trustedrouter/",
		" professional",
		"trustedrouter/professional ",
		"Professional",
		"professional-open",
		"trustedrouter/professional-open",
		"advanced-open",
		"trustedrouter/advanced-open",
		"efficient-open",
		"trustedrouter/efficient-open",
	} {
		t.Run("invalid_"+bad, func(t *testing.T) {
			t.Parallel()
			raw := fmt.Sprintf(
				`{"endpoint":"/v1/chat/completions","model":%q,"pool":{"max_price":"85%%","finish_within":"1h"},"requests":[{"custom_id":"r0","body":{"messages":[{"role":"user","content":"hi"}]}}]}`,
				bad,
			)
			_, apiErr := parseCreate([]byte(raw), true)
			if apiErr == nil || apiErr.Status != 400 || apiErr.Param != "model" {
				t.Fatalf("parseCreate(%q) = %#v, want 400 param=model", bad, apiErr)
			}
		})
	}
}

func TestAuctionPoolMinPrivacyValidation(t *testing.T) {
	t.Parallel()

	const reqs = `[{"custom_id":"r0","body":{"messages":[{"role":"user","content":"hi"}]}}]`
	wrap := func(poolJSON string) []byte {
		return []byte(fmt.Sprintf(`{"endpoint":"/v1/chat/completions","model":"professional","pool":%s,"requests":%s}`, poolJSON, reqs))
	}

	for _, tc := range []struct {
		name     string
		poolJSON string
		want     string
	}{
		{"absent defaults to confidential", `{"max_price":"85%","finish_within":"1h"}`, "confidential"},
		{"explicit confidential", `{"max_price":"85%","finish_within":"1h","min_privacy":"confidential"}`, "confidential"},
		{"explicit open", `{"max_price":"85%","finish_within":"1h","min_privacy":"open"}`, "open"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, apiErr := parseCreate(wrap(tc.poolJSON), true)
			if apiErr != nil {
				t.Fatalf("parseCreate: %#v", apiErr)
			}
			if req.pool == nil || req.pool.MinPrivacy != tc.want {
				t.Fatalf("min_privacy = %#v, want %q", req.pool, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		poolJSON string
	}{
		{"Open capitalized", `{"max_price":"85%","finish_within":"1h","min_privacy":"Open"}`},
		{"empty string", `{"max_price":"85%","finish_within":"1h","min_privacy":""}`},
		{"any", `{"max_price":"85%","finish_within":"1h","min_privacy":"any"}`},
		{"number 1", `{"max_price":"85%","finish_within":"1h","min_privacy":1}`},
		{"null", `{"max_price":"85%","finish_within":"1h","min_privacy":null}`},
		{"duplicate", `{"max_price":"85%","finish_within":"1h","min_privacy":"open","min_privacy":"confidential"}`},
	} {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, apiErr := parseCreate(wrap(tc.poolJSON), true)
			if apiErr == nil || apiErr.Status != 400 || apiErr.Type != "invalid_request_error" || apiErr.Param != "pool.min_privacy" {
				t.Fatalf("apiErr = %#v, want 400 invalid_request_error param=pool.min_privacy", apiErr)
			}
		})
	}
}

func TestAuctionOutputCapFieldsPerEndpoint(t *testing.T) {
	t.Parallel()

	endpoints := []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"}
	for _, ep := range endpoints {
		fields := AuctionOutputCapFields(ep)
		def := AuctionDefaultOutputCapField(ep)
		if len(fields) == 0 {
			t.Fatalf("AuctionOutputCapFields(%q) is empty", ep)
		}
		if def == "" {
			t.Fatalf("AuctionDefaultOutputCapField(%q) is empty", ep)
		}
		if !slices.Contains(fields, def) {
			t.Fatalf("AuctionDefaultOutputCapField(%q)=%q is not in AuctionOutputCapFields(%q)=%v", ep, def, ep, fields)
		}
	}

	// Returned slice must be a fresh copy (a change to it must not reach the original).
	copyFields := AuctionOutputCapFields("/v1/messages")
	copyFields[0] = "changed"
	if got := AuctionOutputCapFields("/v1/messages"); !slices.Equal(got, []string{"max_tokens"}) {
		t.Fatalf("AuctionOutputCapFields mutated: %v", got)
	}

	makeBatch := func(endpoint, body string) []byte {
		return []byte(fmt.Sprintf(
			`{"endpoint":%q,"model":"professional","pool":{"max_price":"85%%","finish_within":"1h"},"requests":[{"custom_id":"item-0","body":%s}]}`,
			endpoint, body,
		))
	}

	// Accepted cap fields per endpoint.
	for _, tc := range []struct {
		name     string
		endpoint string
		body     string
		wantCap  int64
	}{
		{"chat max_tokens", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":11}`, 11},
		{"chat max_completion_tokens", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"max_completion_tokens":12}`, 12},
		{"chat max_output_tokens", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"max_output_tokens":13}`, 13},
		{"chat all three equal", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":14,"max_completion_tokens":14,"max_output_tokens":14}`, 14},
		{"responses max_output_tokens", "/v1/responses", `{"input":"hi","max_output_tokens":15}`, 15},
		{"responses max_tokens", "/v1/responses", `{"input":"hi","max_tokens":16}`, 16},
		{"responses both equal", "/v1/responses", `{"input":"hi","max_tokens":17,"max_output_tokens":17}`, 17},
		{"messages max_tokens", "/v1/messages", `{"messages":[{"role":"user","content":"hi"}],"max_tokens":18}`, 18},
	} {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			t.Parallel()
			req, apiErr := parseCreate(makeBatch(tc.endpoint, tc.body), true)
			if apiErr != nil {
				t.Fatalf("parseCreate: %#v", apiErr)
			}
			if req.auctionBounds[0][1] != tc.wantCap {
				t.Fatalf("bound output cap = %d, want %d", req.auctionBounds[0][1], tc.wantCap)
			}
		})
	}

	// Cap fields not honoured by the endpoint's handler must be refused with
	// 400 unsupported_parameter naming the field.
	for _, tc := range []struct {
		name      string
		endpoint  string
		body      string
		wantParam string
	}{
		{
			"responses max_completion_tokens",
			"/v1/responses",
			`{"input":"hi","max_completion_tokens":100}`,
			"requests[0].body.max_completion_tokens",
		},
		{
			"responses max_completion_tokens alongside max_output_tokens",
			"/v1/responses",
			`{"input":"hi","max_output_tokens":100,"max_completion_tokens":100}`,
			"requests[0].body.max_completion_tokens",
		},
		{
			"messages max_completion_tokens",
			"/v1/messages",
			`{"messages":[{"role":"user","content":"hi"}],"max_completion_tokens":100}`,
			"requests[0].body.max_completion_tokens",
		},
		{
			"messages max_output_tokens",
			"/v1/messages",
			`{"messages":[{"role":"user","content":"hi"}],"max_output_tokens":100}`,
			"requests[0].body.max_output_tokens",
		},
	} {
		t.Run("refuse_"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, apiErr := parseCreate(makeBatch(tc.endpoint, tc.body), true)
			if apiErr == nil || apiErr.Status != 400 || apiErr.Code != "unsupported_parameter" || apiErr.Param != tc.wantParam {
				t.Fatalf("apiErr = %#v, want 400 unsupported_parameter param=%q", apiErr, tc.wantParam)
			}
		})
	}
}

func TestAuctionKeySpellingAndFoldingRefusals(t *testing.T) {
	t.Parallel()

	const (
		foldLongS   = '\u017f' // Latin small letter long s; EqualFold matches 's'
		foldKelvinK = '\u212a' // Kelvin sign; EqualFold matches 'k'
	)

	makeBatch := func(endpoint, body string) []byte {
		return []byte(fmt.Sprintf(
			`{"endpoint":%q,"model":"professional","pool":{"max_price":"85%%","finish_within":"1h"},"requests":[{"custom_id":"bad-key-item","body":%s}]}`,
			endpoint, body,
		))
	}

	longSKey := "max_token" + string(foldLongS)
	kelvinKKey := "max_to" + string(foldKelvinK) + "ens"

	tests := []struct {
		name      string
		endpoint  string
		body      string
		wantParam string
	}{
		{
			"top-level Tools carrying server tool",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":"hi"}],"Tools":[{"type":"web_search"}]}`,
			"requests[0].body.Tools",
		},
		{
			"top-level Max_Tokens",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":"hi"}],"Max_Tokens":100}`,
			"requests[0].body.Max_Tokens",
		},
		{
			"top-level PROVIDER",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":"hi"}],"PROVIDER":{"order":["chutes"]}}`,
			"requests[0].body.PROVIDER",
		},
		{
			"top-level N",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":"hi"}],"N":2}`,
			"requests[0].body.N",
		},
		{
			"top-level max_token+U+017F",
			"/v1/chat/completions",
			fmt.Sprintf(`{"messages":[{"role":"user","content":"hi"}],%q:100}`, longSKey),
			"requests[0].body." + longSKey,
		},
		{
			"top-level max_to+U+212A+ens",
			"/v1/chat/completions",
			fmt.Sprintf(`{"messages":[{"role":"user","content":"hi"}],%q:100}`, kelvinKKey),
			"requests[0].body." + kelvinKKey,
		},
		{
			"messages tool object capitalized Type",
			"/v1/messages",
			`{"messages":[{"role":"user","content":"hi"}],"max_tokens":64,"tools":[{"Type":"web_search_20250305","name":"web_search"}]}`,
			"requests[0].body.tools[0].type",
		},
		{
			"content part capitalized Type and Image_Url",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":[{"Type":"image_url","Image_Url":{"url":"https://example.invalid/a.png"}}]}]}`,
			"requests[0].body",
		},
		{
			"content part uppercase IMAGE_URL type value",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":[{"type":"IMAGE_URL"}]}]}`,
			"requests[0].body",
		},
		{
			"content part capitalized Image_Url key with text type",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":[{"type":"text","Image_Url":{"url":"https://example.invalid/a.png"}}]}]}`,
			"requests[0].body",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, apiErr := parseCreate(makeBatch(tc.endpoint, tc.body), true)
			if apiErr == nil || apiErr.Status != 400 || apiErr.Code != "unsupported_parameter" {
				t.Fatalf("apiErr = %#v, want 400 unsupported_parameter", apiErr)
			}
			if apiErr.Param != tc.wantParam {
				t.Fatalf("param = %q, want %q", apiErr.Param, tc.wantParam)
			}
		})
	}
}

func TestAuctionTextOnlySkipsSchemasAndMetadata(t *testing.T) {
	t.Parallel()

	makeBatch := func(endpoint, body string) []byte {
		return []byte(fmt.Sprintf(
			`{"endpoint":%q,"model":"professional","pool":{"max_price":"85%%","finish_within":"1h"},"requests":[{"custom_id":"schema-item","body":%s}]}`,
			endpoint, body,
		))
	}

	allowed := []struct {
		name     string
		endpoint string
		body     string
	}{
		{
			"chat function tool schema with file_id and image_url properties",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"inspect","parameters":{"type":"object","properties":{"file_id":{"type":"string"},"image_url":{"type":"string"}}}}}]}`,
		},
		{
			"responses function tool schema with file_id and image_url properties",
			"/v1/responses",
			`{"input":"hi","tools":[{"type":"function","name":"inspect","parameters":{"type":"object","properties":{"file_id":{"type":"string"},"image_url":{"type":"string"}}}}]}`,
		},
		{
			"messages function tool schema with file_id and image_url properties",
			"/v1/messages",
			`{"messages":[{"role":"user","content":"hi"}],"max_tokens":128,"tools":[{"name":"inspect","input_schema":{"type":"object","properties":{"file_id":{"type":"string"},"image_url":{"type":"string"}}}}]}`,
		},
		{
			"chat response_format json schema with image_url property",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_schema","json_schema":{"name":"asset","schema":{"type":"object","properties":{"image_url":{"type":"string"}}}}}}`,
		},
		{
			"responses text json schema with image_url property",
			"/v1/responses",
			`{"input":"hi","text":{"format":{"type":"json_schema","name":"asset","schema":{"type":"object","properties":{"image_url":{"type":"string"}}}}}}`,
		},
		{
			"metadata with file_id",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":"hi"}],"metadata":{"file_id":"doc_123"}}`,
		},
	}

	for _, tc := range allowed {
		t.Run("allowed_"+tc.name, func(t *testing.T) {
			t.Parallel()
			if _, apiErr := parseCreate(makeBatch(tc.endpoint, tc.body), true); apiErr != nil {
				t.Fatalf("unexpected error: %#v", apiErr)
			}
		})
	}

	refused := []struct {
		name     string
		endpoint string
		body     string
	}{
		{
			"image_url inside messages even with valid metadata",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.invalid/a.png"}}]}],"metadata":{"file_id":"doc_123"}}`,
		},
		{
			"input_image inside input even with valid text schema",
			"/v1/responses",
			`{"input":[{"role":"user","content":[{"type":"input_image","image_url":"https://example.invalid/a.png"}]}],"text":{"format":{"type":"text"}}}`,
		},
		{
			"nested metadata inside messages is still walked",
			"/v1/chat/completions",
			`{"messages":[{"role":"user","content":[{"type":"text","metadata":{"file_id":"doc_123"}}]}]}`,
		},
	}

	for _, tc := range refused {
		t.Run("refused_"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, apiErr := parseCreate(makeBatch(tc.endpoint, tc.body), true)
			if apiErr == nil || apiErr.Status != 400 || apiErr.Code != "unsupported_parameter" {
				t.Fatalf("apiErr = %#v, want 400 unsupported_parameter", apiErr)
			}
		})
	}
}

// In a batch that takes providers outside the confidential list, a request
// may not ask the model to think: on a Claude model a thinking budget raises
// the output limit above the registered one. A key is refused whatever its
// value, on every endpoint; a confidential batch may carry it.
func TestAuctionOpenBatchRefusesThinkingSettings(t *testing.T) {
	t.Parallel()
	inputs := map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}]`,
		"/v1/responses":        `"input":"hi"`,
		"/v1/messages":         `"messages":[{"role":"user","content":"hi"}]`,
	}
	values := map[string][]string{
		"reasoning":            {`{"max_tokens":1024}`, `{"thinking_budget":1024}`, `{"budget_tokens":1024}`, `{"effort":"high"}`, `{"enabled":false}`, `true`, `"high"`, `null`},
		"reasoning_effort":     {`"high"`, `"none"`, `null`},
		"thinking":             {`{"type":"enabled","budget_tokens":1024}`, `{"type":"disabled"}`, `null`},
		"enable_thinking":      {`true`, `false`, `null`},
		"chat_template_kwargs": {`{"enable_thinking":true}`, `{"thinking":true}`, `{}`, `null`},
		"output_config":        {`{"effort":"high"}`, `{}`, `null`},
	}
	if len(values) != len(auctionOpenForbiddenTopLevelKeys) {
		t.Fatalf("the test has %d keys, the gateway refuses %q", len(values), auctionOpenForbiddenTopLevelKeys)
	}
	parse := func(endpoint, pool, extra string) *APIError {
		_, apiErr := parseCreate([]byte(fmt.Sprintf(
			`{"endpoint":%q,"model":"professional","pool":{"max_price":"85%%","finish_within":"1h"%s},"requests":[{"custom_id":"plain","body":{%s,"max_tokens":16}},{"custom_id":"x","body":{%s,"max_tokens":16%s}}]}`,
			endpoint, pool, inputs[endpoint], inputs[endpoint], extra,
		)), true)
		return apiErr
	}
	for endpoint := range inputs {
		if apiErr := parse(endpoint, `,"min_privacy":"open"`, ""); apiErr != nil {
			t.Fatalf("control: %s, open, no thinking setting: %#v", endpoint, apiErr)
		}
		for key, list := range values {
			for _, value := range list {
				extra := fmt.Sprintf(`,%q:%s`, key, value)
				apiErr := parse(endpoint, `,"min_privacy":"open"`, extra)
				wantMessage := fmt.Sprintf(`request 1 ("x"): %s is not supported in pool batches with min_privacy "open"`, key)
				if apiErr == nil || apiErr.Status != 400 || apiErr.Code != "unsupported_parameter" ||
					apiErr.Param != "requests[1].body."+key || apiErr.Message != wantMessage {
					t.Errorf("%s, open, %s: %#v, want 400 unsupported_parameter for requests[1].body.%s: %s", endpoint, extra, apiErr, key, wantMessage)
				}
				for _, pool := range []string{"", `,"min_privacy":"confidential"`} {
					if apiErr := parse(endpoint, pool, extra); apiErr != nil {
						t.Errorf("%s, confidential (%q), %s: %#v, want it accepted", endpoint, pool, extra, apiErr)
					}
				}
			}
		}
	}
}

func TestAuctionAdditionalForbiddenTopLevelKeys(t *testing.T) {
	t.Parallel()

	makeBatch := func(endpoint, body string) []byte {
		return []byte(fmt.Sprintf(
			`{"endpoint":%q,"model":"professional","pool":{"max_price":"85%%","finish_within":"1h"},"requests":[{"custom_id":"forbidden-item","body":%s}]}`,
			endpoint, body,
		))
	}

	tests := []struct {
		name      string
		endpoint  string
		body      string
		wantParam string
	}{
		{"deidentify true", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"deidentify":true}`, "requests[0].body.deidentify"},
		{"deidentify false", "/v1/messages", `{"messages":[{"role":"user","content":"hi"}],"deidentify":false}`, "requests[0].body.deidentify"},
		{"previous_response_id string", "/v1/responses", `{"input":"hi","previous_response_id":"resp_1"}`, "requests[0].body.previous_response_id"},
		{"previous_response_id null", "/v1/responses", `{"input":"hi","previous_response_id":null}`, "requests[0].body.previous_response_id"},
		{"conversation string", "/v1/responses", `{"input":"hi","conversation":"conv_1"}`, "requests[0].body.conversation"},
		{"conversation null", "/v1/responses", `{"input":"hi","conversation":null}`, "requests[0].body.conversation"},
		{"prompt object", "/v1/responses", `{"input":"hi","prompt":{"id":"pmpt_1"}}`, "requests[0].body.prompt"},
		{"prompt null", "/v1/responses", `{"input":"hi","prompt":null}`, "requests[0].body.prompt"},
		{"safety_identifier chat", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"safety_identifier":"buyer-user"}`, "requests[0].body.safety_identifier"},
		{"safety_identifier responses", "/v1/responses", `{"input":"hi","safety_identifier":"buyer-user"}`, "requests[0].body.safety_identifier"},
		{"safety_identifier messages", "/v1/messages", `{"messages":[{"role":"user","content":"hi"}],"safety_identifier":"buyer-user"}`, "requests[0].body.safety_identifier"},
		{"safety_identifier null", "/v1/responses", `{"input":"hi","safety_identifier":null}`, "requests[0].body.safety_identifier"},
		{"route", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"route":"fallback"}`, "requests[0].body.route"},
		{"allow_fallbacks false", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"allow_fallbacks":false}`, "requests[0].body.allow_fallbacks"},
		{"store true", "/v1/chat/completions", `{"messages":[{"role":"user","content":"hi"}],"store":true}`, "requests[0].body.store"},
		{"store null", "/v1/responses", `{"input":"hi","store":null}`, "requests[0].body.store"},
		{"store as text", "/v1/responses", `{"input":"hi","store":"false"}`, "requests[0].body.store"},
		{"background true", "/v1/responses", `{"input":"hi","background":true}`, "requests[0].body.background"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, apiErr := parseCreate(makeBatch(tc.endpoint, tc.body), true)
			if apiErr == nil || apiErr.Status != 400 || apiErr.Code != "unsupported_parameter" || apiErr.Param != tc.wantParam {
				t.Fatalf("apiErr = %#v, want 400 unsupported_parameter param=%q", apiErr, tc.wantParam)
			}
		})
	}
}

// Pool sells text, so what its check lets through must hold nothing that is read
// as a picture later. The two read a block's type each for itself.
func TestWhatPoolTakesForTextIsNoPicture(t *testing.T) {
	t.Parallel()
	const source = `"source":{"type":"base64","media_type":"image/png","data":"AAAA"}`
	for block, taken := range map[string]bool{
		`{"type":"image",` + source + `}`:                                                             false,
		`{"type":"Image",` + source + `}`:                                                             false,
		`{"type":"image ",` + source + `}`:                                                            false,
		`{"type":" image",` + source + `}`:                                                            false,
		`{"type":"image\n",` + source + `}`:                                                           false,
		`{"type":"input_image "}`:                                                                     false,
		`{"type":"\timage_url"}`:                                                                      false,
		`{"type":" text ","text":"not a picture"}`:                                                    true,
		`{"type":"image_url ","image_url":{"url":"data:image/png;base64,AAAA"}}`:                      false,
		`{"type":"input_image ","image_url":"data:image/png;base64,AAAA"}`:                            false,
		`{"type":"tool_result","tool_use_id":"a","content":[{"type":"image",` + source + `}]}`:        false,
		`{"type":"tool_result","tool_use_id":"a","content":[{"type":"image ",` + source + `}]}`:       false,
		`{"type":"tool_result","tool_use_id":"a","content":[{"type":"text","text":"not a picture"}]}`: true,
	} {
		t.Run(block, func(t *testing.T) {
			t.Parallel()
			_, apiErr := parseCreate([]byte(`{"endpoint":"/v1/messages","model":"professional","pool":{"max_price":"85%","finish_within":"2h"},"requests":[{"custom_id":"item-0","body":{"max_tokens":16,"messages":[{"role":"user","content":[`+block+`]}]}}]}`), true)
			if (apiErr == nil) != taken {
				t.Fatalf("taken = %t, want %t: %v", apiErr == nil, taken, apiErr)
			}
			var content any
			if err := json.Unmarshal([]byte(`[`+block+`]`), &content); err != nil {
				t.Fatal(err)
			}
			if pictures := types.ClaudeImageCount(content); taken && pictures != 0 {
				t.Errorf("it is taken for text and has %d pictures", pictures)
			}
		})
	}
}
