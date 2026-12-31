package types

import (
	"encoding/json"
	"reflect"
	"testing"
)

const claudePicture = `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}`

func decodedContent(t *testing.T, raw string) any {
	t.Helper()
	var content any
	if err := json.Unmarshal([]byte(raw), &content); err != nil {
		t.Fatal(err)
	}
	return content
}

// The pictures of an Anthropic request are counted wherever they stand, so the
// request asks for a route that takes them and pays for their tokens.
func TestClaudePicturesAreCounted(t *testing.T) {
	for name, tc := range map[string]struct {
		content        string
		images, tokens int
	}{
		"beside text":            {`[{"type":"text","text":"abcdefgh"},` + claudePicture + `]`, 1, 2 + 1024},
		"alone":                  {`[` + claudePicture + `]`, 1, 1024},
		"in a tool result":       {`[{"type":"tool_result","tool_use_id":"a","content":[` + claudePicture + `,` + claudePicture + `]}]`, 2, 2048},
		"in and beside one":      {`[{"type":"tool_result","tool_use_id":"a","content":[` + claudePicture + `]},` + claudePicture + `]`, 2, 2048},
		"with a detail":          {`[{"type":"image","detail":"low","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]`, 1, 1024},
		"a chat one, low":        {`[{"type":"input_image","detail":"low","image_url":"data:image/png;base64,AAAA"}]`, 1, 85},
		"chat ones, in a result": {`[{"type":"tool_result","tool_use_id":"a","content":[{"type":"input_image","detail":"low","image_url":"data:image/png;base64,AAAA"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA","detail":"original"}},` + claudePicture + `]}]`, 3, 85 + 1700 + 1024},
		"taken out of results":   {`[{"type":"tool_result","tool_use_id":"a","content":[{"type":"text","text":"[An image was here. This model does not accept images.]"},{"type":"text","text":"[An image was here. This model does not accept images.]"}]}]`, 0, 27},
		"in what is no result":   {`[{"type":"tool_result ","tool_use_id":"a","content":[` + claudePicture + `]}]`, 0, 1},
		"what is no picture":     {`[{"type":"image ","source":{"type":"base64","media_type":"image/png","data":"AAAA"}},{"type":"Image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]`, 0, 1},
		"a tool result's text":   {`[{"type":"tool_result","tool_use_id":"a","content":"42"}]`, 0, 1},
		"a document":             {`[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"AAAA"}}]`, 0, 1},
		"a string":               {`"abcdefgh"`, 0, 2},
	} {
		t.Run(name, func(t *testing.T) {
			content := decodedContent(t, tc.content)
			if got := ClaudeImageCount(content); got != tc.images {
				t.Errorf("images = %d, want %d", got, tc.images)
			}
			if got := ClaudeTokenEstimate(content); got != tc.tokens {
				t.Errorf("tokens = %d, want %d", got, tc.tokens)
			}
			var want []string
			if tc.images > 0 {
				want = []string{"text", "image"}
			}
			if got := RequestInputModalities(&OpenAIChatRequest{NativeContent: true, Messages: []OpenAIChatMessage{{Role: "user", Content: content}}}); !reflect.DeepEqual(got, want) {
				t.Errorf("modalities = %v, want %v", got, want)
			}
		})
	}
}

// A Chat Completions request is read as before: Anthropic's block is no picture
// there, and a tool message that holds nothing else is empty.
func TestAChatRequestHasNoClaudePictures(t *testing.T) {
	for name, raw := range map[string]string{"alone": `[` + claudePicture + `]`, "in a tool result": `[{"type":"tool_result","tool_use_id":"a","content":[` + claudePicture + `]}]`} {
		content := decodedContent(t, raw)
		if !ContentEmpty(content) || ContentImageCount(content) != 0 || ContentTokenEstimate(content) != 1 {
			t.Errorf("%s: it is counted", name)
		}
		if got := RequestInputModalities(&OpenAIChatRequest{Messages: []OpenAIChatMessage{{Role: "user", Content: content}}}); got != nil {
			t.Errorf("%s: modalities = %v", name, got)
		}
	}
}

func TestWithoutToolResultImages(t *testing.T) {
	const note = `{"type":"text","text":"[An image was here. This model does not accept images.]"}`
	for name, tc := range map[string]struct {
		content, want string
		had           bool
		role          string // the user's, where it is empty
	}{
		"inside a result": {
			`[{"type":"tool_result","tool_use_id":"a","is_error":false,"content":[{"type":"text","text":"seen"},` + claudePicture + `]}]`,
			`[{"type":"tool_result","tool_use_id":"a","is_error":false,"content":[{"type":"text","text":"seen"},` + note + `]}]`, true, "",
		},
		"beside a result": {
			`[{"type":"tool_result","tool_use_id":"a","content":"42"},` + claudePicture + `,{"type":"text","text":"go on"}]`,
			`[{"type":"tool_result","tool_use_id":"a","content":"42"},` + note + `,{"type":"text","text":"go on"}]`, true, "",
		},
		"beside a bare text in it": {`[{"type":"tool_result","tool_use_id":"a","content":["seen",` + claudePicture + `]}]`, "", false, ""},
		"in a result in it":        {`[{"type":"tool_result","tool_use_id":"a","content":[{"type":"tool_result","tool_use_id":"b","content":[` + claudePicture + `]}]}]`, "", false, ""},
		"the assistant's":          {`[{"type":"tool_result","tool_use_id":"a","content":[` + claudePicture + `]}]`, "", false, "assistant"},
		"before a tool call":       {`[{"type":"tool_result","tool_use_id":"a","content":[` + claudePicture + `]},{"type":"tool_use","id":"b","name":"look","input":{}}]`, "", false, ""},
		"behind a tool call":       {`[{"type":"tool_use","id":"b","name":"look","input":{}},{"type":"tool_result","tool_use_id":"a","content":[` + claudePicture + `]}]`, "", false, ""},
		"a result without one":     {`[{"type":"tool_result","tool_use_id":"a","content":[{"type":"text","text":"42"}]}]`, "", false, ""},
		"the user's own":           {`[{"type":"text","text":"what is this?"},` + claudePicture + `]`, "", false, ""},
		"a string":                 {`"what is this?"`, "", false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.want == "" {
				tc.want = tc.content
			}
			content := decodedContent(t, tc.content)
			if tc.role == "" {
				tc.role = "user"
			}
			got, had := WithoutToolResultImages(tc.role, content)
			if had != tc.had || !reflect.DeepEqual(got, decodedContent(t, tc.want)) {
				t.Errorf("got %v, %t", got, had)
			}
			if !reflect.DeepEqual(content, decodedContent(t, tc.content)) {
				t.Error("the request's own content was changed")
			}
		})
	}
}
