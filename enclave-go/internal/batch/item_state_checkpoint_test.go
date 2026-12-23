package batch

import (
	"reflect"
	"testing"
)

// An item's state checkpoint has one encoding, shared by the ordinary managed
// and provider-native paths and the sealed run: these are its bytes, and they
// read back to the same state, including the usage fields that the usage
// object itself leaves out of its JSON.
func TestItemStateCheckpointEncoding(t *testing.T) {
	state := itemState{
		finished: true,
		failed:   true,
		usage: Usage{
			PromptTokens:     7,
			CompletionTokens: 11,
			TotalTokens:      18,
			Cost:             0.25,
			IsBYOK:           true,
			CostMicrodollars: 250000,
			GenerationID:     "gen-1",
			Provider:         "provider-a",
			Region:           "region-b",
		},
	}
	encoded, err := marshalItemStateCheckpoint(state)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"finished":true,"failed":true,` +
		`"usage":{"prompt_tokens":7,"completion_tokens":11,"total_tokens":18,"cost":0.25,"is_byok":true},` +
		`"cost_microdollars":250000,"generation_id":"gen-1","provider":"provider-a","region":"region-b"}`
	if string(encoded) != want {
		t.Fatalf("checkpoint = %s\nwant       %s", encoded, want)
	}
	decoded, err := unmarshalItemStateCheckpoint(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, state) {
		t.Fatalf("decoded = %+v, want %+v", decoded, state)
	}

	empty, err := marshalItemStateCheckpoint(itemState{})
	if err != nil {
		t.Fatal(err)
	}
	const wantEmpty = `{"finished":false,"failed":false,` +
		`"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0,"cost":0,"is_byok":false},` +
		`"cost_microdollars":0}`
	if string(empty) != wantEmpty {
		t.Fatalf("empty checkpoint = %s\nwant             %s", empty, wantEmpty)
	}
	if _, err := unmarshalItemStateCheckpoint([]byte("{")); err == nil {
		t.Fatal("a checkpoint that is not JSON was read")
	}
}
