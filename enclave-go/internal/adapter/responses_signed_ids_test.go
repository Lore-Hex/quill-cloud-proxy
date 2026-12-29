package adapter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// Every arguments delta repeats the item's ID, so a Gemini signature goes only
// into call_id, the one that clients send back.
func TestResponsesItemsCarryTheSignatureOnlyInCallID(t *testing.T) {
	signed := "call_1" + types.AIStudioSignatureMarker + strings.Repeat("A", 4096)
	arguments, _ := json.Marshal(`{"text":"` + strings.Repeat("b", 2000) + `"}`)
	stream := "event: content_block_start\n" + `data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"` + signed + `","name":"f"}}` + "\n\n" +
		"event: content_block_delta\n" + `data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":` + string(arguments) + `}}` + "\n\n" +
		"event: content_block_stop\n" + `data: {"type":"content_block_stop","index":1}` + "\n\n" +
		"event: message_delta\n" + `data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"input_tokens":1,"output_tokens":1}}` + "\n\n" +
		"event: message_stop\n" + `data: {"type":"message_stop"}` + "\n\n"
	var out bytes.Buffer
	result, err := TransformResponsesStream(strings.NewReader(stream), &out, "resp_test", "google/gemini-3.8-flash", 10, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ToolCalls) != 1 || result.ToolCalls[0].ID != signed {
		t.Fatal("the captured call lost its signature")
	}
	short, items, deltas := types.PlainToolID(signed), 0, 0
	check := func(item map[string]any) {
		if item["type"] != "function_call" {
			return
		}
		items++
		if item["id"] != short || item["call_id"] != signed {
			t.Errorf("item %.40v has call_id %.40v", item["id"], item["call_id"])
		}
	}
	for _, line := range strings.Split(out.String(), "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		var event struct {
			Type     string
			ItemID   string `json:"item_id"`
			Item     map[string]any
			Response struct{ Output []map[string]any }
		}
		if !ok || json.Unmarshal([]byte(data), &event) != nil {
			continue
		}
		if strings.HasPrefix(event.Type, "response.function_call_arguments.") {
			deltas++
			if event.ItemID != short {
				t.Errorf("%s names item %.40s", event.Type, event.ItemID)
			}
		}
		check(event.Item)
		for _, item := range event.Response.Output {
			check(item)
		}
	}
	if items != 3 || deltas != 2 { // added, done and completed; one delta and done
		t.Fatalf("saw %d items and %d argument events", items, deltas)
	}
	check(responseFunctionCallItem("resp_test", 0, result.ToolCalls[0], nil))
}
