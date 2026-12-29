package trustedrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

type liveOracleTransport func(*http.Request) (*http.Response, error)

func (f liveOracleTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type liveOracleRow struct {
	Authorization    json.RawMessage
	Error, ErrorType string
	ErrorField       string
	Endpoint         int
}

// TestAsyncLiveFrozenMain compares what the authorize seam decodes, with and
// without a spend-lease plan, with rows captured from main 35e91368. See
// testdata/async_live_main/source.txt for how they were captured and trimmed.
func TestAsyncLiveFrozenMain(t *testing.T) {
	t.Setenv("TR_ASYNC_SETTLE_NEGOTIATE", "off")
	cases := map[string]string{
		"no-policy-root-null-read-ahead": `null {"data":{"model":"later"}}`,
		"no-policy-object-read-ahead":    `{} {"data":{"model":"later"}}`,
		"missing-data":                   `{}`, "root-null": `null`, "null-data": `{"data":null}`, "empty-data": `{"data":{}}`,
		"F4-bool-data": `{"data":true}`, "F4-string-data": `{"data":"x"}`, "array-data": `{"data":[]}`, "number-data": `{"data":7}`,
		"F4-known-model-type": `{"data":{"model":3}}`, "unknown-fields": `{"unknown":true,"data":{"model":"x","unknown":{"x":[1,2]}}}`,
		"duplicate-known":        `{"data":{"model":"first","model":"last"}}`,
		"duplicate-data-null":    `{"data":{"model":"x"},"data":null}`,
		"duplicate-data-objects": `{"data":{"provider":"x"},"data":{"model":"y"}}`,
		"truncated":              `{"data":`, "http-error-envelope": `{"error":{"message":"oops","type":"bad_request","reason":"test"}}`,
	}
	for _, name := range []string{"authorize_v1", "authorize_v1_builder"} {
		raw, err := os.ReadFile("testdata/async_settlement/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		cases[name] = string(raw)
	}
	for _, value := range []string{`null`, `true`, `123`, `{}`, `[]`, `"opaque"`} {
		cases["optional-"+value] = `{"data":{"async_eligible":` + value + `,"billing_snapshot_hash":` + value + `}}`
	}
	a := fixtureAuthorization(t, true)
	a.IdempotentReplay = false
	raw, _ := json.Marshal(map[string]any{"data": a})
	cases["complete-valid"] = string(raw)
	want := map[string]liveOracleRow{}
	raw, err := os.ReadFile("testdata/async_live_main/matrix.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	compared := 0
	for name, reply := range cases {
		for _, planned := range []bool{false, true} {
			for _, status := range []int{200, 400} {
				key := fmt.Sprintf("%s/plan=%t/status=%d", name, planned, status)
				t.Run(key, func(t *testing.T) {
					c := New("https://trustedrouter.com", "test", &http.Client{Transport: liveOracleTransport(func(r *http.Request) (*http.Response, error) {
						return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(reply))}, nil
					})})
					inv := &authorizationInvocation{nonce: "fixed"}
					inv.once.Do(func() {})
					ctx := context.WithValue(t.Context(), authorizationInvocationContextKey{}, inv)
					var plan *SpendLeaseAdmissionPlan
					if planned {
						plan = &SpendLeaseAdmissionPlan{key: "key", body: []byte(`{}`)}
						inv.plans = map[string]*SpendLeaseAdmissionPlan{"key": plan}
					}
					expected, ok := want[key]
					if !ok {
						t.Fatal("missing frozen cell")
					}
					compared++
					a, endpoint, err := c.authorizeAtDecodeSeamWithAdmission(ctx, "lookup", map[string]any{}, spendlease.EstimateRequest{}, plan)
					row := liveOracleRow{Endpoint: endpoint, Error: fmt.Sprint(err), ErrorType: fmt.Sprintf("%T", err)}
					if e, ok := err.(*json.UnmarshalTypeError); ok {
						row.ErrorField = e.Field
					}
					row.Authorization, _ = json.Marshal(a)
					var compact bytes.Buffer
					if err := json.Compact(&compact, expected.Authorization); err != nil {
						t.Fatal(err)
					}
					expected.Authorization = compact.Bytes()
					var expectedAuthorization *Authorization
					if err := json.Unmarshal(expected.Authorization, &expectedAuthorization); err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(a, expectedAuthorization) {
						t.Fatal("complete decoded Authorization differs from main, including private state")
					}
					if !reflect.DeepEqual(row, expected) {
						t.Errorf("main identity mismatch\ngot %+v\nwant %+v", row, expected)
					}
				})
			}
		}
	}
	if compared != len(want) {
		t.Fatalf("matrix inventory %d != %d", compared, len(want))
	}
}
