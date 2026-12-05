package design

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const ref = "fixture_operation_1234"
const receipt = `{"id":"gen_test","object":"generation","external_reference":"fixture_operation_1234","model":"juice-1","status":"completed","usage":{"prompt_tokens":894,"completion_tokens":1200,"images_generated":0},"artifacts":{"html":"<!doctype html>"}}`

func response(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func TestJuicePinnedCreate(t *testing.T) {
	calls := 0
	j, err := NewJuice("fixture", roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != juiceURL || r.Method != "POST" || r.Header.Get("Idempotency-Key") != ref || r.Header.Get("Authorization") != "Bearer fixture" || r.GetBody != nil {
			t.Fatal("incorrect request scope")
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if len(body) != 4 || body["model"] != "juice-1" || body["external_reference"] != ref || body["wait"] != "none" || body["prompt"] != "brief" {
			t.Fatal("incorrect generation parameters")
		}
		return response(201, receipt), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	result, err := j.Create(context.Background(), ref, " brief ")
	if err != nil || result.ID != "gen_test" || calls != 1 {
		t.Fatalf("create: %v", err)
	}
}

func TestJuiceRetrieveValidation(t *testing.T) {
	for _, wrong := range [][2]string{
		{"gen_test", "gen_other"}, {"juice-1", "juice-latest"}, {ref, "differentjobref123"},
		{"894", "null"}, {"1200", "-3"}, {`"images_generated":0`, `"not_image_count":0`},
		{"<!doctype html>", ""}, {"completed", "unknown"},
	} {
		j, _ := NewJuice("fixture", roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" || r.URL.String() != juiceURL+"/gen_test?include=artifacts" {
				t.Fatal("incorrect retrieval")
			}
			return response(200, strings.Replace(receipt, wrong[0], wrong[1], 1)), nil
		}))
		if _, err := j.Retrieve(context.Background(), ref, "gen_test", true); err == nil {
			t.Errorf("accepted invalid %s", wrong[0])
		}
	}
}

func TestJuiceNoRedirectOrReplay(t *testing.T) {
	calls := 0
	j, _ := NewJuice("fixture", roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		resp := response(307, "private upstream text")
		resp.Header.Set("Location", "https://other.example/")
		return resp, nil
	}))
	if _, err := j.Create(context.Background(), ref, "brief"); err == nil || strings.Contains(err.Error(), "private upstream text") || calls != 1 {
		t.Fatal("did not fail closed")
	}
	if _, err := j.Retrieve(context.Background(), ref, "../gen_test", false); err == nil || calls != 1 {
		t.Fatal("invalid id reached upstream")
	}
	if _, err := j.Create(context.Background(), "", "brief"); err == nil || calls != 1 {
		t.Fatal("invalid operation reached upstream")
	}
}
