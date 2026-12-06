package design

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/asyncjob"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const ref = "fixture_operation_1234"
const receipt = `{"id":"gen_test","object":"generation","external_reference":"fixture_operation_1234","client_user_id":"fixture_operation_1234","model":"juice-1","status":"completed","usage":{"prompt_tokens":894,"completion_tokens":1200,"images_generated":0},"artifacts":{"html":"<!doctype html>","assets":[]},"warnings":["test warning"]}`

func response(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func TestJuicePinnedCreate(t *testing.T) {
	calls := 0
	j, err := NewJuice("fixture", roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != juiceURL || r.Method != "POST" || r.Header.Get("Idempotency-Key") != ref || r.Header.Get("X-Client-User-Id") != ref || r.Header.Get("Authorization") != "Bearer fixture" || r.GetBody != nil {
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

func TestRecoveryRequiresOneScopedMatchAndNeverCreates(t *testing.T) {
	ok := `{"object":"list","next_cursor":null,"data":[` + receipt + `]}`
	for name, body := range map[string]string{
		"match":            ok,
		"not visible":      strings.Replace(ok, receipt, "", 1),
		"ambiguous":        strings.Replace(ok, receipt, receipt+","+receipt, 1),
		"more":             strings.Replace(ok, "null", `"next"`, 1),
		"unknown extent":   strings.Replace(ok, `"next_cursor":null,`, "", 1),
		"wrong tag":        strings.Replace(ok, `"client_user_id":"`+ref, `"client_user_id":"other`, 1),
		"wrong ref":        strings.Replace(ok, `"external_reference":"`+ref, `"external_reference":"other`, 1),
		"incomplete usage": strings.Replace(ok, "894", "null", 1),
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			j, _ := NewJuice("fixture", roundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				q := r.URL.Query()
				if r.Method != "GET" || r.URL.Host != "api.tryjuice.ai" || r.URL.Path != "/v1/generations" || len(q) != 3 || q.Get("source") != "api" || q.Get("limit") != "2" || q.Get("client_user_id") != ref {
					t.Fatal("incorrect lookup scope")
				}
				return response(200, body), nil
			}))
			if _, err := j.Recover(context.Background(), "../other"); err == nil || calls != 0 {
				t.Fatal("invalid reference reached upstream")
			}
			job, err := j.Recover(context.Background(), ref)
			if calls != 1 || (name == "match") != (err == nil && job != nil && job.ID == "gen_test") || (err != nil && job != nil) {
				t.Fatalf("unexpected recovery result: %v", err)
			}
		})
	}
}

func TestJuiceRetrieveValidation(t *testing.T) {
	for _, wrong := range [][2]string{
		{"gen_test", "gen_other"}, {"juice-1", "juice-latest"}, {ref, "differentjobref123"},
		{"894", "null"}, {"1200", "-3"}, {`"images_generated":0`, `"not_image_count":0`},
		{"<!doctype html>", ""}, {"completed", "unknown"}, {`"assets":[]`, `"assets":null`},
		{`"assets":[]`, `"assets":[{"url":"http://assets.example.test/x"}]`},
		{`"assets":[]`, `"assets":[{"url":"https://user@assets.example.test/x"}]`},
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

func TestJuiceHTMLAndHostedImageManifest(t *testing.T) {
	const asset = `{"url":"https://assets.example.test/image.webp","width":10,"height":8,"alt":"fixture","content_type":"image/webp","bytes":128}`
	for _, images := range []string{"[]", "[" + asset + "]"} {
		calls := 0
		j, _ := NewJuice("fixture", roundTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.String() != juiceURL+"/gen_test?include=artifacts" {
				t.Fatal("unexpected request for external image")
			}
			return response(200, strings.Replace(receipt, `"assets":[]`, `"assets":`+images, 1)), nil
		}))
		job, err := j.Retrieve(context.Background(), ref, "gen_test", true)
		if err != nil || calls != 1 || job.Artifacts.HTML != "<!doctype html>" || len(job.Warnings) != 1 {
			t.Fatalf("unexpected design result: %v", err)
		}
		got, err := json.Marshal(job.Artifacts.Assets)
		if err != nil || string(got) != images || *job.Usage.Images != 0 {
			t.Fatal("asset metadata was dropped or used in place of metered usage")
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
	if _, err := j.Create(context.Background(), ref, "brief"); !errors.Is(err, asyncjob.Unconfirmed) || strings.Contains(err.Error(), "private upstream text") || calls != 1 {
		t.Fatal("did not fail closed")
	}
	if _, err := j.Retrieve(context.Background(), ref, "../gen_test", false); err == nil || calls != 1 {
		t.Fatal("invalid id reached upstream")
	}
	if _, err := j.Create(context.Background(), "", "brief"); err == nil || calls != 1 {
		t.Fatal("invalid operation reached upstream")
	}
}

func TestJuiceCreateDisposition(t *testing.T) {
	for _, tc := range []struct {
		status  int
		unknown bool
	}{{200, true}, {409, true}, {502, true}, {400, false}, {429, false}} {
		calls := 0
		j, _ := NewJuice("fixture", roundTrip(func(*http.Request) (*http.Response, error) {
			calls++
			return response(tc.status, "not a receipt"), nil
		}))
		_, err := j.Create(context.Background(), ref, "brief")
		if err == nil || errors.Is(err, asyncjob.Unconfirmed) != tc.unknown || calls != 1 {
			t.Fatalf("status=%d error=%v calls=%d", tc.status, err, calls)
		}
	}
}
