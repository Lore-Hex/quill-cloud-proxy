package websearch

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNimblewayLite(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		want := map[string]any{
			"query": "RFC 9112", "search_depth": "lite", "max_results": float64(2), "full_content": false,
			"country": "US", "include_domains": []any{"example.org"},
		}
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer test" ||
			r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&payload) != nil || !reflect.DeepEqual(payload, want) {
			t.Error("incorrect Lite request")
		}
		fmt.Fprint(w, `{"request_id":"test-id","results":[{"url":"https://user:pass@example.org","title":"RFC","description":"test snippet","content":"not the snippet"},{"url":"javascript:bad"}]}`)
	}))
	defer server.Close()
	client, err := NewNimblewayClient(BearerOptions{Endpoint: server.URL, APIKey: "test"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Search(context.Background(), " RFC 9112 ", SearchOptions{NumResults: 2, MaxCharacters: 4, IncludeDomains: []string{"example.org"}, UserLocation: "us", SearchType: "auto"})
	if err != nil || got.RequestID != "test-id" || got.CostMicrodollars != 1100 || len(got.Sources) != 1 || got.Sources[0] != (Source{URL: "https://example.org", Title: "RFC", Snippet: "test"}) {
		t.Fatalf("got %+v err=%v", got, err)
	}
}

func TestNimblewayFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{307, "private"}, {429, "private"}, {500, "private"}, {200, "private"},
		{200, `{"results":[]}`}, {200, `{"request_id":"test"}`}, {200, `{"request_id":"test","results":[{},{}]}`},
	} {
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Location", "/private")
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		}))
		client, err := NewNimblewayClient(BearerOptions{Endpoint: server.URL, APIKey: "private", HTTPClient: server.Client()})
		if err != nil {
			t.Fatal(err)
		}
		result, err := client.Search(context.Background(), "private", SearchOptions{NumResults: 1})
		server.Close()
		if err == nil || strings.Contains(err.Error(), "private") || result.CostMicrodollars != 0 || calls.Load() != 1 {
			t.Fatalf("unexpected result for status %d: calls=%d err=%v", tc.status, calls.Load(), err)
		}
	}
}
