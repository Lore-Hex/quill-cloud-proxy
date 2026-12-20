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

func TestWebRouterLite(t *testing.T) {
	production, err := NewWebRouterClient(BearerOptions{APIKey: "test"})
	if err != nil || production.endpoint != "https://api.nimbleway.com/v2/web-router/search" {
		t.Fatal("WebRouter must use the dedicated search endpoint")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		want := map[string]any{
			"query": "RFC 9112", "search_depth": "lite", "max_results": float64(2),
			"country": "US", "include_domains": []any{"example.org"}, "exclude_domains": []any{"test.example.org"},
		}
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer test" ||
			r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&payload) != nil || !reflect.DeepEqual(payload, want) {
			t.Error("incorrect WebRouter request")
		}
		w.Header().Set("X-Nimble-Request-Id", "trace-id")
		fmt.Fprint(w, `{"meta":{"tool":"search"},"result":{"provider":"nimble_selection","own_key":false,"results":[{"url":"https://user:pass@example.org","title":"RFC","description":"test snippet","content":"ignored"},{"url":"javascript:bad"}]}}`)
	}))
	defer server.Close()
	client, err := NewWebRouterClient(BearerOptions{Endpoint: server.URL, APIKey: "test"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Search(context.Background(), " RFC 9112 ", SearchOptions{
		NumResults: 2, MaxCharacters: 4, IncludeDomains: []string{"example.org"}, ExcludeDomains: []string{"test.example.org"}, UserLocation: "us", SearchType: "auto",
	})
	if err != nil || got.RequestID != "trace-id" || got.RoutedProvider != "nimble_selection" || got.CostMicrodollars != 1100 || len(got.Sources) != 1 || got.Sources[0] != (Source{URL: "https://example.org", Title: "RFC", Snippet: "test"}) {
		t.Fatalf("got %+v err=%v", got, err)
	}
}

func TestWebRouterLinkedProviders(t *testing.T) {
	for upstream, want := range map[string]string{"parallel": "parallel", "exa": "exa", "context": "context.dev", "context.dev": "context.dev"} {
		t.Run(upstream, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Nimble-Request-Id", "request")
				fmt.Fprintf(w, `{"meta":{"tool":"search"},"result":{"provider":%q,"own_key":true,"results":[{"url":"https://example.com/"}]}}`, upstream)
			}))
			defer server.Close()
			client, err := NewWebRouterClient(BearerOptions{Endpoint: server.URL, APIKey: "test"})
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.Search(context.Background(), "example", SearchOptions{})
			if err != nil || result.RoutedProvider != want || result.CostMicrodollars != 1100 || len(result.Sources) != 1 {
				t.Fatalf("unexpected linked provider result %+v err=%v", result, err)
			}
		})
	}
}

func TestWebRouterFailsClosed(t *testing.T) {
	const empty = `{"meta":{"tool":"search"},"result":{"provider":"nimble_selection","own_key":false,"results":[]}}`
	for _, tc := range []struct {
		status   int
		id, body string
	}{
		{307, "id", "private"}, {429, "id", "private"}, {503, "id", "private"},
		{200, "id", "private"}, {200, "", empty}, {200, "id", `{"request_id":"id","results":[]}`},
		{200, "id", strings.Replace(empty, "search", "browse", 1)},
		{200, "id", strings.Replace(empty, "false", "true", 1)},
		{200, "id", strings.Replace(empty, "nimble_selection", "other", 1)},
		{200, "id", strings.Replace(empty, "nimble_selection", "exa", 1)},
		{200, "id", strings.NewReplacer("nimble_selection", "other", "false", "true").Replace(empty)},
		{200, "id", strings.Replace(empty, "false", "null", 1)},
		{200, "id", strings.Replace(empty, "[]", "null", 1)},
		{200, "id", strings.Replace(empty, "[]", "[{}]", 1)},
		{200, "id", strings.Replace(empty, "[]", "[{},{}]", 1)},
	} {
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("X-Nimble-Request-Id", tc.id)
			w.Header().Set("Location", "/private")
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		}))
		client, err := NewWebRouterClient(BearerOptions{Endpoint: server.URL, APIKey: "private"})
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.Search(context.Background(), "private", SearchOptions{NumResults: 1})
		server.Close()
		if err == nil || strings.Contains(err.Error(), "private") || got.CostMicrodollars != 0 || calls.Load() != 1 {
			t.Fatalf("unexpected search for status %d: calls=%d err=%v", tc.status, calls.Load(), err)
		}
	}
}
