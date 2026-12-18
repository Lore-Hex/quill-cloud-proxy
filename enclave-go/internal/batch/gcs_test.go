package batch

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

type fixedAccessToken string

func (token fixedAccessToken) Token(context.Context) (string, error) { return string(token), nil }

func TestGCSStoreUsesGenerationPreconditionsAndEscapedNames(t *testing.T) {
	t.Parallel()

	var requests int
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.Header.Get("Authorization") != "Bearer access-token" {
			t.Fatalf("authorization = %q", request.Header.Get("Authorization"))
		}
		switch requests {
		case 1:
			if request.Method != http.MethodPost || request.URL.Query().Get("ifGenerationMatch") != "0" || request.URL.Query().Get("name") != "prefix/a b.json" {
				t.Fatalf("put request = %s %s", request.Method, request.URL.String())
			}
			return jsonResponse(200, `{"generation":"41"}`), nil
		case 2:
			if request.Method != http.MethodGet || request.URL.Query().Get("alt") != "media" || !strings.Contains(request.URL.EscapedPath(), "prefix%2Fa%20b.json") {
				t.Fatalf("get request = %s %s escaped=%s", request.Method, request.URL.String(), request.URL.EscapedPath())
			}
			response := jsonResponse(200, "stored")
			response.Header.Set("X-Goog-Generation", "41")
			return response, nil
		case 3:
			if request.Method != http.MethodDelete || request.URL.Query().Get("ifGenerationMatch") != "41" {
				t.Fatalf("delete request = %s %s", request.Method, request.URL.String())
			}
			return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
		default:
			t.Fatalf("unexpected request %d", requests)
			return nil, nil
		}
	})}
	store := NewGCSStoreForTest("bucket", client, fixedAccessToken("access-token"))

	created, err := store.Put(t.Context(), "prefix/a b.json", []byte("stored"), PutCondition{Generation: 0})
	if err != nil || created.Generation != 41 {
		t.Fatalf("Put = %#v, %v", created, err)
	}
	read, err := store.Get(t.Context(), "prefix/a b.json")
	if err != nil || read.Generation != 41 || string(read.Data) != "stored" {
		t.Fatalf("Get = %#v, %v", read, err)
	}
	if err := store.Delete(t.Context(), "prefix/a b.json", 41); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestGCSStoreListsObjectsAndMapsConditionalFailures(t *testing.T) {
	t.Parallel()

	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if requests == 1 {
			if request.URL.Query().Get("prefix") != activePrefix || request.URL.Query().Get("maxResults") != "25" {
				t.Fatalf("list query = %s", request.URL.RawQuery)
			}
			if got := request.URL.Query().Get("fields"); got != "items(name,generation,timeCreated),nextPageToken" {
				t.Fatalf("list fields = %s", got)
			}
			return jsonResponse(200, `{"nextPageToken":"more","items":[`+
				`{"name":"a","generation":"2","timeCreated":"2026-12-09T09:59:59.123456Z"},{"name":"bad","generation":"nope"},`+
				`{"name":"b","generation":"3"},{"name":"c","generation":"4","timeCreated":"soon"},`+
				`{"name":"d","generation":"5","timeCreated":1800000000},{"name":"e","generation":"6","timeCreated":{}},`+
				`{"name":"f","generation":"7","timeCreated":null}]}`), nil
		}
		return jsonResponse(http.StatusPreconditionFailed, `{}`), nil
	})}
	store := NewGCSStoreForTest("bucket", client, fixedAccessToken("token"))
	objects, nextPageToken, err := store.List(t.Context(), activePrefix, 25, "")
	// An entry without a generation is left out; one without a time is
	// listed, its time zero, and neither costs the page its token.
	want := []ObjectMeta{
		{Name: "a", Generation: 2, Created: time.Date(2026, 12, 9, 9, 59, 59, 123456000, time.UTC)},
		{Name: "b", Generation: 3}, {Name: "c", Generation: 4}, {Name: "d", Generation: 5}, {Name: "e", Generation: 6},
		{Name: "f", Generation: 7},
	}
	if err != nil || !slices.Equal(objects, want) {
		t.Fatalf("List = %#v, %v", objects, err)
	}
	if nextPageToken != "more" {
		t.Fatalf("next page token = %q, want more", nextPageToken)
	}
	if _, err := store.Put(t.Context(), "a", nil, PutCondition{Generation: 2}); err != ErrPrecondition {
		t.Fatalf("Put error = %v", err)
	}
	if err := store.Delete(t.Context(), "a", 2); err != ErrPrecondition {
		t.Fatalf("Delete error = %v", err)
	}
}

func TestGCSStoreBoundsObjectReads(t *testing.T) {
	t.Parallel()

	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		response := jsonResponse(http.StatusOK, "12345")
		response.Header.Set("X-Goog-Generation", "1")
		return response, nil
	})}
	store := NewGCSStoreForTest("bucket", client, fixedAccessToken("token"))
	store.maxObjectBytes = 4
	if _, err := store.Get(t.Context(), "too-large"); err == nil || !strings.Contains(err.Error(), "object too large") {
		t.Fatalf("Get error = %v", err)
	}
}

func TestGCSStoreRejectsOversizedPutBeforeTokenOrNetwork(t *testing.T) {
	t.Parallel()

	store := NewGCSStoreForTest("batch-bucket", nil, nil)
	store.maxObjectBytes = 3
	if _, err := store.Put(t.Context(), "object", []byte("four"), PutCondition{Generation: 0}); err == nil || !strings.Contains(err.Error(), "object too large") {
		t.Fatalf("Put error = %v, want object-too-large", err)
	}
}

func TestGCSStoreWriteStatusMapping(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusPreconditionFailed, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return jsonResponse(status, "response-detail"), nil
			})}
			store := NewGCSStoreForTest("bucket", client, fixedAccessToken("token"))
			for _, timed := range []bool{false, true} {
				var err error
				if timed {
					_, err = store.PutTimed(t.Context(), "record", nil, PutCondition{Generation: 1})
				} else {
					_, err = store.Put(t.Context(), "record", nil, PutCondition{Generation: 1})
				}
				switch status {
				case http.StatusTooManyRequests:
					if err != ErrThrottled || strings.Contains(err.Error(), "response-detail") {
						t.Fatalf("throttling error = %v", err)
					}
				case http.StatusPreconditionFailed:
					if err != ErrPrecondition {
						t.Fatalf("conditional error = %v", err)
					}
				default:
					if err == nil || err.Error() != "batch gcs put status 503: response-detail" {
						t.Fatalf("status error = %v", err)
					}
				}
			}
		})
	}
}

func TestGCSStoreDeleteThrottled(t *testing.T) {
	for _, status := range []int{429, 404, 412, 503} {
		client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodDelete || request.URL.Query().Get("ifGenerationMatch") != "23" {
				t.Fatal("missing generation on delete")
			}
			return jsonResponse(status, "response-detail"), nil
		})}
		store := NewGCSStoreForTest("bucket", client, fixedAccessToken("test"))
		err := store.Delete(t.Context(), "object", 23)
		if status == 503 {
			if err == nil || err == ErrThrottled || err == ErrPrecondition {
				t.Fatalf("unexpected 503 error %v", err)
			}
		} else if err != map[int]error{429: ErrThrottled, 404: nil, 412: ErrPrecondition}[status] {
			t.Fatalf("delete status %d returned %v", status, err)
		}
	}
}

func TestGCSStoresWithOwnConnectionsShareNone(t *testing.T) {
	t.Parallel()

	one, other := NewGCSStoreWithTokenSource("bucket", nil).WithOwnConnections(), NewGCSStoreWithTokenSource("bucket", nil).WithOwnConnections()
	first, _ := one.httpc.Transport.(*http.Transport)
	second, _ := other.httpc.Transport.(*http.Transport)
	if first == nil || second == nil || first == second || first == http.DefaultTransport || second == http.DefaultTransport {
		t.Fatalf("transports = %p and %p, want each its own and neither the default", first, second)
	}
	if one.httpc.Timeout != 45*time.Second {
		t.Fatalf("timeout = %s, want 45s", one.httpc.Timeout)
	}
}
