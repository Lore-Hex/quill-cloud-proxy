package batch

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGCSStorePutTimedReturnsTheStoresTimeOfTheGenerationWritten(t *testing.T) {
	t.Parallel()

	answer := `{"name":"holders/x.json","generation":"77","timeCreated":"2026-12-09T10:00:00.250Z","updated":"2030-01-01T00:00:00Z"}`
	var seen *http.Request
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		seen = request
		return jsonResponse(200, answer), nil
	})}
	store := NewGCSStoreForTest("bucket", client, fixedAccessToken("token"))

	written, err := store.PutTimed(t.Context(), "holders/x.json", []byte(`{"v":1}`), PutCondition{Generation: 41})
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 9, 10, 0, 0, 250_000_000, time.UTC)
	if written.Name != "holders/x.json" || written.Generation != 77 || !written.Stored.Equal(want) {
		t.Errorf("PutTimed = %+v, want generation 77 at %v", written, want)
	}
	// The same request as Put makes, condition included.
	if seen.Method != http.MethodPost || seen.URL.Query().Get("ifGenerationMatch") != "41" || seen.URL.Query().Get("name") != "holders/x.json" {
		t.Errorf("the request was %s %s", seen.Method, seen.URL.String())
	}

	// Put itself is as before: it does not look at the time, and an answer
	// without one is no error for it.
	for _, body := range []string{
		answer, `{"generation":"77"}`, `{"generation":"77","timeCreated":"not a time"}`,
		`{"generation":"77","timeCreated":1800000000}`, `{"generation":"77","timeCreated":null}`, `{"generation":"77","timeCreated":{}}`,
	} {
		client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonResponse(200, body), nil })
		stored, err := store.Put(t.Context(), "holders/x.json", []byte(`{"v":1}`), PutCondition{Generation: 0})
		if err != nil || stored.Generation != 77 || string(stored.Data) != `{"v":1}` {
			t.Errorf("Put with the answer %s = %+v, %v", body, stored, err)
		}
	}
}

func TestGCSStorePutTimedNeedsAValidTimeAndGeneration(t *testing.T) {
	t.Parallel()

	bad := map[string]string{
		"no time":             `{"generation":"77"}`,
		"an empty time":       `{"generation":"77","timeCreated":""}`,
		"a time of no form":   `{"generation":"77","timeCreated":"yesterday"}`,
		"a time as a number":  `{"generation":"77","timeCreated":1800000000}`,
		"a time as null":      `{"generation":"77","timeCreated":null}`,
		"a date without time": `{"generation":"77","timeCreated":"2026-12-09"}`,
		"no generation":       `{"timeCreated":"2026-12-09T10:00:00Z"}`,
		"a generation of 0":   `{"generation":"0","timeCreated":"2026-12-09T10:00:00Z"}`,
		"not JSON":            `not json`,
	}
	for name, body := range bad {
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return jsonResponse(200, body), nil
		})}
		store := NewGCSStoreForTest("bucket", client, fixedAccessToken("token"))
		if written, err := store.PutTimed(t.Context(), "holders/x.json", []byte(`{"v":1}`), PutCondition{}); err == nil {
			t.Errorf("%s: PutTimed = %+v, want an error", name, written)
		}
	}

	// A failed condition and another status are what they are for Put.
	for status, want := range map[int]error{http.StatusPreconditionFailed: ErrPrecondition} {
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return jsonResponse(status, `{}`), nil
		})}
		store := NewGCSStoreForTest("bucket", client, fixedAccessToken("token"))
		if _, err := store.PutTimed(t.Context(), "holders/x.json", nil, PutCondition{Generation: 3}); err != want {
			t.Errorf("status %d: %v, want %v", status, err, want)
		}
	}
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusServiceUnavailable, `busy`), nil
	})}
	store := NewGCSStoreForTest("bucket", client, fixedAccessToken("token"))
	if _, err := store.PutTimed(t.Context(), "holders/x.json", nil, PutCondition{}); err == nil || !strings.Contains(err.Error(), "status 503") {
		t.Errorf("status 503: %v", err)
	}
}

func TestGCSStoreListTimedLeavesNothingOut(t *testing.T) {
	t.Parallel()

	var seen *http.Request
	body := `{"nextPageToken":"next","items":[` +
		`{"name":"holders/e/a.json","generation":"2","timeCreated":"2026-12-09T10:00:00Z"},` +
		`{"name":"holders/e/b.json","generation":"3","timeCreated":"2026-12-09T09:59:59.999999999Z"}]}`
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		seen = request
		return jsonResponse(200, body), nil
	})}
	store := NewGCSStoreForTest("bucket", client, fixedAccessToken("token"))
	entries, next, err := store.ListTimed(t.Context(), "holders/e/", 1000, "from")
	if err != nil || next != "next" || len(entries) != 2 {
		t.Fatalf("ListTimed = %+v, %q, %v", entries, next, err)
	}
	if entries[0].Name != "holders/e/a.json" || entries[0].Generation != 2 ||
		!entries[0].Stored.Equal(time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)) ||
		entries[1].Generation != 3 || !entries[1].Stored.Before(entries[0].Stored) {
		t.Errorf("entries = %+v", entries)
	}
	query := seen.URL.Query()
	if query.Get("prefix") != "holders/e/" || query.Get("maxResults") != "1000" || query.Get("pageToken") != "from" ||
		query.Get("fields") != "items(name,generation,timeCreated),nextPageToken" {
		t.Errorf("the listing asked for %s", seen.URL.RawQuery)
	}

	// An empty listing is a listing.
	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { return jsonResponse(200, `{}`), nil })
	if entries, next, err := store.ListTimed(t.Context(), "holders/e/", 1000, ""); err != nil || len(entries) != 0 || next != "" {
		t.Errorf("an empty listing = %+v, %q, %v", entries, next, err)
	}

	// One entry that cannot be read fails the whole listing: List would have
	// left it out, and a listing with an entry left out says less than the
	// store holds.
	good := `{"name":"holders/e/a.json","generation":"2","timeCreated":"2026-12-09T10:00:00Z"}`
	bad := map[string]string{
		"no time":              `{"name":"holders/e/b.json","generation":"3"}`,
		"a time of no form":    `{"name":"holders/e/b.json","generation":"3","timeCreated":"soon"}`,
		"no generation":        `{"name":"holders/e/b.json","timeCreated":"2026-12-09T10:00:00Z"}`,
		"a generation of zero": `{"name":"holders/e/b.json","generation":"0","timeCreated":"2026-12-09T10:00:00Z"}`,
		"no name":              `{"generation":"3","timeCreated":"2026-12-09T10:00:00Z"}`,
	}
	for name, entry := range bad {
		for _, items := range []string{good + "," + entry, entry + "," + good} {
			client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
				return jsonResponse(200, `{"items":[`+items+`]}`), nil
			})
			if entries, _, err := store.ListTimed(t.Context(), "holders/e/", 1000, ""); err == nil {
				t.Errorf("%s: ListTimed = %+v, want an error", name, entries)
			}
		}
	}
	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusInternalServerError, `oops`), nil
	})
	if _, _, err := store.ListTimed(t.Context(), "holders/e/", 1000, ""); err == nil {
		t.Error("a failed listing returned no error")
	}
}
