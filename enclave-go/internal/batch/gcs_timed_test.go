package batch

import (
	"errors"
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

func TestGCSStoreListAfterBeginsBehindAName(t *testing.T) {
	t.Parallel()

	var seen []*http.Request
	answers := []string{`{"nextPageToken":"next","items":[` +
		`{"name":"active/b.json","generation":"2"},{"name":"active/c.json","generation":"3"},{"name":"active/d.json","generation":"4"}]}`}
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		seen = append(seen, request)
		return jsonResponse(200, answers[min(len(seen), len(answers))-1]), nil
	})}
	store := NewGCSStoreForTest("bucket", client, fixedAccessToken("token"))
	list := func(after string, limit int) ([]ObjectMeta, bool, error) {
		seen = nil
		return store.ListAfter(t.Context(), "active/", after, limit)
	}
	names := func(objects []ObjectMeta) string {
		var out []string
		for _, object := range objects {
			out = append(out, object.Name)
		}
		return strings.Join(out, " ")
	}

	// The listing is asked to begin at the name, which the store includes;
	// the name itself is left out of what is returned.
	objects, more, err := list("active/b.json", 3)
	if err != nil || !more || names(objects) != "active/c.json active/d.json" || objects[0].Generation != 3 {
		t.Fatalf("ListAfter = %+v, more %v, %v", objects, more, err)
	}
	query := seen[0].URL.Query()
	if len(seen) != 1 || query.Get("prefix") != "active/" || query.Get("startOffset") != "active/b.json" || query.Get("maxResults") != "3" ||
		query.Get("pageToken") != "" || query.Get("fields") != "items(name,generation),nextPageToken" {
		t.Errorf("the listing asked for %s in %d requests", seen[0].URL.RawQuery, len(seen))
	}

	// From the beginning of the prefix: no name to begin at, and nothing is
	// left out.
	objects, more, err = list("", 3)
	if err != nil || !more || names(objects) != "active/b.json active/c.json active/d.json" || seen[0].URL.Query().Has("startOffset") {
		t.Errorf("from the beginning: %+v, more %v, %v; asked for %s", objects, more, err, seen[0].URL.RawQuery)
	}

	// The name it began at is gone meanwhile: the first entry is a later
	// name and is returned.
	objects, _, err = list("active/a.json", 3)
	if err != nil || names(objects) != "active/b.json active/c.json active/d.json" {
		t.Errorf("behind a name that is gone: %+v, %v", objects, err)
	}

	// The end of the prefix.
	answers = []string{`{"items":[{"name":"active/b.json","generation":"2"}]}`}
	if objects, more, err = list("active/b.json", 3); err != nil || more || len(objects) != 0 {
		t.Errorf("at the end: %+v, more %v, %v", objects, more, err)
	}
	answers = []string{`{}`}
	if objects, more, err = list("active/b.json", 3); err != nil || more || len(objects) != 0 {
		t.Errorf("an empty listing: %+v, more %v, %v", objects, more, err)
	}

	// A page that holds nothing new, with more behind it: the call goes on
	// with that listing's own token until it has a name to give, so that a
	// caller that is told there is more always has a name to go on from.
	answers = []string{
		`{"nextPageToken":"t1","items":[{"name":"active/b.json","generation":"2"}]}`,
		`{"nextPageToken":"t2","items":[]}`,
		`{"nextPageToken":"t3","items":[{"name":"active/c.json","generation":"3"}]}`,
	}
	objects, more, err = list("active/b.json", 3)
	if err != nil || !more || names(objects) != "active/c.json" || len(seen) != 3 ||
		seen[1].URL.Query().Get("pageToken") != "t1" || seen[2].URL.Query().Get("pageToken") != "t2" ||
		seen[2].URL.Query().Get("startOffset") != "active/b.json" {
		t.Errorf("past pages with nothing new: %+v, more %v, %v, %d requests", objects, more, err, len(seen))
	}
	// The name the listing began at is the first item the call sees, also
	// when pages with nothing on them come before it: it is left out there
	// as on the first page, and the names behind it are returned.
	answers = []string{
		`{"nextPageToken":"t1","items":[]}`,
		`{"items":[{"name":"active/b.json","generation":"2"},{"name":"active/c.json","generation":"3"}]}`,
	}
	if objects, more, err = list("active/b.json", 2); err != nil || more || names(objects) != "active/c.json" || len(seen) != 2 {
		t.Errorf("the boundary behind an empty page: %+v, more %v, %v, %d requests", objects, more, err, len(seen))
	}
	// It is left out once. A second time it is a name out of order, and so
	// is the boundary behind a later name.
	for label, items := range map[string]string{
		"the boundary twice behind an empty page": `{"name":"active/b.json","generation":"2"},{"name":"active/b.json","generation":"2"}`,
		"the boundary behind a later name":        `{"name":"active/c.json","generation":"3"},{"name":"active/b.json","generation":"2"}`,
	} {
		answers = []string{`{"nextPageToken":"t1","items":[]}`, `{"items":[` + items + `]}`}
		if objects, _, err = list("active/b.json", 3); err == nil {
			t.Errorf("%s: ListAfter = %+v, want an error", label, objects)
		}
	}

	// A listing that never gives a name and never ends is an error, after a
	// bounded number of pages.
	answers = []string{`{"nextPageToken":"same","items":[]}`}
	if objects, _, err = list("active/b.json", 3); err == nil || len(seen) > gcsListAfterPages {
		t.Errorf("a listing that does not advance: %+v, %v after %d requests", objects, err, len(seen))
	}
	pages := 0
	client.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		pages++
		if pages > 4*gcsListAfterPages {
			return nil, errors.New("the test's store: too many pages were asked for")
		}
		return jsonResponse(200, `{"nextPageToken":"t`+strings.Repeat("x", pages)+`","items":[]}`), nil
	})
	if objects, _, err = store.ListAfter(t.Context(), "active/", "active/b.json", 3); err == nil || pages != gcsListAfterPages {
		t.Errorf("empty pages without end: %+v, %v after %d requests, want an error after %d", objects, err, pages, gcsListAfterPages)
	}

	// What does not keep to the contract fails the whole listing: an entry
	// that cannot be read, a name that is not under the prefix, names that
	// are not in order or not behind the name the listing began at, and more
	// entries than were asked for.
	good := `{"name":"active/c.json","generation":"3"}`
	bad := map[string]string{
		"no generation":           good + `,{"name":"active/d.json"}`,
		"a generation of zero":    good + `,{"name":"active/d.json","generation":"0"}`,
		"no name":                 good + `,{"generation":"4"}`,
		"a name outside":          good + `,{"name":"jobs/d.json","generation":"4"}`,
		"names out of order":      `{"name":"active/d.json","generation":"4"},` + good,
		"a name twice":            good + `,` + good,
		"a name before the start": `{"name":"active/a.json","generation":"1"},` + good,
		"the start a second time": `{"name":"active/b.json","generation":"2"},{"name":"active/b.json","generation":"2"}`,
		"more than asked for":     good + `,{"name":"active/d.json","generation":"4"},{"name":"active/e.json","generation":"5"},{"name":"active/f.json","generation":"6"}`,
	}
	for name, items := range bad {
		client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return jsonResponse(200, `{"items":[`+items+`]}`), nil
		})
		if objects, _, err := store.ListAfter(t.Context(), "active/", "active/b.json", 3); err == nil {
			t.Errorf("%s: ListAfter = %+v, want an error", name, objects)
		}
	}
	// A name to begin behind that is not under the prefix is refused before
	// anything is asked.
	asked := 0
	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) { asked++; return jsonResponse(200, `{}`), nil })
	if _, _, err := store.ListAfter(t.Context(), "active/", "jobs/b.json", 3); err == nil || asked != 0 {
		t.Errorf("a name outside the prefix to begin behind: %v, %d requests", err, asked)
	}
	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusInternalServerError, `oops`), nil
	})
	if _, _, err := store.ListAfter(t.Context(), "active/", "", 3); err == nil {
		t.Error("a failed listing returned no error")
	}
}
