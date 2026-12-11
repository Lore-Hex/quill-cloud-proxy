//go:build storeacceptance

package batch

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The checks against the gateway's Cloud Storage adapter itself, in process:
// gcsEmulator answers the adapter's requests the way Cloud Storage's JSON API
// documents them. What this adds to the fake store is the adapter's own
// code between the checks and the store: the escaping of names, the
// conditions as query parameters, the listing that begins at a name and
// leaves that name out, the page tokens. Nothing leaves the process.

// gcsEmulator is the part of Cloud Storage's JSON API that the adapter uses:
// objects with a generation and the time that generation was created, a
// write conditioned on the present generation (0: nothing there), reads,
// removals, and listings of a prefix in the order of the names from a start
// offset, page by page.
type gcsEmulator struct {
	bucket string
	now    func() time.Time
	// firstTime answers every write with the time of the object's first
	// generation, as a store that kept one time per name would.
	firstTime bool
	// missingNotFound answers a write conditioned on a generation where
	// nothing is with 404, not 412.
	missingNotFound bool
	// throttle turns away, with 429, a change of an object less than a
	// second after its last change, as Cloud Storage may. throttleChanges
	// looks at the condition first: a write it refuses changes nothing and
	// is answered 412 as always. throttleAttempts turns away any write or
	// removal of such an object before its condition is looked at.
	throttle gcsThrottle

	mu      sync.Mutex
	next    int64
	objects map[string]gcsEmulated
	first   map[string]time.Time
	changed map[string]time.Time
	// writesTurnedAway and removalsTurnedAway count the writes and the
	// removals answered with 429.
	writesTurnedAway, removalsTurnedAway int
}

type gcsThrottle int

const (
	throttleNone gcsThrottle = iota
	throttleChanges
	throttleAttempts
)

// tooSoon reports whether a change of name now would follow its last change
// within a second. The caller holds mu.
func (e *gcsEmulator) tooSoon(name string) bool {
	last, ok := e.changed[name]
	return e.throttle != throttleNone && ok && e.now().Sub(last) < time.Second
}

func gcsTurnedAway(request *http.Request) *http.Response {
	return gcsAnswer(request, http.StatusTooManyRequests, `{"error":{"code":429,"message":"The object exceeded the rate limit for object mutation operations"}}`, nil)
}

type gcsEmulated struct {
	data       []byte
	generation int64
	created    time.Time
}

func newGCSEmulator(now func() time.Time) *gcsEmulator {
	return &gcsEmulator{
		bucket: "acceptance-bucket", now: now, next: 1765000000000000,
		objects: map[string]gcsEmulated{}, first: map[string]time.Time{}, changed: map[string]time.Time{},
	}
}

func (e *gcsEmulator) names() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	names := make([]string, 0, len(e.objects))
	for name := range e.objects {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// gcsTime is the store's form of a time: RFC 3339 in UTC, to the millisecond.
func gcsTime(at time.Time) string { return at.UTC().Format("2006-01-02T15:04:05.000Z") }

func gcsAnswer(request *http.Request, status int, body string, header http.Header) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	header.Set("Content-Type", "application/json")
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: request}
}

func (e *gcsEmulator) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		defer request.Body.Close()
	}
	if request.Header.Get("Authorization") != "Bearer acceptance" {
		return gcsAnswer(request, http.StatusUnauthorized, `{"error":{"code":401}}`, nil), nil
	}
	if request.URL.Scheme != "https" || request.URL.Host != "storage.googleapis.com" {
		return gcsAnswer(request, http.StatusBadRequest, `{"error":{"message":"not the store"}}`, nil), nil
	}
	path, query := request.URL.EscapedPath(), request.URL.Query()
	objects := "/storage/v1/b/" + e.bucket + "/o"
	switch {
	case request.Method == http.MethodPost && path == "/upload/storage/v1/b/"+e.bucket+"/o":
		return e.insert(request, query)
	case request.Method == http.MethodGet && path == objects:
		return e.list(request, query)
	case strings.HasPrefix(path, objects+"/"):
		name, err := url.PathUnescape(strings.TrimPrefix(path, objects+"/"))
		if err != nil {
			return gcsAnswer(request, http.StatusBadRequest, `{}`, nil), nil
		}
		switch request.Method {
		case http.MethodGet:
			return e.get(request, name, query)
		case http.MethodDelete:
			return e.remove(request, name, query)
		}
	}
	return gcsAnswer(request, http.StatusBadRequest, fmt.Sprintf(`{"error":{"message":"unexpected %s %s"}}`, request.Method, path), nil), nil
}

func (e *gcsEmulator) insert(request *http.Request, query url.Values) (*http.Response, error) {
	data, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	name := query.Get("name")
	condition, err := strconv.ParseInt(query.Get("ifGenerationMatch"), 10, 64)
	if name == "" || query.Get("uploadType") != "media" || err != nil {
		return gcsAnswer(request, http.StatusBadRequest, `{}`, nil), nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	present, exists := e.objects[name]
	if e.throttle == throttleAttempts && e.tooSoon(name) {
		e.writesTurnedAway++
		return gcsTurnedAway(request), nil
	}
	if condition != present.generation {
		if !exists && condition != 0 && e.missingNotFound {
			return gcsAnswer(request, http.StatusNotFound, `{"error":{"code":404}}`, nil), nil
		}
		return gcsAnswer(request, http.StatusPreconditionFailed, `{"error":{"code":412}}`, nil), nil
	}
	if e.tooSoon(name) {
		e.writesTurnedAway++
		return gcsTurnedAway(request), nil
	}
	e.next++
	object := gcsEmulated{data: data, generation: e.next, created: e.now()}
	e.objects[name] = object
	e.changed[name] = object.created
	created := object.created
	if first, ok := e.first[name]; ok && e.firstTime {
		created = first
	} else if !ok {
		e.first[name] = object.created
	}
	body, err := json.Marshal(map[string]string{
		"name": name, "bucket": e.bucket, "generation": strconv.FormatInt(object.generation, 10),
		"timeCreated": gcsTime(created), "updated": gcsTime(object.created),
	})
	if err != nil {
		return nil, err
	}
	return gcsAnswer(request, http.StatusOK, string(body), nil), nil
}

func (e *gcsEmulator) get(request *http.Request, name string, query url.Values) (*http.Response, error) {
	if query.Get("alt") != "media" {
		return gcsAnswer(request, http.StatusBadRequest, `{}`, nil), nil
	}
	e.mu.Lock()
	object, ok := e.objects[name]
	e.mu.Unlock()
	if !ok {
		return gcsAnswer(request, http.StatusNotFound, `{"error":{"code":404}}`, nil), nil
	}
	header := http.Header{"X-Goog-Generation": {strconv.FormatInt(object.generation, 10)}}
	answer := gcsAnswer(request, http.StatusOK, string(object.data), header)
	answer.Header.Set("Content-Type", "application/octet-stream")
	return answer, nil
}

func (e *gcsEmulator) remove(request *http.Request, name string, query url.Values) (*http.Response, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.throttle == throttleAttempts && e.tooSoon(name) {
		e.removalsTurnedAway++
		return gcsTurnedAway(request), nil
	}
	object, ok := e.objects[name]
	if !ok {
		return gcsAnswer(request, http.StatusNotFound, `{"error":{"code":404}}`, nil), nil
	}
	if text := query.Get("ifGenerationMatch"); text != "" {
		if condition, err := strconv.ParseInt(text, 10, 64); err != nil || condition != object.generation {
			return gcsAnswer(request, http.StatusPreconditionFailed, `{"error":{"code":412}}`, nil), nil
		}
	}
	if e.tooSoon(name) {
		e.removalsTurnedAway++
		return gcsTurnedAway(request), nil
	}
	delete(e.objects, name)
	e.changed[name] = e.now()
	return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody, Request: request}, nil
}

// list answers a listing: the names under the prefix, at or after the start
// offset, behind the page token's name, in the order of their names, at most
// maxResults of them, and a page token when more are behind the last.
func (e *gcsEmulator) list(request *http.Request, query url.Values) (*http.Response, error) {
	prefix, offset := query.Get("prefix"), query.Get("startOffset")
	limit, err := strconv.Atoi(query.Get("maxResults"))
	if err != nil || limit <= 0 || limit > 1000 {
		return gcsAnswer(request, http.StatusBadRequest, `{}`, nil), nil
	}
	behind := ""
	if token := query.Get("pageToken"); token != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil {
			return gcsAnswer(request, http.StatusBadRequest, `{}`, nil), nil
		}
		behind = string(decoded)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var names []string
	for name := range e.objects {
		if strings.HasPrefix(name, prefix) && name >= offset && (behind == "" || name > behind) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	type item struct {
		Name        string `json:"name"`
		Generation  string `json:"generation"`
		TimeCreated string `json:"timeCreated"`
	}
	var page struct {
		Items         []item `json:"items,omitempty"`
		NextPageToken string `json:"nextPageToken,omitempty"`
	}
	for i, name := range names {
		if i == limit {
			page.NextPageToken = base64.RawURLEncoding.EncodeToString([]byte(names[i-1]))
			break
		}
		object := e.objects[name]
		page.Items = append(page.Items, item{Name: name, Generation: strconv.FormatInt(object.generation, 10), TimeCreated: gcsTime(object.created)})
	}
	body, err := json.Marshal(page)
	if err != nil {
		return nil, err
	}
	return gcsAnswer(request, http.StatusOK, string(body), nil), nil
}

// gcsCounting counts the requests that go through one adapter's client.
type gcsCounting struct {
	next     http.RoundTripper
	mu       sync.Mutex
	requests int
}

func (c *gcsCounting) RoundTrip(request *http.Request) (*http.Response, error) {
	c.mu.Lock()
	c.requests++
	c.mu.Unlock()
	return c.next.RoundTrip(request)
}

func (c *gcsCounting) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requests
}

func TestStoreAcceptanceChecksGoThroughTheAdapter(t *testing.T) {
	raceNote := "rounds of two writes at the same moment were not turned away"
	cases := []struct {
		name  string
		alter func(*gcsEmulator)
		fails []string
		// notes: whether the run may note that it could not conclude
		// something; a run with notes it may not have fails.
		notes bool
		// noWriteTurnedAway: no write may be answered with 429.
		noWriteTurnedAway bool
	}{
		{name: "a store that keeps the documented promises", alter: func(*gcsEmulator) {}},
		{
			name:  "a store that keeps one time per name",
			alter: func(e *gcsEmulator) { e.firstTime = true },
			fails: acceptancePlan[:4],
		},
		{
			name:  "a store that answers a condition where nothing is with 404",
			alter: func(e *gcsEmulator) { e.missingNotFound = true },
			fails: []string{"the conditions of a mark's rewrite"},
		},
		{
			// The late writer of a round waits after its read, so its one
			// more write is never a second change within a second: every
			// round counts.
			name:              "a store that turns away a second change of an object within a second",
			alter:             func(e *gcsEmulator) { e.throttle = throttleChanges },
			noWriteTurnedAway: true,
		},
		{
			// Here the late writer's first write can already be turned away:
			// such rounds say nothing, and the run notes how many counted.
			name:  "a store that turns away any write of an object within a second of its last change",
			alter: func(e *gcsEmulator) { e.throttle = throttleAttempts },
			notes: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newAcceptanceFake()
			clock := fake.clock()
			emulator := newGCSEmulator(clock.Now)
			tc.alter(emulator)
			// Two adapters, each with its own client: the run's, and the
			// other instance's.
			mine, theirs := &gcsCounting{next: emulator}, &gcsCounting{next: emulator}
			store := NewGCSStoreForTest(emulator.bucket, &http.Client{Transport: mine}, fixedAccessToken("acceptance"))
			other := NewGCSStoreForTest(emulator.bucket, &http.Client{Transport: theirs}, fixedAccessToken("acceptance"))
			run := NewStoreAcceptance(store, other, clock)
			var log lockedBuffer
			result := run.Run(t.Context(), &log)
			var failed []string
			for _, check := range result.Checks {
				if check.Err != nil {
					failed = append(failed, check.Name)
					t.Logf("%s: %v", check.Name, check.Err)
				}
			}
			if fmt.Sprint(failed) != fmt.Sprint(tc.fails) {
				t.Errorf("the checks that failed: %q; the ones that had to: %q", failed, tc.fails)
			}
			for _, note := range result.Notes {
				if !tc.notes || !strings.Contains(note, raceNote) {
					t.Errorf("a note the run may not have: %s", note)
				}
			}
			if result.Clear != nil || result.Listing != nil || len(result.Left) != 0 {
				t.Errorf("after the run: clearing %v, listing %v, left %q", result.Clear, result.Listing, result.Left)
			}
			if left := emulator.names(); len(left) != 0 {
				t.Errorf("after the run the store holds %q", left)
			}
			if tc.fails == nil && (mine.count() == 0 || theirs.count() == 0) {
				t.Errorf("requests: %d through the run's client, %d through the other's; a listing that follows a write goes through the other",
					mine.count(), theirs.count())
			}
			if tc.noWriteTurnedAway && emulator.writesTurnedAway != 0 {
				t.Errorf("%d writes were turned away as too quick; the late writer of a round has to wait after its read", emulator.writesTurnedAway)
			}
			t.Logf("answered with 429: %d writes, %d removals", emulator.writesTurnedAway, emulator.removalsTurnedAway)
		})
	}
}

func TestStoreAcceptanceClearWaitsBetweenRounds(t *testing.T) {
	// An object written a moment ago: the store turns its removal away as a
	// second change within a second, and the next round, a pause later,
	// removes it.
	fake := newAcceptanceFake()
	clock := fake.clock()
	emulator := newGCSEmulator(clock.Now)
	emulator.throttle = throttleChanges
	store := NewGCSStoreForTest(emulator.bucket, &http.Client{Transport: emulator}, fixedAccessToken("acceptance"))
	run := NewStoreAcceptance(store, nil, clock)
	if _, err := run.put(t.Context(), run.Prefix()+"just-written.json", []byte(`{}`), 0); err != nil {
		t.Fatal(err)
	}
	if err := run.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	if emulator.removalsTurnedAway != 1 || len(emulator.names()) != 0 {
		t.Errorf("%d removals turned away; the store holds %q", emulator.removalsTurnedAway, emulator.names())
	}
}
