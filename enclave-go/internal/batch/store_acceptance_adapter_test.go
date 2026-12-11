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
	// decide, if set, answers a write before its condition is looked at: it
	// is given the write's condition, the object's present generation and
	// the generation the object's last change replaced, and returns the
	// status to answer with (0: the write goes on as usual) and whether the
	// write is made all the same. decided counts the writes it answered.
	decide func(condition, present, replaced int64) (status int, made bool)

	mu       sync.Mutex
	next     int64
	objects  map[string]gcsEmulated
	first    map[string]time.Time
	changed  map[string]time.Time
	replaced map[string]int64
	decided  int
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
		replaced: map[string]int64{},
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
	if e.decide != nil {
		if status, made := e.decide(condition, present.generation, e.replaced[name]); status != 0 {
			e.decided++
			if made {
				e.write(name, data)
			}
			return gcsAnswer(request, status, fmt.Sprintf(`{"error":{"code":%d,"message":"answered by the test"}}`, status), nil), nil
		}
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
	object, created := e.write(name, data)
	body, err := json.Marshal(map[string]string{
		"name": name, "bucket": e.bucket, "generation": strconv.FormatInt(object.generation, 10),
		"timeCreated": gcsTime(created), "updated": gcsTime(object.created),
	})
	if err != nil {
		return nil, err
	}
	return gcsAnswer(request, http.StatusOK, string(body), nil), nil
}

// write makes a new generation of name, and returns it with the time the
// answer to the write gives for it. The caller holds mu.
func (e *gcsEmulator) write(name string, data []byte) (gcsEmulated, time.Time) {
	e.next++
	object := gcsEmulated{data: data, generation: e.next, created: e.now()}
	e.replaced[name] = e.objects[name].generation
	e.objects[name] = object
	e.changed[name] = object.created
	created := object.created
	if first, ok := e.first[name]; ok && e.firstTime {
		created = first
	} else if !ok {
		e.first[name] = object.created
	}
	return object, created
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
	e.replaced[name] = object.generation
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
	raceNote := "the conditions of a mark's rewrite: "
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
		{
			// A 409 is taken for a refusal only in a round from one
			// generation; each step of the mark's rewrite before the rounds
			// has to be refused with 412.
			name: "a store that answers 409 to a write against the generation its last change replaced",
			alter: func(e *gcsEmulator) {
				e.decide = func(condition, present, replaced int64) (int, bool) {
					if condition != 0 && condition != present && condition == replaced {
						return http.StatusConflict, false
					}
					return 0, false
				}
			},
			fails: []string{"the conditions of a mark's rewrite"},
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

func TestStoreAcceptanceUndecidedIsReadFromTheAdapter(t *testing.T) {
	// The errors are the adapter's own: a write answered 409 or 503 is
	// answered neither way; the answers the adapter has errors of its own for
	// (412, 429), another server error and any answer to a read are not.
	for _, tc := range []struct {
		call   string
		status int
		want   int
	}{
		{"write", http.StatusConflict, http.StatusConflict},
		{"write", http.StatusServiceUnavailable, http.StatusServiceUnavailable},
		{"write", http.StatusPreconditionFailed, 0},
		{"write", http.StatusTooManyRequests, 0},
		{"write", http.StatusInternalServerError, 0},
		{"read", http.StatusServiceUnavailable, 0},
		{"read", http.StatusConflict, 0},
	} {
		answer := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			return gcsAnswer(request, tc.status, fmt.Sprintf(`{"error":{"code":%d}}`, tc.status), nil), nil
		})
		store := NewGCSStoreForTest("acceptance-bucket", &http.Client{Transport: answer}, fixedAccessToken("acceptance"))
		var err error
		if tc.call == "write" {
			_, err = store.PutTimed(t.Context(), "acceptance/object.json", []byte(`{}`), PutCondition{})
		} else {
			_, err = store.Get(t.Context(), "acceptance/object.json")
		}
		if got := acceptanceUndecided(err); err == nil || got != tc.want {
			t.Errorf("a %s answered %d returned %v, taken as answered neither way with %d; it has to be %d", tc.call, tc.status, err, got, tc.want)
		}
	}
}

func TestStoreAcceptanceRoundsFromOneGenerationAnsweredNeitherWay(t *testing.T) {
	// The rounds from one generation, through the adapter, against a store
	// that answers a write of each round neither way: 409, which Cloud
	// Storage documents for a change that conflicts with another one made at
	// the same moment, or 503. In each round the write that won is the one
	// conditioned on the present generation, and the write that lost the one
	// conditioned on the generation the round's change replaced.
	lost := func(condition, present, replaced int64) bool {
		return condition != 0 && condition != present && condition == replaced
	}
	won := func(condition, present, _ int64) bool { return condition != 0 && condition == present }
	// everyOther picks every other create-only write where the mark is: in
	// each round, one of the two new instances' first writes. The store
	// calls it with its lock held.
	everyOther := func() func(condition, present, replaced int64) bool {
		writes := 0
		return func(condition, present, _ int64) bool {
			if condition != 0 || present == 0 {
				return false
			}
			writes++
			return writes%2 == 1
		}
	}
	cases := []struct {
		name   string
		which  func(condition, present, replaced int64) bool
		status int
		made   bool
		// firstTime: the store answers every write with the time of the
		// mark's first generation (gcsEmulator.firstTime). stillClock: the
		// store's clock stands still, so every generation has one time.
		firstTime, stillClock bool
		// fails is what the rounds' error has to say; "" means they pass.
		fails string
		// counted is how many rounds count, acknowledged how many writes
		// are acknowledged, and noted what each round's note says.
		counted, acknowledged int
		noted                 string
	}{
		{
			// Taken as the refusal it stands for: every round counts.
			name: "the write that lost answered 409", which: lost, status: http.StatusConflict,
			counted: acceptanceOneGenerationRounds, acknowledged: acceptanceOneGenerationRounds,
			noted: "the write that lost was answered 409 (a conflict), not 412",
		},
		{
			// A 409 is taken for a refusal only while the mark shows the
			// write that won, at its generation (here the mark differs from
			// it in nothing else) and with its time.
			name: "the write that lost answered 409 and made all the same", which: lost, status: http.StatusConflict, made: true,
			stillClock: true,
			fails:      "after the round the mark shows",
		},
		{
			name: "the write that lost answered 409, the store keeping one time per name", which: lost, status: http.StatusConflict,
			firstTime: true,
			fails:     "after the round the mark shows",
		},
		{
			// In each round one new instance's create-only write is answered
			// 409, and it writes no more: no two writes are made against one
			// generation, and no round counts.
			name: "one instance's create-only write answered 409", which: everyOther(), status: http.StatusConflict,
			counted: 0, acknowledged: acceptanceOneGenerationTries,
			noted: "is not counted: a write was answered neither way",
		},
		{
			// The write that lost may have been made before the one that won
			// replaced it: no round counts, and none fails.
			name: "the write that lost answered 503", which: lost, status: http.StatusServiceUnavailable,
			counted: 0, acknowledged: acceptanceOneGenerationTries,
			noted: "is not counted: a write was answered neither way",
		},
		{
			name: "the write that lost answered 503 and made all the same", which: lost, status: http.StatusServiceUnavailable, made: true,
			stillClock: true,
			fails:      "after the round the mark shows",
		},
		{
			// Nothing is acknowledged: the mark as the store shows it is what
			// the next round goes on from, and what has to be left at the end.
			name: "the write that won made and answered 503", which: won, status: http.StatusServiceUnavailable, made: true,
			counted: 0, acknowledged: 0,
			noted: "is not counted: a write was answered neither way",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newAcceptanceFake()
			clock := fake.clock()
			emulator := newGCSEmulator(clock.Now)
			emulator.firstTime = tc.firstTime
			if still := clock.Now(); tc.stillClock {
				emulator.now = func() time.Time { return still }
			}
			store := NewGCSStoreForTest(emulator.bucket, &http.Client{Transport: emulator}, fixedAccessToken("acceptance"))
			run := NewStoreAcceptance(store, nil, clock)
			markDir := run.Prefix() + "race/"
			first := run.writer("the first instance")
			mark := markDir + first.marks.workerID + ".json"
			written, _, err := first.write(t.Context(), mark)
			if err != nil {
				t.Fatal(err)
			}
			emulator.decide = func(condition, present, replaced int64) (int, bool) {
				if tc.which(condition, present, replaced) {
					return tc.status, tc.made
				}
				return 0, false
			}
			race := &acceptanceRace{acknowledged: map[int64]string{}, last: []TimedObject{written}}
			err = run.raceFromOneGeneration(t.Context(), markDir, mark, race)
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) {
					t.Fatalf("the rounds ended with %v; they have to fail: %s", err, tc.fails)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tries := acceptanceOneGenerationTries
			if tc.counted == acceptanceOneGenerationRounds {
				tries = acceptanceOneGenerationRounds
			}
			if emulator.decided != tries || len(race.acknowledged) != tc.acknowledged {
				t.Errorf("%d writes answered neither way and %d acknowledged; %d tries have to answer one each and acknowledge %d",
					emulator.decided, len(race.acknowledged), tries, tc.acknowledged)
			}
			// Each round's note shows the adapter's own error.
			roundNotes, counted := 0, ""
			for _, note := range run.Notes() {
				switch {
				case strings.Contains(note, tc.noted) && strings.Contains(note, fmt.Sprintf("failed: batch gcs put status %d:", tc.status)):
					roundNotes++
				case strings.Contains(note, " rounds of two writes against one generation "):
					counted = note
				default:
					t.Errorf("a note the rounds may not have: %s", note)
				}
			}
			if roundNotes != tries {
				t.Errorf("%d rounds noted; each of the %d tries has to be: %q", roundNotes, tries, run.Notes())
			}
			want := fmt.Sprintf("%d of %d rounds of two writes against one generation at the same moment were counted in %d tries",
				tc.counted, acceptanceOneGenerationRounds, tries)
			if (tc.counted < acceptanceOneGenerationRounds) != strings.Contains(counted, want) {
				t.Errorf("the note of the rounds counted: %q; %d rounds count", counted, tc.counted)
			}
			if err := run.raceLeft(t.Context(), markDir, mark, race); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestStoreAcceptanceRoundsOfTwoInstancesTakeNoAnswerForARefusal(t *testing.T) {
	// Only the rounds from one generation take a 409 for a refusal, or let a
	// round with a 503 pass uncounted: in the rounds of the two instances, a
	// write the store answers neither way fails the check, as before.
	for _, status := range []int{http.StatusConflict, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			fake := newAcceptanceFake()
			clock := fake.clock()
			emulator := newGCSEmulator(clock.Now)
			store := NewGCSStoreForTest(emulator.bucket, &http.Client{Transport: emulator}, fixedAccessToken("acceptance"))
			run := NewStoreAcceptance(store, nil, clock)
			first, second := run.writer("the first instance"), run.writer("the second instance")
			mark := run.Prefix() + "race/" + first.marks.workerID + ".json"
			written, _, err := first.write(t.Context(), mark)
			if err != nil {
				t.Fatal(err)
			}
			// The second instance's write, conditioned on no generation while
			// the mark is there, is answered so in place of 412.
			emulator.decide = func(condition, present, _ int64) (int, bool) {
				if condition != present {
					return status, false
				}
				return 0, false
			}
			race := &acceptanceRace{acknowledged: map[int64]string{}, last: []TimedObject{written}}
			err = run.raceTwoInstances(t.Context(), mark, first, second, race)
			if want := fmt.Sprintf("ended with: batch gcs put status %d:", status); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("the rounds ended with %v; they have to fail: %s", err, want)
			}
		})
	}
}
