package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	gcsAPIBase       = "https://storage.googleapis.com/storage/v1"
	gcsUploadBase    = "https://storage.googleapis.com/upload/storage/v1"
	maxGCSObjectSize = 256 * 1024 * 1024
)

var (
	ErrNotFound     = errors.New("batch object not found")
	ErrPrecondition = errors.New("batch object precondition failed")
	ErrThrottled    = errors.New("batch object write throttled")
)

type refusalNoticeKey struct{}

// noticeRefusal has a store that finds a conditional write made in ctx
// refused (ErrPrecondition) call refused as soon as it knows, before
// anything else it does: before it closes the store's answer, which can
// wait. A worker whose rewrite of its job's record under a lease is refused
// has lost the job, and publishes the loss there (jobLease.writeManaged).
func noticeRefusal(ctx context.Context, refused func()) context.Context {
	return context.WithValue(ctx, refusalNoticeKey{}, refused)
}

// refusalNoticed is what a store calls once it knows that a conditional
// write made in ctx was refused.
func refusalNoticed(ctx context.Context) {
	if refused, _ := ctx.Value(refusalNoticeKey{}).(func()); refused != nil {
		refused()
	}
}

// refusedGCSPut preserves the store's error text for existing callers.
// Only a client error other than "already exists" is a definite refusal.
type refusedGCSPut struct{ error }

type StoredObject struct {
	Name       string
	Data       []byte
	Generation int64
}

type ObjectMeta struct {
	Name       string
	Generation int64
	// Created is when the store made this generation (timeCreated), from
	// List only. It is zero when the store's answer had no time that parses;
	// ListTimed is for a reader that cannot do without it.
	Created time.Time
}

type PutCondition struct {
	// Generation 0 means create-only. A positive value means compare-and-set.
	Generation int64
}

type ObjectStore interface {
	Get(context.Context, string) (StoredObject, error)
	Put(context.Context, string, []byte, PutCondition) (StoredObject, error)
	Delete(context.Context, string, int64) error
	List(context.Context, string, int, string) ([]ObjectMeta, string, error)
}

type AccessTokenSource interface {
	Token(context.Context) (string, error)
}

type GCSStore struct {
	bucket         string
	httpc          *http.Client
	tokens         AccessTokenSource
	maxObjectBytes int64
}

func NewGCSStoreWithTokenSource(bucket string, tokens AccessTokenSource) *GCSStore {
	httpc := &http.Client{Timeout: 45 * time.Second}
	return &GCSStore{
		bucket:         strings.TrimSpace(strings.TrimPrefix(bucket, "gs://")),
		httpc:          httpc,
		tokens:         tokens,
		maxObjectBytes: maxGCSObjectSize,
	}
}

// WithOwnConnections has the store send over connections it shares with no
// other client, so that another's call can be stuck on one without this one's
// getting stuck behind it. Call it before the store is used.
func (s *GCSStore) WithOwnConnections() *GCSStore {
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return s // a test's
	}
	s.httpc.Transport = transport.Clone()
	return s
}

func NewGCSStoreForTest(bucket string, httpc *http.Client, tokens AccessTokenSource) *GCSStore {
	return &GCSStore{bucket: bucket, httpc: httpc, tokens: tokens, maxObjectBytes: maxGCSObjectSize}
}

func (s *GCSStore) Get(ctx context.Context, name string) (StoredObject, error) {
	token, err := s.tokens.Token(ctx)
	if err != nil {
		return StoredObject{}, fmt.Errorf("batch gcs token: %w", err)
	}
	reqURL := fmt.Sprintf("%s/b/%s/o/%s?alt=media", gcsAPIBase, url.PathEscape(s.bucket), url.PathEscape(name))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return StoredObject{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := sendcheck.Do(s.httpc, req)
	if err != nil {
		return StoredObject{}, fmt.Errorf("batch gcs get: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return StoredObject{}, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return StoredObject{}, gcsStatusError("get", resp)
	}
	maxObjectBytes := s.maxObjectBytes
	if maxObjectBytes <= 0 || maxObjectBytes > maxGCSObjectSize {
		maxObjectBytes = maxGCSObjectSize
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxObjectBytes+1))
	if err != nil {
		return StoredObject{}, fmt.Errorf("batch gcs read: %w", err)
	}
	if int64(len(data)) > maxObjectBytes {
		return StoredObject{}, fmt.Errorf("batch gcs get: object too large")
	}
	generation, err := strconv.ParseInt(resp.Header.Get("X-Goog-Generation"), 10, 64)
	if err != nil || generation <= 0 {
		return StoredObject{}, fmt.Errorf("batch gcs get: missing generation")
	}
	return StoredObject{Name: name, Data: data, Generation: generation}, nil
}

func (s *GCSStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	stored, _, err := s.put(ctx, name, data, condition)
	return stored, err
}

// PutTimed writes like Put and also returns the time the store recorded for
// the generation it wrote: the object's timeCreated, which the store sets
// when it creates a generation. If the answer carries no such time, that is
// an error, and the object may have been written all the same.
func (s *GCSStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	stored, timeCreated, err := s.put(ctx, name, data, condition)
	if err != nil {
		return TimedObject{}, err
	}
	var text string
	if err := json.Unmarshal(timeCreated, &text); err != nil {
		return TimedObject{}, fmt.Errorf("batch gcs put: the answer carries no valid time")
	}
	at, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return TimedObject{}, fmt.Errorf("batch gcs put: the answer carries no valid time")
	}
	return TimedObject{Name: name, Generation: stored.Generation, Stored: at}, nil
}

// put is the one write. It returns what Put returns, and the timeCreated of
// the store's answer as the raw JSON it was sent as. Put does not look at
// it, so no form of it can make a Put fail that succeeded before.
func (s *GCSStore) put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, json.RawMessage, error) {
	maxObjectBytes := s.objectLimit()
	if int64(len(data)) > maxObjectBytes {
		return StoredObject{}, nil, fmt.Errorf("batch gcs put: object too large")
	}
	token, err := s.tokens.Token(ctx)
	if err != nil {
		return StoredObject{}, nil, fmt.Errorf("batch gcs token: %w", err)
	}
	values := url.Values{"uploadType": {"media"}, "name": {name}}
	values.Set("ifGenerationMatch", strconv.FormatInt(condition.Generation, 10))
	reqURL := fmt.Sprintf("%s/b/%s/o?%s", gcsUploadBase, url.PathEscape(s.bucket), values.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(data))
	if err != nil {
		return StoredObject{}, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := sendcheck.Do(s.httpc, req)
	if err != nil {
		return StoredObject{}, nil, fmt.Errorf("batch gcs put: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusPreconditionFailed {
		refusalNoticed(ctx)
		return StoredObject{}, nil, ErrPrecondition
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return StoredObject{}, nil, ErrThrottled
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		err := gcsStatusError("put", resp)
		// A conflict can mean the object already exists. Keep that and
		// precondition failures apart from definite refusals of a create.
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusConflict {
			err = refusedGCSPut{err}
		}
		return StoredObject{}, nil, err
	}
	var metadata struct {
		Generation  string          `json:"generation"`
		TimeCreated json.RawMessage `json:"timeCreated"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&metadata); err != nil {
		return StoredObject{}, nil, fmt.Errorf("batch gcs put metadata: %w", err)
	}
	generation, err := strconv.ParseInt(metadata.Generation, 10, 64)
	if err != nil || generation <= 0 {
		return StoredObject{}, nil, fmt.Errorf("batch gcs put: invalid generation")
	}
	return StoredObject{Name: name, Data: append([]byte(nil), data...), Generation: generation}, metadata.TimeCreated, nil
}

func (s *GCSStore) Delete(ctx context.Context, name string, generation int64) error {
	token, err := s.tokens.Token(ctx)
	if err != nil {
		return fmt.Errorf("batch gcs token: %w", err)
	}
	values := url.Values{}
	if generation > 0 {
		values.Set("ifGenerationMatch", strconv.FormatInt(generation, 10))
	}
	reqURL := fmt.Sprintf("%s/b/%s/o/%s", gcsAPIBase, url.PathEscape(s.bucket), url.PathEscape(name))
	if query := values.Encode(); query != "" {
		reqURL += "?" + query
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, reqURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := sendcheck.Do(s.httpc, req)
	if err != nil {
		return fmt.Errorf("batch gcs delete: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK, http.StatusNotFound:
		return nil
	case http.StatusPreconditionFailed:
		return ErrPrecondition
	case http.StatusTooManyRequests:
		return ErrThrottled
	default:
		return gcsStatusError("delete", resp)
	}
}

func (s *GCSStore) List(
	ctx context.Context,
	prefix string,
	limit int,
	pageToken string,
) ([]ObjectMeta, string, error) {
	token, err := s.tokens.Token(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("batch gcs token: %w", err)
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	values := url.Values{
		"prefix":     {prefix},
		"maxResults": {strconv.Itoa(limit)},
		"fields":     {"items(name,generation,timeCreated),nextPageToken"},
	}
	if pageToken != "" {
		values.Set("pageToken", pageToken)
	}
	reqURL := fmt.Sprintf("%s/b/%s/o?%s", gcsAPIBase, url.PathEscape(s.bucket), values.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := sendcheck.Do(s.httpc, req)
	if err != nil {
		return nil, "", fmt.Errorf("batch gcs list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", gcsStatusError("list", resp)
	}
	var decoded struct {
		NextPageToken string `json:"nextPageToken"`
		Items         []struct {
			Name       string `json:"name"`
			Generation string `json:"generation"`
			// Raw, so that a time of any shape costs its entry the time and
			// the page nothing.
			TimeCreated json.RawMessage `json:"timeCreated"`
		} `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&decoded); err != nil {
		return nil, "", fmt.Errorf("batch gcs list decode: %w", err)
	}
	out := make([]ObjectMeta, 0, len(decoded.Items))
	for _, item := range decoded.Items {
		generation, err := strconv.ParseInt(item.Generation, 10, 64)
		if err != nil || generation <= 0 || item.Name == "" {
			continue
		}
		var created time.Time
		if json.Unmarshal(item.TimeCreated, &created) != nil {
			created = time.Time{}
		}
		out = append(out, ObjectMeta{Name: item.Name, Generation: generation, Created: created})
	}
	return out, decoded.NextPageToken, nil
}

// ListTimed lists like List and returns each entry's generation and the time
// the store recorded for it (timeCreated). Unlike List it leaves nothing out:
// an entry whose name, generation or time is missing or does not parse fails
// the whole listing.
func (s *GCSStore) ListTimed(
	ctx context.Context,
	prefix string,
	limit int,
	pageToken string,
) ([]TimedObject, string, error) {
	token, err := s.tokens.Token(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("batch gcs token: %w", err)
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	values := url.Values{
		"prefix":     {prefix},
		"maxResults": {strconv.Itoa(limit)},
		"fields":     {"items(name,generation,timeCreated),nextPageToken"},
	}
	if pageToken != "" {
		values.Set("pageToken", pageToken)
	}
	reqURL := fmt.Sprintf("%s/b/%s/o?%s", gcsAPIBase, url.PathEscape(s.bucket), values.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := sendcheck.Do(s.httpc, req)
	if err != nil {
		return nil, "", fmt.Errorf("batch gcs list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", gcsStatusError("list", resp)
	}
	var decoded struct {
		NextPageToken string `json:"nextPageToken"`
		Items         []struct {
			Name        string `json:"name"`
			Generation  string `json:"generation"`
			TimeCreated string `json:"timeCreated"`
		} `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&decoded); err != nil {
		return nil, "", fmt.Errorf("batch gcs list decode: %w", err)
	}
	out := make([]TimedObject, 0, len(decoded.Items))
	for _, item := range decoded.Items {
		generation, err := strconv.ParseInt(item.Generation, 10, 64)
		if err != nil || generation <= 0 || item.Name == "" {
			return nil, "", fmt.Errorf("batch gcs list: an entry without a valid name and generation")
		}
		at, err := time.Parse(time.RFC3339Nano, item.TimeCreated)
		if err != nil {
			return nil, "", fmt.Errorf("batch gcs list: an entry without a valid time")
		}
		out = append(out, TimedObject{Name: item.Name, Generation: generation, Stored: at})
	}
	return out, decoded.NextPageToken, nil
}

// ListAfter lists objects under prefix whose names come behind the name
// after, in name order, at most limit of them, and reports whether the store
// has more behind the last one. Cloud Storage lists names in their order
// and can begin a listing at a name (startOffset, which includes that name
// itself; it is left out here). The page tokens of one call are used inside
// that call only, to go past a page that held nothing new.
func (s *GCSStore) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	if after != "" && !strings.HasPrefix(after, prefix) {
		return nil, false, fmt.Errorf("batch gcs list: the name to begin behind is not under the prefix")
	}
	var out []ObjectMeta
	last := after
	pageToken := ""
	// first: no item of this call has been looked at yet. The store's
	// listing begins at the name after itself, if that object is still
	// there; it is then the first item the call sees, on whichever page
	// that is, and it is left out. Anywhere else the name is out of order.
	first := true
	for page := 0; page < gcsListAfterPages; page++ {
		token, err := s.tokens.Token(ctx)
		if err != nil {
			return nil, false, fmt.Errorf("batch gcs token: %w", err)
		}
		values := url.Values{
			"prefix":     {prefix},
			"maxResults": {strconv.Itoa(limit)},
			"fields":     {"items(name,generation),nextPageToken"},
		}
		if after != "" {
			values.Set("startOffset", after)
		}
		if pageToken != "" {
			values.Set("pageToken", pageToken)
		}
		reqURL := fmt.Sprintf("%s/b/%s/o?%s", gcsAPIBase, url.PathEscape(s.bucket), values.Encode())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, false, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		decoded, err := s.listAfterPage(req)
		if err != nil {
			return nil, false, err
		}
		for _, item := range decoded.Items {
			generation, err := strconv.ParseInt(item.Generation, 10, 64)
			if err != nil || generation <= 0 || item.Name == "" {
				return nil, false, fmt.Errorf("batch gcs list: an entry without a valid name and generation")
			}
			if !strings.HasPrefix(item.Name, prefix) {
				return nil, false, fmt.Errorf("batch gcs list: an entry that is not under the prefix")
			}
			if first {
				first = false
				if after != "" && item.Name == after {
					continue
				}
			}
			if item.Name <= last {
				return nil, false, fmt.Errorf("batch gcs list: entries that are not in the order of their names")
			}
			last = item.Name
			out = append(out, ObjectMeta{Name: item.Name, Generation: generation})
		}
		if len(out) > limit {
			return nil, false, fmt.Errorf("batch gcs list: more entries than were asked for")
		}
		more := decoded.NextPageToken != ""
		if len(out) > 0 || !more {
			return out, more, nil
		}
		// A page with nothing new on it, and more behind it.
		if decoded.NextPageToken == pageToken {
			break
		}
		pageToken = decoded.NextPageToken
	}
	return nil, false, fmt.Errorf("batch gcs list: the listing did not advance")
}

// gcsListAfterPages: one call of ListAfter reads at most this many pages
// that hold nothing new before it gives up.
const gcsListAfterPages = 16

type gcsListAfterPage struct {
	NextPageToken string `json:"nextPageToken"`
	Items         []struct {
		Name       string `json:"name"`
		Generation string `json:"generation"`
	} `json:"items"`
}

func (s *GCSStore) listAfterPage(req *http.Request) (gcsListAfterPage, error) {
	var decoded gcsListAfterPage
	resp, err := sendcheck.Do(s.httpc, req)
	if err != nil {
		return decoded, fmt.Errorf("batch gcs list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return decoded, gcsStatusError("list", resp)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&decoded); err != nil {
		return decoded, fmt.Errorf("batch gcs list decode: %w", err)
	}
	return decoded, nil
}

func (s *GCSStore) objectLimit() int64 {
	if s.maxObjectBytes <= 0 || s.maxObjectBytes > maxGCSObjectSize {
		return maxGCSObjectSize
	}
	return s.maxObjectBytes
}

func gcsStatusError(operation string, resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("batch gcs %s status %d: %s", operation, resp.StatusCode, strings.TrimSpace(string(body)))
}
