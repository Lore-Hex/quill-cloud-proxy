package batch

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	ObjectType       = "batch"
	CompletionWindow = "24h"

	StatusValidating = "validating"
	StatusInProgress = "in_progress"
	StatusFinalizing = "finalizing"
	StatusCompleted  = "completed"
	StatusFailed     = "failed"
	StatusExpired    = "expired"
	StatusCancelling = "cancelling"
	StatusCancelled  = "cancelled"
)

var supportedEndpoints = map[string]struct{}{
	"/v1/chat/completions": {},
	"/v1/responses":        {},
	"/v1/messages":         {},
	"/v1/embeddings":       {},
}

type Request struct {
	CustomID string          `json:"custom_id"`
	Body     json.RawMessage `json:"body"`
}

type CreateRequest struct {
	Endpoint      string    `json:"endpoint"`
	Model         string    `json:"model"`
	Requests      []Request `json:"requests"`
	pool          *auctionPoolConfig
	auctionBounds []trustedrouter.AuctionRequestBound
	// sealed is set for a sealed create. Its requests go to confidential
	// providers unless they ask for another level, so an embeddings request may
	// name one there (normalizedBody).
	sealed bool
}

type RequestCounts struct {
	Total     int `json:"total"`
	Completed int `json:"completed"`
	Failed    int `json:"failed"`
}

type Usage struct {
	PromptTokens     int     `json:"prompt_tokens"`
	CompletionTokens int     `json:"completion_tokens"`
	TotalTokens      int     `json:"total_tokens"`
	Cost             float64 `json:"cost"`
	IsBYOK           bool    `json:"is_byok"`
	CostMicrodollars int     `json:"-"`
	GenerationID     string  `json:"-"`
	Provider         string  `json:"-"`
	Region           string  `json:"-"`
}

type ResultResponse struct {
	StatusCode int    `json:"status_code"`
	RequestID  string `json:"request_id"`
	Body       any    `json:"body"`
}

type Result struct {
	ID       string          `json:"id"`
	CustomID string          `json:"custom_id"`
	Response *ResultResponse `json:"response"`
	Error    any             `json:"error"`
	Usage    Usage           `json:"-"`
}

// itemCheckpoint is encrypted and never returned to callers. Keep internal
// integer accounting beside the public result so a worker restart can rebuild
// aggregate usage without rerunning or double-charging completed items.
type itemCheckpoint struct {
	Result           Result `json:"result"`
	Usage            Usage  `json:"usage"`
	CostMicrodollars int    `json:"cost_microdollars"`
	GenerationID     string `json:"generation_id,omitempty"`
	Provider         string `json:"provider,omitempty"`
	Region           string `json:"region,omitempty"`
}

// itemStateCheckpoint is the compact recovery index for an item result. The
// full result remains the source of truth; this companion object lets workers
// rebuild progress and aggregate billing without materializing response bodies.
type itemStateCheckpoint struct {
	Finished         bool   `json:"finished"`
	Failed           bool   `json:"failed"`
	Usage            Usage  `json:"usage"`
	CostMicrodollars int    `json:"cost_microdollars"`
	GenerationID     string `json:"generation_id,omitempty"`
	Provider         string `json:"provider,omitempty"`
	Region           string `json:"region,omitempty"`
}

// marshalItemStateCheckpoint is the one encoding of an item's state
// checkpoint, for every kind of job that keeps one.
func marshalItemStateCheckpoint(state itemState) ([]byte, error) {
	return json.Marshal(itemStateCheckpoint{
		Finished:         state.finished,
		Failed:           state.failed,
		Usage:            state.usage,
		CostMicrodollars: state.usage.CostMicrodollars,
		GenerationID:     state.usage.GenerationID,
		Provider:         state.usage.Provider,
		Region:           state.usage.Region,
	})
}

// unmarshalItemStateCheckpoint reads a checkpoint that
// marshalItemStateCheckpoint wrote.
func unmarshalItemStateCheckpoint(plaintext []byte) (itemState, error) {
	var checkpoint itemStateCheckpoint
	if err := json.Unmarshal(plaintext, &checkpoint); err != nil {
		return itemState{}, err
	}
	checkpoint.Usage.CostMicrodollars = checkpoint.CostMicrodollars
	checkpoint.Usage.GenerationID = checkpoint.GenerationID
	checkpoint.Usage.Provider = checkpoint.Provider
	checkpoint.Usage.Region = checkpoint.Region
	return itemState{
		finished: checkpoint.Finished,
		failed:   checkpoint.Failed,
		usage:    checkpoint.Usage,
	}, nil
}

type PoolInfo struct {
	MaxPrice     string `json:"max_price"`
	FinishWithin string `json:"finish_within"`
	OnDeadline   string `json:"on_deadline"`
	MinPrivacy   string `json:"min_privacy"`
	OrderID      string `json:"order_id"`
}

type Batch struct {
	ID               string        `json:"id"`
	Object           string        `json:"object"`
	Endpoint         string        `json:"endpoint"`
	Model            string        `json:"model"`
	CompletionWindow string        `json:"completion_window"`
	Status           string        `json:"status"`
	CreatedAt        int64         `json:"created_at"`
	FinalizedAt      *int64        `json:"finalized_at"`
	RequestCounts    RequestCounts `json:"request_counts"`
	Usage            *Usage        `json:"usage"`
	Results          []Result      `json:"results"`
	Error            any           `json:"error"`
	Pool             *PoolInfo     `json:"pool,omitempty"`
}

// PreparedBatch is an authenticated batch read whose terminal results can be
// consumed incrementally. Callers must read Next in order and must not reuse a
// PreparedBatch concurrently. A read from PrepareGet is work of the service
// until the caller releases it (Release): the service's Stop waits for it.
type PreparedBatch struct {
	storage *storageOperation
	// side is a shadow job's side for the read, which checks every result it
	// opens.
	side      *shadowJob
	Batch     Batch
	ResultSet bool

	service     *Service
	batchID     string
	auction     bool
	present     []bool
	auctionRuns []string
	next        int
	legacy      []Result
	// release ends the read's admission, once; released reports that it
	// was called.
	release  func()
	released bool
}

// errReadReleased refuses a result of a read that was released.
var errReadReleased = errors.New("batch: the read was released")

// Release ends the read. A read that has been prepared goes on to its end
// even after the service's Stop was called, and Stop waits until it is
// released; every caller of PrepareGet releases its read when it stops
// reading, at its end or before. Next after Release returns an error.
// Release may be called more than once.
func (p *PreparedBatch) Release() {
	if p == nil {
		return
	}
	p.released = true
	if p.release != nil {
		p.release()
	}
}

// Next returns the next persisted result in request order.
func (p *PreparedBatch) Next(ctx context.Context) (Result, bool, error) {
	if p != nil && p.released {
		return Result{}, false, errReadReleased
	}
	if p != nil {
		ctx = storageContext(ctx, p.storage)
		if err := storageCheck(ctx); err != nil {
			return Result{}, false, err
		}
		ctx = shadowContext(ctx, p.side, ShadowRead)
	}
	if p == nil || !p.ResultSet {
		return Result{}, false, nil
	}
	if len(p.legacy) > 0 {
		if p.next >= len(p.legacy) {
			return Result{}, false, nil
		}
		result := p.legacy[p.next]
		p.next++
		if err := storageCheck(ctx); err != nil {
			return Result{}, false, err
		}
		return result, true, nil
	}
	if len(p.auctionRuns) > 0 {
		for p.next < len(p.auctionRuns) {
			index := p.next
			p.next++
			run := p.auctionRuns[index]
			if run == "" {
				continue
			}
			stored, err := p.service.store.Get(ctx, auctionItemResultName(p.batchID, index, run))
			if err != nil {
				return Result{}, false, err
			}
			result, err := p.service.openItemResultAt(ctx, p.batchID, index, stored.Name, stored.Data)
			if err != nil {
				return Result{}, false, err
			}
			if err := storageCheck(ctx); err != nil {
				return Result{}, false, err
			}
			return result, true, nil
		}
		return Result{}, false, nil
	}
	for p.next < len(p.present) {
		index := p.next
		p.next++
		if !p.present[index] {
			continue
		}
		name := itemResultName(p.batchID, index)
		if p.auction {
			name = auctionOldItemResultName(p.batchID, index)
		}
		stored, err := p.service.store.Get(ctx, name)
		if err != nil {
			return Result{}, false, err
		}
		result, err := p.service.openItemResultAt(ctx, p.batchID, index, stored.Name, stored.Data)
		if err != nil {
			return Result{}, false, err
		}
		if err := storageCheck(ctx); err != nil {
			return Result{}, false, err
		}
		return result, true, nil
	}
	return Result{}, false, nil
}

type encryptedPayload struct {
	APIKeyLookupHash string    `json:"api_key_lookup_hash"`
	Requests         []Request `json:"requests"`
}

type job struct {
	// Local clock pair from the write that set LeaseUntil. Never persisted.
	leaseStart leaseSample
	storage    *storageOperation
	// side is a shadow job's side (nil for every other job), from its create
	// or from the record's load; it is never stored.
	side *shadowJob
	Batch
	OwnerLookupHash string `json:"owner_lookup_hash"`
	InputObject     string `json:"input_object"`
	ResultsObject   string `json:"results_object,omitempty"`
	LeaseOwner      string `json:"lease_owner,omitempty"`
	LeaseUntil      int64  `json:"lease_until,omitempty"`
	NextAttemptAt   int64  `json:"next_attempt_at,omitempty"`
	ExpiryAttempts  int    `json:"expiry_attempts,omitempty"`
	ExpiresAt       int64  `json:"expires_at"`
	// Schema 2 members, kept on every rewrite because they live on the
	// struct, and left out when they are not set so every existing record
	// keeps its exact bytes. Sealed left out reads as false. EndBound is a
	// pointer because a record of schema 2 has the member whatever its
	// value, and a record of schema 1 does not have it: check 4 compares
	// the record's own JSON (matchesSchema2Copies).
	Sealed   bool   `json:"sealed,omitempty"`
	EndBound *int64 `json:"end_bound,omitempty"`
	EndedAt  int64  `json:"ended_at,omitempty"`
}

type jobMetadata = job

func (j *job) terminal() bool {
	switch j.Status {
	case StatusCompleted, StatusFailed, StatusExpired, StatusCancelled:
		return true
	default:
		return false
	}
}

func newJob(id, ownerHash string, req CreateRequest, now time.Time) job {
	return job{
		Batch: Batch{
			ID:               id,
			Object:           ObjectType,
			Endpoint:         req.Endpoint,
			Model:            req.Model,
			CompletionWindow: CompletionWindow,
			Status:           StatusValidating,
			CreatedAt:        now.Unix(),
			RequestCounts:    RequestCounts{Total: len(req.Requests)},
		},
		OwnerLookupHash: ownerHash,
		InputObject:     inputObjectName(id),
		ExpiresAt:       now.Add(24 * time.Hour).Unix(),
	}
}

type APIError struct {
	RetryAfter int `json:"-"`
	Status     int
	Message    string
	Type       string
	Code       string
	Param      string
	// index, when indexed, is the request at which an error about the
	// requests as a whole was found: the one at which the embeddings' total
	// passed its limit. No answer writes it. The sealed create names that
	// request in its sealed detail, where today's answer names only
	// "requests".
	index   int
	indexed bool
}

func (e *APIError) Error() string { return e.Message }

// CheckRead asks the permission at the moment a response is about to start.
func (p *PreparedBatch) CheckRead() *APIError {
	if p.storage != nil {
		if err := p.storage.check(); err != nil {
			return storageAPIError(err)
		}
	}
	return nil
}

// Writer checks before every further part of a prepared response is sent.
func (p *PreparedBatch) Writer(w io.Writer) io.Writer {
	if p.storage == nil {
		return w
	}
	return preparedWriter{w: w, operation: p.storage}
}

type preparedWriter struct {
	w         io.Writer
	operation *storageOperation
}

func (w preparedWriter) Write(data []byte) (int, error) {
	if err := w.operation.check(); err != nil {
		return 0, err
	}
	return w.w.Write(data)
}
