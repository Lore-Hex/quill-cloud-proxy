// Package settleoutbox is the enclave half of the durable settle outbox
// (quill-router docs/design/durable-settle-outbox.md §9,
// fast-admission-enclave-direct.md §3 E4): a settle or refund the enclave
// could not deliver is written as a GCS object so a later sweeper, running in
// a sibling enclave, can replay it. The object carries the frozen terminal's
// exact bytes, the authority that holds the authorization, and the boot-auth
// header the writing boot computed for that replay. The sweeper is in
// sweeper.go.
//
// Nothing here is reached unless an object store is configured. The object
// body is the frozen terminal, which carries no prompt, output, key or token.
package settleoutbox

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	// Version is the object envelope version. A sweeper refuses what it does
	// not know.
	Version = 1
	// ObjectPrefix is where pending objects live. The sweeper lists it.
	ObjectPrefix = "trustedrouter-settle-outbox/v1/pending/"

	KindSettle = "settle"
	KindRefund = "refund"

	// ReasonFirstFailure is the reason of a copy offered while the retry queue
	// still holds its job (see Parked).
	ReasonFirstFailure = "first_failure"

	defaultQueueSize    = 4096
	defaultWriteTimeout = 20 * time.Second
	writeAttempts       = 3
	writeRetryDelay     = 500 * time.Millisecond
)

// ObjectStore is the create-only slice of batch.ObjectStore the outbox uses.
// *batch.GCSStore satisfies it.
type ObjectStore interface {
	Put(context.Context, string, []byte, batch.PutCondition) (batch.StoredObject, error)
}

// Entry is one terminal to park, and why.
type Entry struct {
	Terminal trustedrouter.FrozenTerminal
	// Reason names why the entry was offered: first_failure, retry_exhausted,
	// queue_full, evicted, queue_disabled or shutdown. The sweeper logs it.
	// The writer reads one thing from it: a first failure is of a job the
	// retry queue still holds (see Parked).
	Reason string
	// Attempts is how many deliveries the enclave tried before parking.
	Attempts int
}

// Parked is one entry's place with the writer, for a job that the retry queue
// still holds. Its methods never wait for the store, and a nil one is inert.
type Parked struct {
	writer *Writer
	entry  Entry
	// settled is closed by Settled.
	settled chan struct{}

	// Guarded by writer.mu.
	line    *list.List // the line it waits in, nil once it has left it
	elem    *list.Element
	kept    bool // the retry queue has let go of the job, or never had it
	again   bool // Keep asked for one more round of tries
	written bool
	lost    bool // the writer has let go of it unwritten
}

// Settled says that the terminal has its answer and needs no copy. One still
// in line leaves it; one being written has its current try, and no more.
func (p *Parked) Settled() {
	if p == nil {
		return
	}
	p.writer.mu.Lock()
	defer p.writer.mu.Unlock()
	if p.isSettled() {
		return
	}
	close(p.settled)
	if p.line != nil {
		p.writer.leave(p)
		p.writer.finished()
	}
}

func (p *Parked) isSettled() bool {
	select {
	case <-p.settled:
		return true
	default:
		return false
	}
}

// Keep says that the retry queue is letting go of the job, so the copy is all
// that is left of it. It reports whether the writer has the copy in the store
// or will go on trying: one in line moves ahead of every job still being
// retried, and one being written gets one more round of tries if this one
// fails. False means that the writer holds it no longer, since it gave up or
// its line is full, and the caller offers the entry again.
func (p *Parked) Keep() bool {
	if p == nil {
		return false
	}
	w := p.writer
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case p.written:
		return true
	case p.lost || p.isSettled():
		return false
	case p.kept:
		return true
	case p.line == nil:
		p.kept, p.again = true, true
		return true
	}
	w.leave(p)
	if w.kept.Len() >= w.limit {
		p.lost = true
		w.finished()
		return false
	}
	p.kept = true
	w.enter(p, &w.kept)
	return true
}

// Object is the envelope written to the store.
type Object struct {
	Version int    `json:"version"`
	Kind    string `json:"kind"`
	// Path and Body are the frozen terminal: the replay posts exactly Body
	// to BaseURL+Path. Body is base64 on the wire so the bytes survive any
	// JSON re-encoding untouched.
	Path       string `json:"path"`
	Body       []byte `json:"body"`
	BodySHA256 string `json:"body_sha256"`
	// BaseURL is the billing authority that holds the authorization, or
	// empty when the original send was unpinned.
	BaseURL string `json:"base_url,omitempty"`
	// BootAuth is the X-TR-Boot-Auth header value for the replay: the
	// writing boot's signature over POST, Path and Body
	// (spendlease.AuthorizeDigest), so a sibling enclave can replay without
	// this boot's key. The writer signs only with a boot key the control
	// plane was told about at registration (Client.RegisteredBootSigner);
	// otherwise it is empty, and an object without it is unverified: the
	// sweeper must not replay it as trusted.
	BootAuth string `json:"boot_auth,omitempty"`
	BootKID  string `json:"boot_kid,omitempty"`

	AuthorizationID string `json:"authorization_id,omitempty"`
	Reason          string `json:"reason"`
	Attempts        int    `json:"attempts"`
	WrittenAt       string `json:"written_at"`
}

// Kind names the terminal a path carries.
func Kind(path string) (string, error) {
	switch path {
	case "/internal/gateway/settle":
		return KindSettle, nil
	case "/internal/gateway/refund":
		return KindRefund, nil
	default:
		return "", fmt.Errorf("settleoutbox: path %q is not a settle or refund", path)
	}
}

// ObjectName is the pending object for a terminal. It is a function of the
// kind, the authorization and the exact body, so the same terminal parked
// twice is one object and a corrected body is another; both replay
// idempotently at the router, which keeps the first writer.
func ObjectName(kind, authorizationID string, body []byte) string {
	digest := sha256.Sum256(body)
	id := strings.TrimSpace(authorizationID)
	if id == "" || strings.ContainsAny(id, "/\\?#%\n\r\t ") || len(id) > 128 {
		id = "unnamed"
	}
	return ObjectPrefix + kind + "/" + id + "/" + hex.EncodeToString(digest[:16]) + ".json"
}

// Encode builds the object for entry, signing the replay with signer when one
// is given. It returns the object's name and its bytes.
func Encode(entry Entry, signer spendlease.DigestSigner, now time.Time) (string, []byte, error) {
	kind, err := Kind(entry.Terminal.Path)
	if err != nil {
		return "", nil, err
	}
	if len(entry.Terminal.Body) == 0 {
		return "", nil, errors.New("settleoutbox: empty terminal body")
	}
	digest := sha256.Sum256(entry.Terminal.Body)
	object := Object{
		Version:         Version,
		Kind:            kind,
		Path:            entry.Terminal.Path,
		Body:            entry.Terminal.Body,
		BodySHA256:      hex.EncodeToString(digest[:]),
		BaseURL:         entry.Terminal.BaseURL,
		BootAuth:        entry.Terminal.BootAuth,
		AuthorizationID: authorizationID(entry.Terminal.Body),
		Reason:          entry.Reason,
		Attempts:        entry.Attempts,
		WrittenAt:       now.UTC().Format(time.RFC3339Nano),
	}
	if object.BootAuth == "" && signer != nil && signer.Kid() != "" {
		auth, err := spendlease.SignAuthorize(signer, http.MethodPost, entry.Terminal.Path, entry.Terminal.Body)
		if err != nil {
			return "", nil, fmt.Errorf("settleoutbox: sign replay: %w", err)
		}
		object.BootAuth = auth.HeaderValue()
		object.BootKID = auth.KID
	}
	data, err := json.Marshal(object)
	if err != nil {
		return "", nil, err
	}
	return ObjectName(kind, object.AuthorizationID, entry.Terminal.Body), data, nil
}

// Decode reads an object and checks its body digest. The sweeper and the
// tests use it.
func Decode(data []byte) (Object, error) {
	var object Object
	if err := json.Unmarshal(data, &object); err != nil {
		return Object{}, err
	}
	if object.Version != Version {
		return Object{}, fmt.Errorf("settleoutbox: object version %d is not %d", object.Version, Version)
	}
	if _, err := Kind(object.Path); err != nil {
		return Object{}, err
	}
	digest := sha256.Sum256(object.Body)
	if object.BodySHA256 != hex.EncodeToString(digest[:]) {
		return Object{}, errors.New("settleoutbox: body digest mismatch")
	}
	return object, nil
}

// Terminal rebuilds the frozen terminal an object holds.
func (o Object) Terminal() trustedrouter.FrozenTerminal {
	return trustedrouter.FrozenTerminal{Path: o.Path, Body: o.Body, BaseURL: o.BaseURL, BootAuth: o.BootAuth}
}

func authorizationID(body []byte) string {
	var fields struct {
		AuthorizationID string `json:"authorization_id"`
	}
	if json.Unmarshal(body, &fields) != nil {
		return ""
	}
	return fields.AuthorizationID
}

// Result is what one write did.
type Result struct {
	Name string
	// AlreadyDurable is true when the object existed with this name: the
	// same terminal was parked before, which is as good as writing it.
	AlreadyDurable bool
}

// Writer parks terminals in an object store. Writes are done by one goroutine,
// so no request or retry path waits on GCS.
//
// Its line is in two parts. The copies of jobs the retry queue has let go of
// (kept) are written first, and their number is limited. The copies of jobs
// it is still retrying come after them and have no limit here: the retry
// queue bounds how many jobs it holds (see settlementRetryQueue.outbox).
type Writer struct {
	store  ObjectStore
	signer spendlease.DigestSigner
	logf   func(string, ...any)
	now    func() time.Time

	writeTimeout time.Duration
	retryDelay   time.Duration
	limit        int

	startOnce sync.Once
	notify    chan struct{}

	mu       sync.Mutex
	kept     list.List
	retrying list.List
	// pending counts the entries in line and the one being written, so that
	// Flush waits for them all.
	pending int
	drained *sync.Cond
	dropped int
}

// NewWriter returns a writer over store. signer may be nil (no boot auth in
// the objects); logf may be nil.
func NewWriter(store ObjectStore, signer spendlease.DigestSigner, logf func(string, ...any)) *Writer {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	w := &Writer{
		store:        store,
		signer:       signer,
		logf:         logf,
		now:          time.Now,
		writeTimeout: defaultWriteTimeout,
		retryDelay:   writeRetryDelay,
		limit:        defaultQueueSize,
		notify:       make(chan struct{}, 1),
	}
	w.drained = sync.NewCond(&w.mu)
	return w
}

// Write parks one entry now. A 412 from the store means the object exists.
func (w *Writer) Write(ctx context.Context, entry Entry) (Result, error) {
	if w == nil || w.store == nil {
		return Result{}, errors.New("settleoutbox: no store")
	}
	name, data, err := Encode(entry, w.signer, w.now())
	if err != nil {
		return Result{}, err
	}
	_, err = w.store.Put(ctx, name, data, batch.PutCondition{Generation: 0})
	switch {
	case err == nil:
		return Result{Name: name}, nil
	case errors.Is(err, batch.ErrPrecondition):
		return Result{Name: name, AlreadyDurable: true}, nil
	default:
		return Result{Name: name}, err
	}
}

// Start runs the write goroutine until ctx ends.
func (w *Writer) Start(ctx context.Context) {
	if w == nil {
		return
	}
	w.startOnce.Do(func() { go w.run(ctx) })
}

// Offer takes entry without waiting for the store. It returns nil, and logs,
// when the line of kept entries is full: the terminal is then lost as it was
// before the outbox. A first failure is always taken.
func (w *Writer) Offer(entry Entry) *Parked {
	if w == nil {
		return nil
	}
	p := &Parked{writer: w, entry: entry, settled: make(chan struct{}), kept: entry.Reason != ReasonFirstFailure}
	line := &w.retrying
	w.mu.Lock()
	if p.kept {
		if w.kept.Len() >= w.limit {
			w.dropped++
			w.mu.Unlock()
			w.logf("settle_outbox.drop auth_id=%q kind=%q reason=%q queue_full=true", authorizationID(entry.Terminal.Body), kindOf(entry.Terminal.Path), entry.Reason)
			return nil
		}
		line = &w.kept
	}
	w.pending++
	w.enter(p, line)
	w.mu.Unlock()
	select {
	case w.notify <- struct{}{}:
	default:
	}
	return p
}

// enter, leave and finished are called with w.mu held.
func (w *Writer) enter(p *Parked, line *list.List) {
	p.line, p.elem = line, line.PushBack(p)
}

func (w *Writer) leave(p *Parked) {
	p.line.Remove(p.elem)
	p.line, p.elem = nil, nil
}

func (w *Writer) finished() {
	w.pending--
	w.drained.Broadcast()
}

// Flush waits until every entry in line and the one being written are done
// with, or until ctx ends. Call it at shutdown after the retry queue has
// drained.
func (w *Writer) Flush(ctx context.Context) error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	if w.pending == 0 {
		w.mu.Unlock()
		return nil
	}
	stop := context.AfterFunc(ctx, func() {
		w.mu.Lock()
		w.drained.Broadcast()
		w.mu.Unlock()
	})
	defer stop()
	defer w.mu.Unlock()
	for w.pending > 0 {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("settleoutbox: %d entries still pending: %w", w.pending, err)
		}
		w.drained.Wait()
	}
	return nil
}

// Pending reports the entries in line and the one being written.
func (w *Writer) Pending() int {
	if w == nil {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.pending
}

// next takes the first entry out of line, nil when there is none.
func (w *Writer) next() *Parked {
	w.mu.Lock()
	defer w.mu.Unlock()
	first := w.kept.Front()
	if first == nil {
		first = w.retrying.Front()
	}
	if first == nil {
		return nil
	}
	p := first.Value.(*Parked)
	w.leave(p)
	return p
}

func (w *Writer) run(ctx context.Context) {
	for ctx.Err() == nil {
		p := w.next()
		if p == nil {
			select {
			case <-ctx.Done():
			case <-w.notify:
			}
			continue
		}
		for !w.writeWithRetry(ctx, p) {
		}
		w.mu.Lock()
		w.finished()
		w.mu.Unlock()
	}
}

// writeWithRetry makes one round of tries to write p, and reports whether the
// writer is done with it: it is in the store, or needs no copy, or is given
// up. It is not done when Keep asked for another round meanwhile.
func (w *Writer) writeWithRetry(ctx context.Context, p *Parked) bool {
	entry := p.entry
	authID := authorizationID(entry.Terminal.Body)
	kind := kindOf(entry.Terminal.Path)
	for attempt := 1; attempt <= writeAttempts && ctx.Err() == nil && !p.isSettled(); attempt++ {
		writeCtx, cancel := context.WithTimeout(ctx, w.writeTimeout)
		result, err := w.Write(writeCtx, entry)
		cancel()
		if err == nil {
			w.mu.Lock()
			p.written = true
			w.mu.Unlock()
			w.logf("settle_outbox.written object=%q auth_id=%q kind=%q reason=%q attempts=%d already_durable=%t",
				result.Name, authID, kind, entry.Reason, entry.Attempts, result.AlreadyDurable)
			return true
		}
		w.logf("settle_outbox.write_failed auth_id=%q kind=%q reason=%q write_attempt=%d err=%q",
			authID, kind, entry.Reason, attempt, err.Error())
		if attempt == writeAttempts {
			break
		}
		timer := time.NewTimer(w.retryDelay * time.Duration(attempt))
		select {
		case <-ctx.Done():
		case <-p.settled:
		case <-timer.C:
		}
		timer.Stop()
	}
	w.mu.Lock()
	settled, again := p.isSettled(), p.again && ctx.Err() == nil
	p.again = false
	p.lost = !settled && !again
	w.mu.Unlock()
	if !settled && !again {
		w.logf("settle_outbox.lost auth_id=%q kind=%q reason=%q", authID, kind, entry.Reason)
	}
	return settled || !again
}

func kindOf(path string) string {
	kind, err := Kind(path)
	if err != nil {
		return ""
	}
	return kind
}
