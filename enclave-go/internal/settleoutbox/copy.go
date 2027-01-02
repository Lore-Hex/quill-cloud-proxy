package settleoutbox

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// A copy is written when a job fails for the first time, so that the charge
// outlives a gateway that dies before it has an answer or parks the job. It
// adds to what the Writer and its Sweeper do, and takes nothing from them:
// copies have a prefix, a client and a sweeper of their own, and no entry, no
// flush and no sweep of pending objects waits for one. The gateway removes the
// copy once the job has its answer or its entry is in the store. So a sweeper
// replays those of a gateway that died, those of jobs whose entries were refused
// or lost, and the odd one left behind or replayed while its job is still
// retried, which the router answers as settled already.
const (
	// CopyPrefix is where copies live. Only a NewCopySweeper lists it.
	CopyPrefix      = "trustedrouter-settle-outbox/v1/copies/"
	copyLeasePrefix = "trustedrouter-settle-outbox/v1/copy-lease/"

	// ReasonFirstFailure is the reason of a Copy.
	ReasonFirstFailure = "first_failure"

	// copyTimeout bounds one call for a copy. The next copy waits for it.
	copyTimeout = 5 * time.Second
	// copyPageSize is larger than a sweep's, the most that GCS lists at once:
	// the copies of jobs still being retried are on the page too, and skipped.
	copyPageSize = 1000
)

// copyLimit is the most copies that wait or are written at once, as many as the
// retry queue holds by default. Past it a job has no copy, as before copies, and
// says so: in an outage that goes on, copies do not each keep a goroutine and a
// terminal while they wait for the one write at a time. The tests' own to change.
var copyLimit = 1024

// Copy is the copy of a terminal that its caller goes on retrying. A nil one
// is inert.
type Copy struct {
	writer *Writer
	name   string
	// needed ends when the copy is not needed any more, or with the writer.
	needed context.Context
	drop   context.CancelFunc
	// done is closed when nothing more is written. tried says then whether the
	// store was asked, and so may have the copy.
	done  chan struct{}
	tried bool
}

// CopyTo has Copy write through store: the same bucket, by a client whose calls
// hold up none of the entries' client. Without it there are no copies. Call it
// before Start.
func (w *Writer) CopyTo(store Store) {
	w.copies, w.copying = store, make(chan struct{}, copyLimit)
}

// Copy writes terminal without blocking, for a caller that still has the job.
// The caller drops the copy once the terminal has its answer, or gives it to
// the entry it offers when it lets the job go. Call Start first.
func (w *Writer) Copy(terminal trustedrouter.FrozenTerminal, attempts int) *Copy {
	if w == nil || w.ctx == nil || w.copies == nil || terminal.ForSealedItem() {
		return nil
	}
	select {
	case w.copying <- struct{}{}:
	default:
		w.logf("settle_outbox.copy_skipped auth_id=%q kind=%q reason=%q",
			authorizationID(terminal.Body), kindOf(terminal.Path), "copies_full")
		return nil
	}
	c := &Copy{writer: w, done: make(chan struct{})}
	c.needed, c.drop = context.WithCancel(w.ctx)
	go c.write(Entry{Terminal: terminal, Reason: ReasonFirstFailure, Attempts: attempts})
	return c
}

// Drop says that the copy is not needed any more. One that waits is not
// written, and one in the store is removed. It does not block.
func (c *Copy) Drop() {
	if c == nil {
		return
	}
	c.drop()
	go c.remove()
}

func (c *Copy) write(entry Entry) {
	w := c.writer
	defer func() { <-w.copying }()
	defer close(c.done)
	defer c.drop()
	defer panicguard.Catch("settle_copy", "", nil)
	select {
	case w.slot <- struct{}{}:
		defer func() { <-w.slot }()
	case <-c.needed.Done():
		return
	}
	authID, kind := authorizationID(entry.Terminal.Body), kindOf(entry.Terminal.Path)
	name, data, err := Encode(entry, w.signer, w.now())
	if err != nil {
		w.logf("settle_outbox.lost auth_id=%q kind=%q reason=%q err=%q", authID, kind, entry.Reason, err.Error())
		return
	}
	c.name = CopyPrefix + strings.TrimPrefix(name, ObjectPrefix)
	for attempt := 1; c.needed.Err() == nil; attempt++ {
		// A write under way goes on when the copy is dropped: one cut short may
		// be stored all the same, after remove has looked for it.
		c.tried = true
		ctx, cancel := context.WithTimeout(w.ctx, copyTimeout)
		_, err := w.copies.Put(ctx, c.name, data, batch.PutCondition{Generation: 0})
		cancel()
		if err == nil || errors.Is(err, batch.ErrPrecondition) {
			w.logf("settle_outbox.written object=%q auth_id=%q kind=%q reason=%q attempts=%d already_durable=%t",
				c.name, authID, kind, entry.Reason, entry.Attempts, err != nil)
			return
		}
		if c.needed.Err() != nil {
			return
		}
		w.logf("settle_outbox.write_failed auth_id=%q kind=%q reason=%q write_attempt=%d err=%q",
			authID, kind, entry.Reason, attempt, err.Error())
		if attempt == writeAttempts {
			w.logf("settle_outbox.lost auth_id=%q kind=%q reason=%q", authID, kind, entry.Reason)
			return
		}
		timer := time.NewTimer(w.retryDelay)
		select {
		case <-c.needed.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

// remove deletes the copy, if the store has it. One that it fails to delete is
// replayed by a sweeper.
func (c *Copy) remove() {
	defer panicguard.Catch("settle_copy", "", nil)
	<-c.done
	w := c.writer
	if !c.tried {
		return
	}
	ctx, cancel := context.WithTimeout(w.ctx, copyTimeout)
	defer cancel()
	// Any generation: the name is made from the terminal, which is the same.
	if err := w.copies.Delete(ctx, c.name, 0); err != nil && w.ctx.Err() == nil {
		w.logf("settle_outbox.copy_left object=%q err=%q", c.name, err.Error())
	}
}

// NewCopySweeper returns a sweeper of the copies, which NewSweeper's does not
// list. It files them where that one files its objects.
func NewCopySweeper(store Store, replay Replayer, logf func(string, ...any)) *Sweeper {
	s := NewSweeper(store, replay, logf)
	s.prefix, s.leasePrefix, s.pageSize = CopyPrefix, copyLeasePrefix, copyPageSize
	s.owner = "copy_" + s.owner
	return s
}
