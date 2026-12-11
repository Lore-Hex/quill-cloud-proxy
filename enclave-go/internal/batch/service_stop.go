package batch

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
)

// The end of a service's batch work (design, "What shadow reports": the
// closed fact). Everything that reads or writes a job is admitted here: each
// request (Create, PrepareGet, every PreparedBatch.Next), each task that
// Start runs (the workers of managed and Pool jobs, the three held tasks and
// the counts line) and each pass of a held judgement, which is not tied to
// the caller who started it. Whatever those start in turn they wait for
// before they return. Stop refuses new work and waits until every admitted
// piece has returned. After that nothing of the service runs, and nothing
// can be admitted again: no shadow observation can happen, so the boot's
// facts can be closed.
//
// The tasks end when the context Start was given ends; an orderly exit ends
// it (the signal) before it stops the service. A job being worked on then
// stops where it is and stays stored, unfinished, for another instance to
// take up when its lease runs out. A request that is running is not
// canceled: each one is short (a create, a read's preparation, one result of
// a read), and a read that would go on is refused at its next result.

// serviceWorkStopped is the bit of serviceWork.state that says Stop was
// called; the bits below it count the admitted work.
const serviceWorkStopped int64 = 1 << 62

// errServiceStopped refuses a result of a read once the service has stopped.
var errServiceStopped = errors.New("batch: the service has stopped")

// serviceWork admits a service's work and waits for it. Its zero value is
// ready to use.
type serviceWork struct {
	state atomic.Int64

	mu sync.Mutex
	// idle is made by the first Stop, and closed once nothing admitted runs.
	idle chan struct{}
}

// enter admits one piece of work, unless the service has stopped. Every
// piece admitted is ended by exactly one leave.
func (w *serviceWork) enter() bool {
	for {
		state := w.state.Load()
		if state&serviceWorkStopped != 0 {
			return false
		}
		if w.state.CompareAndSwap(state, state+1) {
			return true
		}
	}
}

// admit admits one piece of work for code that is handed it as a function:
// it returns the function that ends the piece, or false once the service has
// stopped.
func (w *serviceWork) admit() (func(), bool) {
	if !w.enter() {
		return nil, false
	}
	return w.leave, true
}

// leave ends one admitted piece of work.
func (w *serviceWork) leave() {
	if w.state.Add(-1) == serviceWorkStopped {
		close(w.idle)
	}
}

// stopped reports whether Stop was called.
func (w *serviceWork) stopped() bool {
	return w.state.Load()&serviceWorkStopped != 0
}

// stop refuses new work and returns the channel that is closed once nothing
// admitted runs.
func (w *serviceWork) stop() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.idle == nil {
		w.idle = make(chan struct{})
	}
	// The channel exists before the bit is set: a leave that finds the bit
	// set and the count at zero closes it.
	if previous := w.state.Or(serviceWorkStopped); previous == 0 {
		close(w.idle)
	}
	return w.idle
}

// Stop ends the service's batch work for good, as an orderly exit does: it
// refuses every new request and task, and waits until every request and
// task admitted before has returned. It reports whether they all returned
// before ctx ended; calling it again waits again. It cancels nothing itself:
// the tasks end when the context Start was given ends, so an orderly exit
// ends that context first. Work that has all returned is reported so even
// when ctx has ended too.
func (s *Service) Stop(ctx context.Context) bool {
	idle := s.work.stop()
	select {
	case <-idle:
		return true
	case <-ctx.Done():
		select {
		case <-idle:
			return true
		default:
			return false
		}
	}
}

// stoppedAPIError answers a request made after Stop.
func stoppedAPIError() *APIError {
	return &APIError{
		Status:  http.StatusServiceUnavailable,
		Message: "batch service is stopping",
		Type:    "server_error",
		Code:    "batch_unavailable",
	}
}
