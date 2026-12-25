package batch

import (
	"errors"
	"time"
)

// The last minutes of a gateway that a release is about to replace
// (docs/design/batch-api.md, "When a release replaces a gateway"). The release
// marks the gateway some minutes before it deletes it (the drain attribute,
// docs/design/sealed-batches.md, "Operations"). From the moment the gateway
// reads the mark, the service leaves to other gateways what it has not begun:
// it claims no managed job, starts no pass over a stored Pool job, claims no
// further grant before a job's deadline, begins no submission to a provider's
// own batch API, and starts no further request but those of the grants it has
// claimed. The immediate pass that follows the create of a sealed or an Instant
// Pool job is still made if a worker is free, unless another gateway can have
// begun the job by then. The requests in work go on to their end and are
// stored. Then their job is let go. A hand-over that succeeds leaves no lease
// and adds no delay.
//
// An ordinary request needs this. If the control plane has authorized it, a
// stop breaks it off, and the job's next worker asks for it again under the
// same idempotency key, then that is an invocation of its own. The authorization
// is the first one's, so the gateway refuses the second, and the refusal becomes
// the request's result.

// drainingLimit is how long a mark counts, from its first reading: as long as
// a release's step that replaces a region's gateways may take at most. A
// release that was stopped can leave a mark behind, and a gateway that stays
// has to work on jobs again. Its keyring heeds the mark longer (applySealingDrain
// in cmd/enclave), and it is the keyring that the gateway's signed answer
// speaks of.
const drainingLimit = 2 * time.Hour

// errItemLeft: an item, or the job's way to a provider's batch, was not begun,
// because a release is about to replace the gateway. It is for the gateway that
// takes the job next. A pass that has left an item lets the job go when its
// other items have ended, also when the mark is gone by then.
var errItemLeft = errors.New("batch item left to another gateway")

// SetDraining tells the service whether its gateway carries the mark. It can
// be told again as often as the mark is read: a mark counts from its first
// reading, and a mark that is taken away ends its effect at once.
func (s *Service) SetDraining(draining bool) {
	if !draining {
		s.drainingSince.Store(nil)
		return
	}
	now := time.Now()
	s.drainingSince.CompareAndSwap(nil, &now)
}

// draining reports whether the service leaves new work to other gateways. It
// is asked right before each thing that it holds back.
func (s *Service) draining() bool {
	since := s.drainingSince.Load()
	return since != nil && time.Since(*since) < drainingLimit
}
