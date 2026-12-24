package batch

import "time"

// The last minutes of a gateway that a release is about to replace
// (docs/design/batch-api.md, "When a release replaces a gateway"). The release
// marks the gateway some minutes before it deletes it (the drain attribute,
// docs/design/sealed-batches.md, "Operations"). From the moment the gateway
// reads the mark, the service begins no work that another gateway can begin:
// it claims no managed job, starts no pass over a Pool job, claims no further
// grant of an open order, and starts no further request but those of the
// grants it has claimed. The requests in work go on to their end and are
// stored. Then their job is let go at once, and the next scan of another
// gateway takes it up.
//
// An ordinary request needs this. The next worker asks for one that a stop
// broke off under the same idempotency key, in an invocation of its own. The
// control plane has given that key's authorization to the first invocation, so
// the gateway refuses the second, and the refusal becomes the request's result.

// drainingLimit is how long a mark counts, from its first reading: as long as
// a release's step that replaces a region's gateways may take at most. A
// release that was stopped can leave a mark behind, and a gateway that stays
// has to work on jobs again.
const drainingLimit = 2 * time.Hour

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
