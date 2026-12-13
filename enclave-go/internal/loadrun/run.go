// Package loadrun checks whether a synthetic batch item still has permission
// to be dispatched by this boot. It neither selects a route nor grants access
// to storage, settlement or cleanup.
package loadrun

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// ErrDenied is terminal for an attempted dispatch. It must never select
// another provider.
var ErrDenied = errors.New("loadrun: dispatch not permitted")

// Run identifies an immutable control-plane generation for one owner.
// Times are absolute UTC seconds since the Unix epoch, exclusive.
type Run struct {
	WorkspaceID  string
	OwnerHash    string
	Name         string
	Generation   uint64
	WorkDeadline int64
}

// Batch describes the entire admitted quantity, including completed items.
type Batch struct {
	Run      Run
	BatchID  string
	Kind     string
	Quantity int
	Shape    Shape
}

// Item describes the work to compare with the batch binding. Pool work
// carries its order, including on a retry of a previously issued grant.
type Item struct {
	Batch   Batch
	OrderID string
	Index   int
}

// Admission comes from an authenticated lookup of the original owner and
// batch. A run marker, a model name and a batch flag prove nothing.
type Admission struct {
	TestWorkspace bool
	Batch         Batch
}

// Permission is a short-lived dispatch permission for one boot. Sequence
// increases on each renewal within the same generation.
type Permission struct {
	Run        Run
	BootID     string
	Sequence   uint64
	ValidUntil int64
}

// Source supplies local snapshots from the trusted control-plane client.
// Both functions must return an error for absent or unauthenticated data.
// They must never read these values from a request. No lookup is made on
// the send path.
type Source struct {
	Lookup     func(ownerHash, batchID string) (Admission, error)
	Permission func(bootID string) (Permission, error)
}

var (
	// Match the workspace identity alphabet in billingv1, the run name in
	// the batch-load manifest, and the gateway's canonical hex spellings.
	workspace = regexp.MustCompile(`^[A-Za-z0-9_./:@+\-]{1,512}$`)
	runName   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	owner     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	id        = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

func (r Run) valid() bool {
	return workspace.MatchString(r.WorkspaceID) && owner.MatchString(r.OwnerHash) &&
		runName.MatchString(r.Name) && r.Generation > 0
}

func (b Batch) valid() bool {
	if b.Quantity < 1 || b.Quantity > 50_000 {
		return false
	}
	switch b.Kind {
	case "managed":
		tail, ok := strings.CutPrefix(b.BatchID, "batch_")
		return ok && id.MatchString(tail)
	case "pool":
		tail, ok := strings.CutPrefix(b.BatchID, "batch_pool_")
		return ok && id.MatchString(tail)
	}
	return false
}

// Boot and its copies share one stop decision. Create one per boot and
// run, retaining it across job recovery and grant renewal. The zero value
// has no authority.
type Boot struct{ state *state }

// Binding retains the verified batch by value. Copies still see revocation.
type Binding struct {
	boot  Boot
	batch Batch
}

type sample struct {
	wall    time.Time
	elapsed time.Duration
}

type state struct {
	source      Source
	now         func() sample
	mu          sync.Mutex
	stopped     bool
	permission  Permission
	last        sample
	workLimit   time.Duration
	permitLimit time.Duration
}

// NewBoot requires a current authenticated permission for the local boot.
// A batch also needs its own independent lookup before it can be bound.
func NewBoot(bootID string, source Source) (Boot, error) {
	origin := time.Now()
	return newBoot(bootID, source, func() sample {
		now := time.Now()
		return sample{now.UTC(), now.Sub(origin)}
	})
}

func newBoot(bootID string, source Source, now func() sample) (Boot, error) {
	if !id.MatchString(bootID) || source.Permission == nil || source.Lookup == nil {
		return Boot{}, ErrDenied
	}
	p, err := source.Permission(bootID)
	if err != nil || p.BootID != bootID || !p.Run.valid() || p.Sequence == 0 || p.ValidUntil > p.Run.WorkDeadline {
		return Boot{}, ErrDenied
	}
	start := now()
	workLimit, ok := start.limit(p.Run.WorkDeadline)
	if !ok {
		return Boot{}, ErrDenied
	}
	permitLimit, ok := start.limit(p.ValidUntil)
	if !ok {
		return Boot{}, ErrDenied
	}
	return Boot{&state{source: source, now: now, permission: p, last: start, workLimit: workLimit, permitLimit: permitLimit}}, nil
}

// limit fixes the monotonic cutoff at the time permission is received.
func (s sample) limit(unix int64) (time.Duration, bool) {
	// The manifest admits four-digit UTC years.
	if unix <= s.wall.Unix() || unix <= 0 || unix > 253402300799 {
		return 0, false
	}
	remaining := time.Unix(unix, 0).Sub(s.wall)
	limit := s.elapsed + remaining
	return limit, limit > s.elapsed
}

// live is called with mu held. Observe forward wall-clock corrections
// immediately. A later correction backwards cannot buy time on renewal.
func (s *state) live() bool {
	if s.stopped {
		return false
	}
	now := s.now()
	if now.elapsed < s.last.elapsed || now.elapsed >= s.workLimit || now.elapsed >= s.permitLimit {
		s.stopped = true
		return false
	}
	floor := s.last.wall.Add(now.elapsed - s.last.elapsed)
	if now.wall.Before(floor) {
		now.wall = floor
	}
	s.last = now
	if now.wall.Unix() >= s.permission.ValidUntil {
		s.stopped = true
		return false
	}
	return true
}

// Stop permanently revokes this boot's dispatch permission, including
// queued sends, retries and previously issued Pool work.
func (b Boot) Stop() {
	if s := b.state; s != nil {
		s.mu.Lock()
		s.stopped = true
		s.mu.Unlock()
	}
}

// Renew accepts only a newer authenticated permission for the original
// boot and run while the old permission is live. A failed refresh closes
// dispatch. Do not reconstruct a stopped boot from cached permission.
func (b Boot) Renew() error {
	s := b.state
	if s == nil {
		return ErrDenied
	}
	s.mu.Lock()
	if !s.live() {
		s.mu.Unlock()
		return ErrDenied
	}
	old := s.permission
	s.mu.Unlock()
	p, err := s.source.Permission(old.BootID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live() {
		return ErrDenied
	}
	// An older authenticated response can finish after a newer one.
	// Preserve the newer permission, including any shorter cutoff. Still
	// apply a later sequence and fail closed on a source error.
	if s.permission != old && err == nil && p.Run == old.Run &&
		p.BootID == old.BootID && p.Sequence <= s.permission.Sequence {
		return ErrDenied
	}
	limit, ok := s.last.limit(p.ValidUntil)
	if err != nil || p.Run != old.Run || p.BootID != old.BootID || p.Sequence <= old.Sequence ||
		p.ValidUntil > old.Run.WorkDeadline || !ok {
		s.stopped = true
		return ErrDenied
	}
	s.permission = p
	s.permitLimit = min(limit, s.workLimit)
	return nil
}

// Bind compares an original or recovered batch with the authenticated
// classification. Supplying a matching batch alone is never sufficient.
func (b Boot) Bind(batch Batch) (Binding, error) {
	s := b.state
	if s == nil || !batch.usable() {
		return Binding{}, ErrDenied
	}
	s.mu.Lock()
	allowed := s.live() && s.permission.Run == batch.Run
	s.mu.Unlock()
	if !allowed {
		return Binding{}, ErrDenied
	}
	admission, err := s.source.Lookup(batch.Run.OwnerHash, batch.BatchID)
	if err != nil || !admission.TestWorkspace || admission.Batch != batch {
		return Binding{}, ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live() {
		return Binding{}, ErrDenied
	}
	return Binding{b, batch}, nil
}

// Check verifies the dispatch scope. The caller must also verify the
// selected route, order and any grant or job lease before dispatch.
func (b Binding) Check(item Item) error {
	s := b.boot.state
	if s == nil || item.Batch != b.batch || item.Index < 0 || item.Index >= b.batch.Quantity {
		return ErrDenied
	}
	order := ""
	if b.batch.Kind == "pool" {
		order = strings.TrimPrefix(b.batch.BatchID, "batch_")
	}
	if item.OrderID != order {
		return ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live() {
		return ErrDenied
	}
	return nil
}

// ForSend attaches a check to one item's dispatch context. Recheck the
// original storage permission first, then the live run after any wait.
// Keep settlement and cleanup on their own existing contexts.
func (b Binding) ForSend(parent context.Context, item Item) context.Context {
	return sendcheck.With(parent, func() error {
		if err := sendcheck.Check(parent); err != nil {
			return err
		}
		if err := parent.Err(); err != nil {
			return err
		}
		return b.Check(item)
	})
}
