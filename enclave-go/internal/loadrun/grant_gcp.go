//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadrun

// RetainGrant confines an already authenticated authorization to this
// binding and item. The caller must verify the original committed record,
// including its route, before calling. Keep the returned check with the
// same attempt and all its retries. Never rebuild a grant from a renewal.
func (b Binding) RetainGrant(item Item, original Permission, leaseUntil, end int64) (func(Binding, Item) error, error) {
	if b.Check(item) != nil || leaseUntil <= 0 || leaseUntil > 253402300799 || end != min(original.ValidUntil, leaseUntil) {
		return nil, ErrDenied
	}
	s := b.boot.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live() || s.permission != original {
		return nil, ErrDenied
	}
	limit, ok := s.last.limit(end)
	if !ok {
		return nil, ErrDenied
	}
	limit = min(limit, s.permitLimit)

	// A later sequence can keep this boot alive, but never increases
	// the accepted item's original absolute or elapsed budget.
	return func(current Binding, work Item) error {
		if current != b || work != item {
			return ErrDenied
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.live() || s.permission.Sequence < original.Sequence || s.last.elapsed >= limit || s.last.wall.Unix() >= end {
			return ErrDenied
		}
		return nil
	}, nil
}
