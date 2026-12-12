//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadroute

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// A trusted bootstrap supplies a local reader of independently authenticated,
// committed grants. It must identify the exact active assignment for this
// boot and item, including the original lease, and refuse absent, stale or
// ambiguous evidence. Never infer the fields from a request, current boot
// permission or a saved classification. There is no wire format here.
type loadGrantReader func(loadrun.Item) (loadAssignment, error)

type loadAssignment struct {
	item            loadrun.Item
	permission      loadrun.Permission
	commitment      string
	leaseUntil, end int64
}

func (loadAssignment) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "stand-in assignment") }

// Keep the same immutable grant across queued sends and retries. A new
// authorization needs a separate committed record. Only the matched
// transport knows the provider name.
type loadGrant struct {
	check func(*loadStub, loadrun.Binding, loadrun.Item) error
}

// Use the original job or grant lifetime for acquisition. Keep its
// local permission and cancellation alongside the separate attempt
// checks, including when a retry supplies a different context.
func (s *loadStub) acquire(parent context.Context, binding loadrun.Binding, item loadrun.Item) (loadGrant, error) {
	if s == nil || s.read == nil || parent == nil {
		return loadGrant{}, loadrun.ErrDenied
	}
	scoped := binding.ForSend(parent, item)
	if sendcheck.Check(scoped) != nil {
		return loadGrant{}, loadrun.ErrDenied
	}
	record, err := s.read(item)
	if err != nil || record.item != item || sendcheck.Check(scoped) != nil {
		return loadGrant{}, loadrun.ErrDenied
	}
	check, err := binding.RetainGrant(item, record.permission, record.leaseUntil, record.end)
	if err != nil {
		return loadGrant{}, loadrun.ErrDenied
	}
	return loadGrant{func(adapter *loadStub, current loadrun.Binding, work loadrun.Item) error {
		if adapter != s {
			return loadrun.ErrDenied
		}
		if err := sendcheck.Check(scoped); err != nil {
			return err
		}
		return check(current, work)
	}}, nil
}

func forRoute(read loadGrantReader, verified string) loadGrantReader {
	return func(item loadrun.Item) (loadAssignment, error) {
		record, err := read(item)
		if err != nil || subtle.ConstantTimeCompare([]byte(record.commitment), []byte(verified)) != 1 {
			return loadAssignment{}, loadrun.ErrDenied
		}
		return record, nil
	}
}
