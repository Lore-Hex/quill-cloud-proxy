//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadrun

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func (b Binding) admissionBudget(permit Permission, expiresAt int64) (time.Duration, bool) {
	s := b.boot.state
	if s == nil {
		return 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live() || s.permission != permit {
		return 0, false
	}
	limit, ok := s.last.limit(expiresAt)
	if !ok {
		return 0, false
	}
	limit = min(limit, s.permitLimit, s.workLimit)
	if limit <= s.last.elapsed {
		return 0, false
	}
	return limit - s.last.elapsed, true
}

// PrepareJob requests signed, durable admission for the bound restricted
// managed job on this boot. Any error is terminal and performs no retries.
func (b Binding) PrepareJob(ctx context.Context, c Classifier, j JobIdentity, permit Permission, pin JobPin, frame []byte, expiresAt int64) error {
	return b.admitJob(ctx, c, prepareOperation, j, permit, pin, frame, expiresAt)
}

// ConfirmJob performs a fresh read-only confirmation of prior durable
// admission for the bound restricted managed job on this boot. Any error
// is terminal and performs no retries.
func (b Binding) ConfirmJob(ctx context.Context, c Classifier, j JobIdentity, permit Permission, pin JobPin, frame []byte, expiresAt int64) error {
	return b.admitJob(ctx, c, confirmOperation, j, permit, pin, frame, expiresAt)
}

func (b Binding) admitJob(ctx context.Context, c Classifier, operation string, j JobIdentity, permit Permission, pin JobPin, frame []byte, expiresAt int64) error {
	if b.boot.state == nil || c.state == nil ||
		(operation != prepareOperation && operation != confirmOperation) ||
		!recoveryContextOK(ctx) {
		return ErrDenied
	}
	batch := Batch{Run: permit.Run, BatchID: j.BatchID, Kind: j.Kind, Quantity: j.Quantity, Shape: j.Shape}
	// The request must name exactly the schedule approved by this boot.
	// prepareManaged also verifies the original classification and bytes.
	if batch != b.batch || j.Kind != "managed" || j.OrderID != "" {
		return ErrDenied
	}
	budget, ok := b.admissionBudget(permit, expiresAt)
	if !ok {
		return ErrDenied
	}
	base, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	bounded := sendcheck.With(base, func() error {
		if !recoveryContextOK(base) {
			return ErrDenied
		}
		if _, ok := b.admissionBudget(permit, expiresAt); !ok || base.Err() != nil {
			return ErrDenied
		}
		return nil
	})
	if !recoveryContextOK(bounded) {
		return ErrDenied
	}
	if err := c.prepareManaged(bounded, operation, j, permit, pin, frame, expiresAt); err != nil {
		return err
	}
	if !recoveryContextOK(bounded) {
		return ErrDenied
	}
	if sha256.Sum256(frame) != pin.Digest {
		return ErrRecord
	}
	end, ok := c.state.observe()
	if !ok || end.wall.Unix() >= expiresAt {
		return ErrDenied
	}
	if _, ok := b.admissionBudget(permit, expiresAt); !ok || bounded.Err() != nil {
		return ErrDenied
	}
	return nil
}
