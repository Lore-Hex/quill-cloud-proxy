package main

import (
	"errors"
	"testing"
	"time"
)

func TestSnapshotRefusesCurrentProofAfterLatestVerificationFailure(t *testing.T) {
	t.Parallel()

	s := &state{}
	s.set(&verifiedPayload{
		FP:         "verified-fingerprint",
		VerifiedAt: time.Now(),
		ExpiresAt:  time.Now().Add(time.Hour),
	}, nil)
	s.set(nil, errors.New("latest full verification failed"))

	if _, err := s.snapshot(); err == nil {
		t.Fatal("snapshot() error = nil, want latest verification failure")
	}
}

func TestSnapshotRejectsAtAndAfterExpiration(t *testing.T) {
	t.Parallel()

	verifiedAt := time.Date(2026, time.December, 21, 20, 0, 0, 0, time.UTC)
	expiresAt := verifiedAt.Add(5 * time.Minute)
	s := &state{}
	s.set(&verifiedPayload{
		Policy:     tinfoilV3VerificationPolicy,
		FP:         "verified-fingerprint",
		VerifiedAt: verifiedAt,
		ExpiresAt:  expiresAt,
	}, nil)

	if _, err := s.snapshotAt(expiresAt.Add(-time.Nanosecond)); err != nil {
		t.Fatalf("snapshotAt(before expiry) error = %v, want nil", err)
	}
	if _, err := s.snapshotAt(expiresAt); err == nil {
		t.Fatal("snapshotAt(at expiry) error = nil, want expiration error")
	}
	if _, err := s.snapshotAt(expiresAt.Add(time.Nanosecond)); err == nil {
		t.Fatal("snapshotAt(after expiry) error = nil, want expiration error")
	}
}
