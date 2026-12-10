//go:build cloud_gcp

package attestation

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// Hold the excess refuser at the old reading boundary if it reaches it, or
// at reservation refusal otherwise. The five bounded holders are paused
// before locking: an excess arrival must not become a sixth lock contender.
func TestReservationRefuserDoesNotBlockCancellationOrCustodyEnd(t *testing.T) {
	quietLog(t)
	q := newTokenQueue(4, time.Minute, time.Minute)
	started, finish := make(chan struct{}), make(chan struct{})
	useLauncher(t, q, func(_ context.Context, body []byte) ([]byte, error) {
		close(started)
		<-finish
		return body, nil
	})
	custody := make(chan error, 1)
	go func() { _, err := q.mintInternal(t.Context(), nil); custody <- err }()
	<-started

	registered := make(chan struct{}, 5)
	reserved, resumeHolders := make(chan struct{}, 5), make(chan struct{})
	paused, resumeRefuser := make(chan string, 1), make(chan struct{})
	old := publicStepForTest
	publicStepForTest = func(step string, body []byte) {
		switch string(body) {
		case "public":
			if step == "registered" {
				registered <- struct{}{}
			}
		case "holder":
			if step == "reserved" {
				reserved <- struct{}{}
				<-resumeHolders
			}
		case "refuser":
			if step == "reading" || step == "refused" {
				paused <- step
				<-resumeRefuser
			}
		}
	}
	defer func() { publicStepForTest = old }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	public, holders, refuser := make(chan error, 5), make(chan error, 5), make(chan error, 1)
	for range 5 {
		go func() { _, err := q.mint(ctx, []byte("public")); public <- err }()
	}
	for range 5 {
		<-registered
	}
	for range 5 {
		go func() { _, err := q.mint(ctx, []byte("holder")); holders <- err }()
	}
	for range 5 {
		<-reserved
	}
	go func() { _, err := q.mint(t.Context(), []byte("refuser")); refuser <- err }()
	if step := <-paused; step != "refused" {
		t.Errorf("excess refuser reached %s under the mutex", step)
	}
	cancel()
	close(finish)
	// Both results must arrive while the excess refuser is still paused.
	// A timeout diagnoses the old dependency, then releases everything so
	// the negative-control run also drains its goroutines and slots.
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	publicDone, custodyDone := 0, false
progress:
	for publicDone < 5 || !custodyDone {
		select {
		case err := <-public:
			publicDone++
			if !errors.Is(err, context.Canceled) {
				t.Errorf("public cancellation: %v", err)
			}
		case err := <-custody:
			custodyDone = true
			if err != nil {
				t.Errorf("custody end: %v", err)
			}
		case <-timer.C:
			t.Errorf("paused refuser blocked progress: canceled=%d/5 custodyEnded=%t", publicDone, custodyDone)
			break progress
		}
	}
	close(resumeRefuser)
	if err := <-refuser; !errors.Is(err, ErrIssuerUnavailable) || err.Error() != fmt.Sprintf("%s: queue full", ErrIssuerUnavailable) {
		t.Errorf("refusal: %v", err)
	}
	for ; publicDone < 5; publicDone++ {
		<-public
	}
	if !custodyDone {
		<-custody
	}
	close(resumeHolders)
	for range 5 {
		if err := <-holders; !errors.Is(err, context.Canceled) {
			t.Errorf("holder cancellation: %v", err)
		}
	}
	idle(t, q)
	if len(q.reservations) != 0 {
		t.Fatal("reservation leaked")
	}
}

func TestReservationBurstBoundsMutexContendersAndFillsPlaces(t *testing.T) {
	quietLog(t)
	for _, free := range []int{0, 2} {
		t.Run(fmt.Sprintf("free=%d", free), func(t *testing.T) {
			q := newTokenQueue(4, time.Minute, time.Minute)
			q.active <- struct{}{} // keep every admitted caller queued
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			const burst = 256
			steps := make(chan string, burst)
			registered := make(chan struct{}, burst)
			old := publicStepForTest
			publicStepForTest = func(step string, body []byte) {
				if step == "registered" {
					registered <- struct{}{}
				}
				if string(body) == "burst" && (step == "reserved" || step == "refused") {
					steps <- step
				}
			}
			defer func() { publicStepForTest = old }()
			initial := make(chan error, 5)
			for range 5 - free {
				go func() { _, err := q.mint(ctx, nil); initial <- err }()
			}
			for range 5 - free {
				<-registered
			}
			q.mu.Lock()
			done := make(chan error, burst)
			for range burst {
				go func() { _, err := q.mint(ctx, []byte("burst")); done <- err }()
			}
			// The seam is immediately before Lock. While we hold mu none of
			// these callers can leave its admission section and recycle a
			// reservation. Count every arrival, not just registry entries.
			contenders := 0
			for range burst {
				if <-steps == "reserved" {
					contenders++
				}
			}
			if contenders != cap(q.admitted) {
				t.Errorf("arrival mutex contenders=%d, want %d (total bound %d)", contenders, cap(q.admitted), 2*cap(q.admitted)+1)
			}
			// Every excess arrival must return before the mutex is released:
			// no waiting for a reservation, even with two places still free.
			returned := 0
			timer := time.NewTimer(5 * time.Second)
		refusals:
			for returned < burst-cap(q.admitted) {
				select {
				case err := <-done:
					returned++
					if !errors.Is(err, ErrIssuerUnavailable) || err.Error() != fmt.Sprintf("%s: queue full", ErrIssuerUnavailable) {
						t.Errorf("excess refusal: %v", err)
					}
				case <-timer.C:
					t.Errorf("excess arrivals waited: returned=%d, want %d", returned, burst-cap(q.admitted))
					break refusals
				}
			}
			timer.Stop()
			q.mu.Unlock()
			for range free {
				<-registered
			}
			// The holders fill exactly the free places; all other burst
			// callers return queue-full before any admitted caller departs.
			for returned < burst-free {
				if err := <-done; !errors.Is(err, ErrIssuerUnavailable) || errors.Is(err, context.Canceled) {
					t.Errorf("full queue refusal: %v", err)
				}
				returned++
			}
			if len(q.admitted) != 5 || len(q.reservations) != 0 {
				t.Errorf("admitted=%d reservations=%d", len(q.admitted), len(q.reservations))
			}
			cancel()
			for range free {
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Errorf("burst admitted cancellation: %v", err)
				}
			}
			for range 5 - free {
				if err := <-initial; !errors.Is(err, context.Canceled) {
					t.Errorf("initial cancellation: %v", err)
				}
			}
			<-q.active
			idle(t, q)
			if len(q.public) != 0 || len(q.reservations) != 0 {
				t.Fatal("fairness state leaked")
			}
		})
	}
}
