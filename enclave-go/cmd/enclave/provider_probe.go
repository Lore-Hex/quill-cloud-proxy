package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/privatemode"
)

// privatemodeHealthState keeps release status, probe results, and probe
// generation under one mutex so /health readers always observe one consistent
// copy and an older probe generation can never write after a release switch.
type privatemodeHealthState struct {
	mu         sync.Mutex
	release    *privatemode.ReleaseStatus
	probes     []llm.PrivatemodeProbeResult
	generation uint64
}

type privatemodeHealthSnapshot struct {
	release    *privatemode.ReleaseStatus
	probes     []llm.PrivatemodeProbeResult
	generation uint64
}

var privatemodeHealth privatemodeHealthState

func (s *privatemodeHealthState) snapshot() ([]llm.PrivatemodeProbeResult, *privatemode.ReleaseStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var probes []llm.PrivatemodeProbeResult
	if len(s.probes) > 0 {
		probes = append([]llm.PrivatemodeProbeResult(nil), s.probes...)
	}
	var release *privatemode.ReleaseStatus
	if s.release != nil {
		cp := *s.release
		release = &cp
	}
	return probes, release
}

func (s *privatemodeHealthState) save() privatemodeHealthSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := privatemodeHealthSnapshot{generation: s.generation}
	if s.probes != nil {
		snap.probes = append([]llm.PrivatemodeProbeResult(nil), s.probes...)
	}
	if s.release != nil {
		cp := *s.release
		snap.release = &cp
	}
	return snap
}

func (s *privatemodeHealthState) restore(snap privatemodeHealthSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generation = snap.generation
	if snap.probes != nil {
		s.probes = append([]llm.PrivatemodeProbeResult(nil), snap.probes...)
	} else {
		s.probes = nil
	}
	if snap.release != nil {
		cp := *snap.release
		s.release = &cp
	} else {
		s.release = nil
	}
}

func (s *privatemodeHealthState) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.release = nil
	s.probes = nil
	s.generation = 0
}

func (s *privatemodeHealthState) recordRelease(status privatemode.ReleaseStatus, clearProbes bool) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := status
	s.release = &cp
	if clearProbes {
		s.generation++
		s.probes = nil
	}
	return s.generation
}

func (s *privatemodeHealthState) advanceGeneration() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generation++
	s.probes = nil
	return s.generation
}

func (s *privatemodeHealthState) recordProbe(gen uint64, result llm.PrivatemodeProbeResult) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.generation != gen || len(s.probes) >= 3 {
		return false
	}
	s.probes = append(s.probes, result)
	return true
}

func (s *privatemodeHealthState) recordProbeCurrent(result llm.PrivatemodeProbeResult) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.probes) >= 3 {
		return false
	}
	s.probes = append(s.probes, result)
	return true
}

func snapshotPrivatemodeHealth() ([]llm.PrivatemodeProbeResult, *privatemode.ReleaseStatus) {
	return privatemodeHealth.snapshot()
}

func recordPrivatemodeReleaseStatus(status privatemode.ReleaseStatus) {
	privatemodeHealth.recordRelease(status, false)
}

func recordPrivatemodeProbe(result llm.PrivatemodeProbeResult) {
	privatemodeHealth.recordProbeCurrent(result)
}

type privatemodeProbeRunner struct {
	parentCtx context.Context
	apiKey    string
	state     *privatemodeHealthState
	probeFn   func(context.Context, string, func(llm.PrivatemodeProbeResult))

	mu     sync.Mutex
	cancel context.CancelFunc
}

func newPrivatemodeProbeRunner(ctx context.Context, apiKey string) *privatemodeProbeRunner {
	return &privatemodeProbeRunner{
		parentCtx: ctx,
		apiKey:    apiKey,
		state:     &privatemodeHealth,
		probeFn:   llm.ProbePrivatemode,
	}
}

// publishRelease atomically updates the release metadata and, when the active
// manifest switched, clears stale probes, advances the generation, cancels any
// prior probe run, and starts a fresh bounded probe run if runProbes is true.
func (r *privatemodeProbeRunner) publishRelease(status privatemode.ReleaseStatus, switched, runProbes bool) {
	r.mu.Lock()
	var probeCtx context.Context
	var cancel context.CancelFunc
	var gen uint64
	if switched {
		if r.cancel != nil {
			r.cancel()
			r.cancel = nil
		}
		gen = r.state.recordRelease(status, true)
		if runProbes {
			probeCtx, cancel = context.WithCancel(r.parentCtx)
			r.cancel = cancel
		}
	} else {
		r.state.recordRelease(status, false)
	}
	r.mu.Unlock()

	if probeCtx != nil {
		r.launchProbe(probeCtx, cancel, gen)
	}
}

// trigger cancels any in-flight probe run, clears stale pre-switch results,
// and starts a fresh bounded probe run.
func (r *privatemodeProbeRunner) trigger() {
	r.mu.Lock()
	if r.cancel != nil {
		r.cancel()
	}
	probeCtx, cancel := context.WithCancel(r.parentCtx)
	r.cancel = cancel
	gen := r.state.advanceGeneration()
	r.mu.Unlock()

	r.launchProbe(probeCtx, cancel, gen)
}

func (r *privatemodeProbeRunner) launchProbe(probeCtx context.Context, cancel context.CancelFunc, gen uint64) {
	go func() {
		defer cancel()
		defer panicguard.Catch("provider_probe", "", nil)
		r.probeFn(probeCtx, r.apiKey, func(result llm.PrivatemodeProbeResult) {
			if r.state.recordProbe(gen, result) {
				_ = json.NewEncoder(os.Stderr).Encode(result)
			}
		})
	}()
}

// privatemodeShutdownWait bounds the final wait for the Privatemode supervisor
// after proxy cancellation begins (matching process_linux.go's 5 s cmd.WaitDelay).
// Anchoring the deadline to stop() (invoked at grace end) ensures the supervisor
// always gets at least 5 s to stop and clean up while keeping total shutdown
// inside every platform's stop budget:
//   - GCP Confidential Space (120 s): 90 s drain + max(5 s, 10 s cancel + 3 s retry + 5 s outbox) = 108 s <= 120 s
//     (awaitSealedShadowClose shares the 90 s + 10 s = 100 s deadline from SIGTERM).
//   - Non-GCP platforms (30 s, shutdown_other.go): 15 s drain + max(5 s, 10 s cancel + 3 s retry) = 28 s <= 30 s
//     (settle outbox and sealed shadow close are disabled on !cloud_gcp).
const privatemodeShutdownWait = 5 * time.Second

// privatemodeLifecycle lets supervised Privatemode proxies outlive the signal
// context during the gateway's request drain grace period, then stops them
// cleanly when the grace period ends or all active requests finish.
type privatemodeLifecycle struct {
	proxyCtx      context.Context
	cancelProxies context.CancelFunc
	done          chan struct{}

	stopOnce     sync.Once
	stopDeadline time.Time
}

func newPrivatemodeLifecycle(signalCtx context.Context) *privatemodeLifecycle {
	proxyCtx, cancel := context.WithCancel(context.WithoutCancel(signalCtx))
	return &privatemodeLifecycle{
		proxyCtx:      proxyCtx,
		cancelProxies: cancel,
		done:          make(chan struct{}),
	}
}

func (l *privatemodeLifecycle) stop() {
	if l == nil {
		return
	}
	l.stopOnce.Do(func() {
		l.stopDeadline = time.Now().Add(privatemodeShutdownWait)
		l.cancelProxies()
	})
}

func (l *privatemodeLifecycle) stopAndWait() {
	if l == nil {
		return
	}
	l.stop()
	select {
	case <-l.done:
		return
	default:
	}
	remaining := time.Until(l.stopDeadline)
	if remaining <= 0 {
		fmt.Fprintln(os.Stderr, "enclave.shutdown_privatemode_pending")
		return
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-l.done:
	case <-timer.C:
		fmt.Fprintln(os.Stderr, "enclave.shutdown_privatemode_pending")
	}
}

func privatemodeAutoReleaseEnabled() bool {
	return os.Getenv("QUILL_PRIVATEMODE_AUTO_RELEASE") != "off"
}
