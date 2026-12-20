package main

import (
	"context"
	"encoding/json"
	"os"
	"sync"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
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
		r.probeFn(probeCtx, r.apiKey, func(result llm.PrivatemodeProbeResult) {
			if r.state.recordProbe(gen, result) {
				_ = json.NewEncoder(os.Stderr).Encode(result)
			}
		})
	}()
}

// privatemodeLifecycle lets supervised Privatemode proxies outlive the signal
// context during the gateway's request drain grace period, then stops them
// cleanly when the grace period ends or all active requests finish.
type privatemodeLifecycle struct {
	proxyCtx      context.Context
	cancelProxies context.CancelFunc
	done          chan struct{}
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
	l.cancelProxies()
}

func (l *privatemodeLifecycle) stopAndWait() {
	if l == nil {
		return
	}
	l.cancelProxies()
	<-l.done
}

func privatemodeAutoReleaseEnabled() bool {
	return os.Getenv("QUILL_PRIVATEMODE_AUTO_RELEASE") != "off"
}
