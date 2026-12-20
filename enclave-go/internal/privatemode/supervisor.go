package privatemode

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const (
	defaultDrainIdleDuration   = 10 * time.Second
	defaultDrainMaxDuration    = 35 * time.Minute
	defaultInitialRestartDelay = time.Second
	defaultMaxRestartDelay     = time.Minute
	defaultSwitchRetryDelay    = time.Minute
)

// SuperviseOptions configures release-aware proxy supervision.
type SuperviseOptions struct {
	// PollContext bounds release polling and starting new switches or restarts.
	// When nil, the supervisor's proxy lifecycle context is used. Separating
	// PollContext (the signal context) from the proxy lifecycle context allows
	// running proxies to outlive SIGTERM until the gateway's request grace
	// period ends, while halting new polls and switches immediately.
	PollContext context.Context

	// SidecarClient is the PID-pinned attestation sidecar HTTP client. When
	// nil (for example when QUILL_PRIVATEMODE_AUTO_RELEASE=off or no sidecar
	// was started), only the compiled manifest is used.
	SidecarClient *http.Client

	// PublishClient publishes the active proxy HTTP client, or nil when no
	// proxy is running. During a release switch it moves directly from the old
	// client to the new client without publishing nil.
	PublishClient func(*http.Client)

	// PublishRelease publishes the active release metadata for /health and
	// signals whether the active manifest changed (initial boot readiness or a
	// switch to a different manifest SHA-256) so the caller can run probes.
	PublishRelease func(status ReleaseStatus, switched bool)
}

// Supervise restarts a crashed proxy with bounded backoff using the compiled
// manifest, independently of other providers. Listener readiness is not
// evidence of remote attestation: the vendor proxy must verify the pinned
// workload before each key release.
func Supervise(ctx context.Context, publish func(*http.Client)) {
	SuperviseWithReleases(ctx, SuperviseOptions{
		PublishClient: publish,
	})
}

// SuperviseWithReleases runs the proxy supervisor with optional runtime
// release polling from the PID-pinned sidecar and zero-downtime switching
// between the two fixed loopback ports (18489 and 18490).
func SuperviseWithReleases(ctx context.Context, opts SuperviseOptions) {
	pollCtx := opts.PollContext
	if pollCtx == nil {
		pollCtx = ctx
	}
	var updates chan acceptedRelease
	var checks chan sidecarCheckStatus
	if opts.SidecarClient != nil {
		limits, err := compileEmbeddedLimits()
		if err != nil {
			fmt.Fprintf(os.Stderr, "privatemode.limits_init_failed reason=%s\n", refusalReason(err))
		} else {
			updates = make(chan acceptedRelease, 1)
			checks = make(chan sidecarCheckStatus, 1)
			poller := newReleasePoller(opts.SidecarClient, limits)
			go poller.run(pollCtx, updates, checks)
		}
	}
	s := &releaseSupervisor{
		start:             startProcessOnPort,
		publishClient:     opts.PublishClient,
		publishRelease:    opts.PublishRelease,
		now:               time.Now,
		after:             time.After,
		drainIdleDuration: defaultDrainIdleDuration,
		drainMaxDuration:  defaultDrainMaxDuration,
		initialBackoff:    defaultInitialRestartDelay,
		maxBackoff:        defaultMaxRestartDelay,
		switchRetry:       defaultSwitchRetryDelay,
		logOut:            os.Stderr,
	}
	s.runWithContexts(ctx, pollCtx, compiledAcceptedRelease(), updates, checks)
}

// supervise preserves the simple single-manifest test harness signature.
func supervise(ctx context.Context, publish func(*http.Client), start func(context.Context) (*http.Client, <-chan struct{}, error), initial, maximum time.Duration) {
	s := &releaseSupervisor{
		start: func(c context.Context, _ []byte, _ int) (*http.Client, <-chan struct{}, func(), error) {
			client, done, err := start(c)
			return client, done, func() {}, err
		},
		publishClient:     publish,
		now:               time.Now,
		after:             time.After,
		drainIdleDuration: defaultDrainIdleDuration,
		drainMaxDuration:  defaultDrainMaxDuration,
		initialBackoff:    initial,
		maxBackoff:        maximum,
		switchRetry:       maximum,
		logOut:            os.Stderr,
	}
	s.run(ctx, compiledAcceptedRelease(), nil)
}

type startProxyFunc func(ctx context.Context, manifestBytes []byte, port int) (client *http.Client, done <-chan struct{}, stop func(), err error)

type runningProxy struct {
	client    *http.Client
	inflight  *inflightTracker
	done      <-chan struct{}
	stop      func()
	port      int
	release   acceptedRelease
	startedAt time.Time
}

func proxyDead(p *runningProxy) bool {
	if p == nil || p.done == nil {
		return false
	}
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

type startOutcome struct {
	proxy *runningProxy
	port  int
	rel   acceptedRelease
	err   error
}

type releaseSupervisor struct {
	start             startProxyFunc
	publishClient     func(*http.Client)
	publishRelease    func(ReleaseStatus, bool)
	now               func() time.Time
	after             func(time.Duration) <-chan time.Time
	drainIdleDuration time.Duration
	drainMaxDuration  time.Duration
	initialBackoff    time.Duration
	maxBackoff        time.Duration
	switchRetry       time.Duration
	logOut            io.Writer
}

func (s *releaseSupervisor) emitClient(c *http.Client) {
	if s.publishClient != nil {
		s.publishClient(c)
	}
}

func (s *releaseSupervisor) emitRelease(status ReleaseStatus, switched bool) {
	if s.publishRelease != nil {
		s.publishRelease(status, switched)
	}
}

func (s *releaseSupervisor) logf(format string, args ...any) {
	out := s.logOut
	if out == nil {
		out = os.Stderr
	}
	fmt.Fprintf(out, format, args...)
}

func (s *releaseSupervisor) run(ctx context.Context, initial acceptedRelease, releases <-chan acceptedRelease) {
	s.runWithContexts(ctx, ctx, initial, releases, nil)
}

func (s *releaseSupervisor) runWithContexts(
	ctx context.Context,
	pollCtx context.Context,
	initial acceptedRelease,
	releases <-chan acceptedRelease,
	checks <-chan sidecarCheckStatus,
) {
	if pollCtx == nil {
		pollCtx = ctx
	}
	drainIdle := s.drainIdleDuration
	if drainIdle <= 0 {
		drainIdle = defaultDrainIdleDuration
	}
	drainMax := s.drainMaxDuration
	if drainMax <= 0 {
		drainMax = defaultDrainMaxDuration
	}

	defer s.emitClient(nil)
	s.emitClient(nil)

	latestAccepted := initial
	lastPublishedSHA := ""
	lastCheck := initial.lastCheck
	lastCheckAt := initial.lastCheckAt
	restartPort := primaryProxyPort
	delay := s.initialBackoff

	statusFor := func(rel acceptedRelease) ReleaseStatus {
		st := rel.status()
		if lastCheck != "" {
			st.LastCheck = lastCheck
			st.LastCheckAt = lastCheckAt
		}
		return st
	}

	s.emitRelease(statusFor(initial), false)

	var active *runningProxy
	var draining *runningProxy
	var drainIdleTimer <-chan time.Time
	var drainIdleSeq uint64
	var drainMaxTimer <-chan time.Time
	var restartTimer <-chan time.Time
	var switchRetryTimer <-chan time.Time
	var failedSwitchSHA string

	starting := false
	startResultCh := make(chan startOutcome, 1)

	stopProxy := func(p *runningProxy) {
		if p == nil {
			return
		}
		p.stop()
		if p.done != nil {
			<-p.done
		}
	}

	stopProxies := func(ps ...*runningProxy) {
		for _, p := range ps {
			if p != nil {
				p.stop()
			}
		}
		for _, p := range ps {
			if p != nil && p.done != nil {
				<-p.done
			}
		}
	}

	clearDrain := func() {
		draining = nil
		drainIdleTimer = nil
		drainIdleSeq = 0
		drainMaxTimer = nil
	}

	syncDrainIdle := func() {
		if draining == nil {
			drainIdleTimer = nil
			drainIdleSeq = 0
			return
		}
		count, seq := draining.inflight.state()
		if count > 0 {
			drainIdleTimer = nil
			drainIdleSeq = seq
			return
		}
		if drainIdleTimer == nil || drainIdleSeq != seq {
			drainIdleSeq = seq
			drainIdleTimer = s.after(drainIdle)
		}
	}

	beginDrain := func(p *runningProxy) {
		if p == nil {
			clearDrain()
			return
		}
		if proxyDead(p) {
			stopProxy(p)
			clearDrain()
			return
		}
		draining = p
		drainIdleTimer = nil
		drainIdleSeq = 0
		drainMaxTimer = s.after(drainMax)
		syncDrainIdle()
	}

	publishActive := func(p *runningProxy) {
		active = p
		restartPort = active.port
		switched := active.release.sha256 != lastPublishedSHA
		lastPublishedSHA = active.release.sha256
		s.emitClient(active.client)
		s.emitRelease(statusFor(active.release), switched)
	}

	beginStart := func(rel acceptedRelease, port int) {
		starting = true
		relCopy := rel
		relCopy.manifest = bytes.Clone(rel.manifest)
		startedAt := s.now()
		go func() {
			client, done, stopFn, err := s.start(ctx, relCopy.manifest, port)
			if err != nil {
				startResultCh <- startOutcome{port: port, rel: relCopy, err: err}
				return
			}
			if stopFn == nil {
				stopFn = func() {}
			}
			tracker := attachInflightTracker(client)
			startResultCh <- startOutcome{
				proxy: &runningProxy{
					client:    client,
					inflight:  tracker,
					done:      done,
					stop:      stopFn,
					port:      port,
					release:   relCopy,
					startedAt: startedAt,
				},
				port: port,
				rel:  relCopy,
			}
		}()
	}

	shutdown := func() {
		var startingProxy *runningProxy
		if starting {
			outcome := <-startResultCh
			starting = false
			if outcome.err == nil && outcome.proxy != nil {
				startingProxy = outcome.proxy
			}
		}
		stopProxies(startingProxy, active, draining)
		active = nil
		clearDrain()
	}

	// Start the compiled manifest immediately at boot.
	if ctx.Err() != nil {
		return
	}
	if pollCtx.Err() == nil {
		beginStart(latestAccepted, restartPort)
	}

	var pollDone <-chan struct{}
	if pollCtx != ctx {
		pollDone = pollCtx.Done()
	}

	for {
		// If the latest accepted release changed only metadata (e.g. a newer
		// tag for the identical active manifest bytes), publish the updated
		// status without restarting the proxy or repeating probes.
		if active != nil && latestAccepted.sha256 == active.release.sha256 &&
			(active.release.tag != latestAccepted.tag || active.release.source != latestAccepted.source) {
			active.release = latestAccepted
			s.emitRelease(statusFor(active.release), false)
		}

		// Rollback during a drain: if the latest accepted release matches a
		// live draining proxy, swap roles immediately instead of starting a
		// third proxy.
		if pollCtx.Err() == nil && draining != nil &&
			(active == nil || latestAccepted.sha256 != active.release.sha256) &&
			latestAccepted.sha256 == draining.release.sha256 {
			if proxyDead(draining) {
				stopProxy(draining)
				clearDrain()
			} else {
				promoted := draining
				promoted.release = latestAccepted
				oldActive := active
				clearDrain()
				failedSwitchSHA = ""
				switchRetryTimer = nil
				restartTimer = nil
				publishActive(promoted)
				if oldActive != nil {
					beginDrain(oldActive)
				}
			}
		}

		// If we are idle with an active proxy and no drain in progress, and a
		// newer accepted manifest differs from the active one (and is not in
		// switch-failure backoff), start a second proxy on the other fixed port.
		if pollCtx.Err() == nil && !starting && active != nil && draining == nil &&
			latestAccepted.sha256 != active.release.sha256 &&
			latestAccepted.sha256 != failedSwitchSHA {
			beginStart(latestAccepted, otherProxyPort(active.port))
		}

		var activeDone <-chan struct{}
		if active != nil {
			activeDone = active.done
		}
		var drainingDone <-chan struct{}
		var drainingChanged <-chan struct{}
		if draining != nil {
			drainingDone = draining.done
			if draining.inflight != nil {
				drainingChanged = draining.inflight.changed
			}
		}

		select {
		case <-ctx.Done():
			shutdown()
			return

		case <-pollDone:
			// Entering shutdown grace period: stop scheduling new switches or
			// restarts, while keeping running proxies alive until ctx ends.
			pollDone = nil
			restartTimer = nil
			switchRetryTimer = nil

		case rel, ok := <-releases:
			if !ok {
				releases = nil
				continue
			}
			if rel.lastCheck != "" {
				lastCheck = rel.lastCheck
				lastCheckAt = rel.lastCheckAt
			}
			if rel.sha256 == latestAccepted.sha256 &&
				rel.tag == latestAccepted.tag &&
				rel.source == latestAccepted.source {
				continue
			}
			latestAccepted = rel
			// A new release supersedes any prior failed switch retry wait.
			if failedSwitchSHA != "" && failedSwitchSHA != rel.sha256 {
				failedSwitchSHA = ""
				switchRetryTimer = nil
			}

		case cs, ok := <-checks:
			if !ok {
				checks = nil
				continue
			}
			if cs.lastCheck != lastCheck || cs.lastCheckAt != lastCheckAt {
				lastCheck = cs.lastCheck
				lastCheckAt = cs.lastCheckAt
				if active != nil {
					s.emitRelease(statusFor(active.release), false)
				} else {
					s.emitRelease(statusFor(initial), false)
				}
			}

		case outcome := <-startResultCh:
			starting = false
			if ctx.Err() != nil {
				if outcome.err == nil && outcome.proxy != nil {
					stopProxy(outcome.proxy)
				}
				shutdown()
				return
			}
			// Never publish an already-dead replacement: check its done
			// channel non-blockingly and treat it as a failed start.
			if outcome.err == nil && proxyDead(outcome.proxy) {
				stopProxy(outcome.proxy)
				outcome.proxy = nil
				outcome.err = errors.New("privatemode: replacement exited before publication")
			}
			if outcome.err != nil {
				if pollCtx.Err() != nil {
					continue
				}
				if active != nil {
					// Switch start failed: keep the old active proxy running
					// and wait before retrying this manifest if it is still current.
					s.logf("privatemode.release_switch_failed port=%d sha256=%s\n", outcome.port, outcome.rel.sha256)
					if outcome.rel.sha256 == latestAccepted.sha256 {
						failedSwitchSHA = outcome.rel.sha256
						switchRetryTimer = s.after(s.switchRetry)
					}
				} else {
					// Initial boot or crash-restart failed: schedule backoff.
					s.logf("privatemode.proxy_restart delay_ms=%d\n", delay.Milliseconds())
					restartTimer = s.after(delay)
					delay = min(delay*2, s.maxBackoff)
				}
				continue
			}

			if pollCtx.Err() != nil {
				// Shutdown grace period began while starting: do not disturb
				// in-flight inference or start serving a new proxy.
				stopProxy(outcome.proxy)
				continue
			}

			// Superseded start: if this proxy's release is no longer the latest
			// accepted one, stop it and keep the active proxy. Only when there
			// is no active proxy do we publish it and switch normally next.
			if outcome.rel.sha256 != latestAccepted.sha256 && active != nil {
				stopProxy(outcome.proxy)
				continue
			}

			// Proxy is ready on outcome.port.
			if outcome.rel.sha256 == latestAccepted.sha256 {
				outcome.proxy.release = latestAccepted
			}
			failedSwitchSHA = ""
			switchRetryTimer = nil
			old := active
			publishActive(outcome.proxy)
			if old != nil {
				beginDrain(old)
			}

		case <-activeDone:
			// Active proxy exited unexpectedly. Clear client immediately so no
			// request hits a dead proxy, then restart with newest accepted manifest.
			crashed := active
			active = nil
			s.emitClient(nil)
			if crashed != nil {
				restartPort = crashed.port
				if s.now().Sub(crashed.startedAt) >= s.maxBackoff {
					delay = s.initialBackoff
				}
			}
			canPromoteDraining := draining != nil &&
				latestAccepted.sha256 == draining.release.sha256 &&
				!proxyDead(draining)
			if pollCtx.Err() == nil && !starting && !canPromoteDraining {
				s.logf("privatemode.proxy_restart delay_ms=%d\n", delay.Milliseconds())
				restartTimer = s.after(delay)
				delay = min(delay*2, s.maxBackoff)
			}

		case <-restartTimer:
			restartTimer = nil
			if pollCtx.Err() == nil && active == nil && !starting {
				// Pick a port that does not collide with a still-draining proxy.
				port := restartPort
				if draining != nil && draining.port == port {
					port = otherProxyPort(port)
				}
				beginStart(latestAccepted, port)
			}

		case <-switchRetryTimer:
			switchRetryTimer = nil
			failedSwitchSHA = ""

		case <-drainingChanged:
			syncDrainIdle()

		case <-drainIdleTimer:
			drainIdleTimer = nil
			if draining != nil {
				count, seq := draining.inflight.state()
				if count == 0 && seq == drainIdleSeq {
					stopProxy(draining)
					clearDrain()
				} else {
					syncDrainIdle()
				}
			}

		case <-drainMaxTimer:
			if draining != nil {
				stopProxy(draining)
				clearDrain()
			}

		case <-drainingDone:
			// Old proxy exited before the drain ended.
			clearDrain()
		}
	}
}
