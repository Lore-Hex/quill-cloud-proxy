package privatemode

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const (
	defaultDrainDuration       = 15 * time.Minute
	defaultInitialRestartDelay = time.Second
	defaultMaxRestartDelay     = time.Minute
	defaultSwitchRetryDelay    = time.Minute
)

// SuperviseOptions configures release-aware proxy supervision.
type SuperviseOptions struct {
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
	var updates chan acceptedRelease
	if opts.SidecarClient != nil {
		limits, err := compileEmbeddedLimits()
		if err != nil {
			fmt.Fprintf(os.Stderr, "privatemode.limits_init_failed reason=%s\n", refusalReason(err))
		} else {
			updates = make(chan acceptedRelease, 1)
			poller := newReleasePoller(opts.SidecarClient, limits)
			go poller.run(ctx, updates)
		}
	}
	s := &releaseSupervisor{
		start:          startProcessOnPort,
		publishClient:  opts.PublishClient,
		publishRelease: opts.PublishRelease,
		now:            time.Now,
		after:          time.After,
		drainDuration:  defaultDrainDuration,
		initialBackoff: defaultInitialRestartDelay,
		maxBackoff:     defaultMaxRestartDelay,
		switchRetry:    defaultSwitchRetryDelay,
		logOut:         os.Stderr,
	}
	s.run(ctx, compiledAcceptedRelease(), updates)
}

// supervise preserves the simple single-manifest test harness signature.
func supervise(ctx context.Context, publish func(*http.Client), start func(context.Context) (*http.Client, <-chan struct{}, error), initial, maximum time.Duration) {
	s := &releaseSupervisor{
		start: func(c context.Context, _ []byte, _ int) (*http.Client, <-chan struct{}, func(), error) {
			client, done, err := start(c)
			return client, done, func() {}, err
		},
		publishClient:  publish,
		now:            time.Now,
		after:          time.After,
		drainDuration:  defaultDrainDuration,
		initialBackoff: initial,
		maxBackoff:     maximum,
		switchRetry:    maximum,
		logOut:         os.Stderr,
	}
	s.run(ctx, compiledAcceptedRelease(), nil)
}

type startProxyFunc func(ctx context.Context, manifestBytes []byte, port int) (client *http.Client, done <-chan struct{}, stop func(), err error)

type runningProxy struct {
	client    *http.Client
	done      <-chan struct{}
	stop      func()
	port      int
	release   acceptedRelease
	startedAt time.Time
}

type startOutcome struct {
	proxy *runningProxy
	port  int
	rel   acceptedRelease
	err   error
}

type releaseSupervisor struct {
	start          startProxyFunc
	publishClient  func(*http.Client)
	publishRelease func(ReleaseStatus, bool)
	now            func() time.Time
	after          func(time.Duration) <-chan time.Time
	drainDuration  time.Duration
	initialBackoff time.Duration
	maxBackoff     time.Duration
	switchRetry    time.Duration
	logOut         io.Writer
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
	defer s.emitClient(nil)
	s.emitClient(nil)
	s.emitRelease(initial.status(), false)

	latestAccepted := initial
	lastPublishedSHA := ""
	restartPort := primaryProxyPort
	delay := s.initialBackoff

	var active *runningProxy
	var draining *runningProxy
	var drainTimer <-chan time.Time
	var restartTimer <-chan time.Time
	var switchRetryTimer <-chan time.Time
	var failedSwitchSHA string

	starting := false
	startResultCh := make(chan startOutcome, 1)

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
			startResultCh <- startOutcome{
				proxy: &runningProxy{
					client:    client,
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

	stopProxy := func(p *runningProxy) {
		if p == nil {
			return
		}
		p.stop()
		if p.done != nil {
			<-p.done
		}
	}

	shutdown := func() {
		if starting {
			outcome := <-startResultCh
			starting = false
			if outcome.err == nil && outcome.proxy != nil {
				stopProxy(outcome.proxy)
			}
		}
		stopProxy(active)
		active = nil
		stopProxy(draining)
		draining = nil
	}

	// Start the compiled manifest immediately at boot.
	if ctx.Err() != nil {
		return
	}
	beginStart(latestAccepted, restartPort)

	for {
		// If we are idle with an active proxy and no drain in progress, and a
		// newer accepted manifest differs from the active one (and is not in
		// switch-failure backoff), start a second proxy on the other fixed port.
		if !starting && active != nil && draining == nil &&
			latestAccepted.sha256 != active.release.sha256 &&
			latestAccepted.sha256 != failedSwitchSHA {
			beginStart(latestAccepted, otherProxyPort(active.port))
		}

		var activeDone <-chan struct{}
		if active != nil {
			activeDone = active.done
		}
		var drainingDone <-chan struct{}
		if draining != nil {
			drainingDone = draining.done
		}

		select {
		case <-ctx.Done():
			shutdown()
			return

		case rel, ok := <-releases:
			if !ok {
				releases = nil
				continue
			}
			if rel.sha256 == latestAccepted.sha256 {
				continue
			}
			latestAccepted = rel
			// A new release supersedes any prior failed switch retry wait.
			if failedSwitchSHA != "" && failedSwitchSHA != rel.sha256 {
				failedSwitchSHA = ""
				switchRetryTimer = nil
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
			if outcome.err != nil {
				if active != nil {
					// Switch start failed: keep the old active proxy running
					// and wait before retrying this manifest.
					s.logf("privatemode.release_switch_failed port=%d sha256=%s\n", outcome.port, outcome.rel.sha256)
					failedSwitchSHA = outcome.rel.sha256
					switchRetryTimer = s.after(s.switchRetry)
				} else {
					// Initial boot or crash-restart failed: schedule backoff.
					s.logf("privatemode.proxy_restart delay_ms=%d\n", delay.Milliseconds())
					restartTimer = s.after(delay)
					delay = min(delay*2, s.maxBackoff)
				}
				continue
			}

			// Proxy is ready on outcome.port.
			failedSwitchSHA = ""
			switchRetryTimer = nil
			old := active
			active = outcome.proxy
			restartPort = active.port
			switched := active.release.sha256 != lastPublishedSHA
			lastPublishedSHA = active.release.sha256

			// Publish new client directly before initiating drain of old proxy:
			// zero gap without a client during a release switch.
			s.emitClient(active.client)
			s.emitRelease(active.release.status(), switched)

			if old != nil {
				draining = old
				drainTimer = s.after(s.drainDuration)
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
			if !starting {
				s.logf("privatemode.proxy_restart delay_ms=%d\n", delay.Milliseconds())
				restartTimer = s.after(delay)
				delay = min(delay*2, s.maxBackoff)
			}

		case <-restartTimer:
			restartTimer = nil
			if active == nil && !starting {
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

		case <-drainTimer:
			drainTimer = nil
			if draining != nil {
				stopProxy(draining)
				draining = nil
			}

		case <-drainingDone:
			// Old proxy exited before the 15-minute drain elapsed.
			draining = nil
			drainTimer = nil
		}
	}
}
