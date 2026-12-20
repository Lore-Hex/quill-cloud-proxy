package main

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"sync/atomic"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/privatemode"
)

// One boot/switch writer publishes immutable, bounded snapshots. Reading health
// never triggers inference, including on Nitro where stderr is unavailable.
var (
	privatemodeProbeResults  atomic.Pointer[[]llm.PrivatemodeProbeResult]
	privatemodeReleaseStatus atomic.Pointer[privatemode.ReleaseStatus]
	privatemodeProbeGen      atomic.Uint64
)

func recordPrivatemodeReleaseStatus(status privatemode.ReleaseStatus) {
	cp := status
	privatemodeReleaseStatus.Store(&cp)
}

func recordPrivatemodeProbe(result llm.PrivatemodeProbeResult) {
	recordPrivatemodeProbeForGen(privatemodeProbeGen.Load(), result)
}

func recordPrivatemodeProbeForGen(gen uint64, result llm.PrivatemodeProbeResult) {
	for {
		if privatemodeProbeGen.Load() != gen {
			return
		}
		previous := privatemodeProbeResults.Load()
		var results []llm.PrivatemodeProbeResult
		if previous != nil {
			if len(*previous) >= 3 {
				return
			}
			results = append(results, (*previous)...)
		}
		results = append(results, result)
		if privatemodeProbeGen.Load() != gen {
			return
		}
		if privatemodeProbeResults.CompareAndSwap(previous, &results) {
			return
		}
	}
}

type privatemodeProbeRunner struct {
	parentCtx context.Context
	apiKey    string
	probeFn   func(context.Context, string, func(llm.PrivatemodeProbeResult))

	mu     sync.Mutex
	cancel context.CancelFunc
}

func newPrivatemodeProbeRunner(ctx context.Context, apiKey string) *privatemodeProbeRunner {
	return &privatemodeProbeRunner{
		parentCtx: ctx,
		apiKey:    apiKey,
		probeFn:   llm.ProbePrivatemode,
	}
}

// trigger cancels any in-flight probe run, clears stale pre-switch results,
// and starts a fresh bounded probe run for the newly published release.
func (r *privatemodeProbeRunner) trigger() {
	r.mu.Lock()
	if r.cancel != nil {
		r.cancel()
	}
	probeCtx, cancel := context.WithCancel(r.parentCtx)
	r.cancel = cancel
	gen := privatemodeProbeGen.Add(1)
	privatemodeProbeResults.Store(nil)
	r.mu.Unlock()

	go func() {
		defer cancel()
		r.probeFn(probeCtx, r.apiKey, func(result llm.PrivatemodeProbeResult) {
			recordPrivatemodeProbeForGen(gen, result)
			_ = json.NewEncoder(os.Stderr).Encode(result)
		})
	}()
}

func privatemodeAutoReleaseEnabled() bool {
	return os.Getenv("QUILL_PRIVATEMODE_AUTO_RELEASE") != "off"
}
