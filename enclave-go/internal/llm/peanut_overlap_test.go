//go:build llm_multi

package llm

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestLocalWorkerSelection(t *testing.T) {
	old, oldW := peanutEnabled, walnutEnabled
	defer func() { peanutEnabled, walnutEnabled = old, oldW }()
	peanutEnabled, walnutEnabled = true, true
	for model, args := range map[string][]string{
		trustedrouter.PeanutModel: {"/peanut"},
		trustedrouter.WalnutModel: {"/peanut", "walnut"},
	} {
		cmd := localCPU(model).command(t.Context())
		if !slices.Equal(cmd.Args, args) || cmd.Env == nil || len(cmd.Env) != 0 {
			t.Fatalf("wrong command or inherited environment for %s", model)
		}
	}
	walnutEnabled = false
	if localCPU(trustedrouter.WalnutModel) != nil || localCPU("hixtube/other") != nil || localCPU(trustedrouter.PeanutModel) != peanutCPU {
		t.Fatal("missing or unknown model must not select Peanut")
	}
	peanutEnabled, walnutEnabled = false, true
	if localCPU(trustedrouter.WalnutModel) != nil || localCPU(trustedrouter.PeanutModel) != nil {
		t.Fatal("local workers require the measured serving profile")
	}
}

func TestPeanutOverlap(t *testing.T) { synctest.Test(t, testPeanutOverlap) }

func TestWalnutOverlap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { testLocalOverlap(t, walnutCPU, peanutCPU) })
}

func testPeanutOverlap(t *testing.T) { testLocalOverlap(t, peanutCPU, walnutCPU) }

func testLocalOverlap(t *testing.T, cpu, other *peanutScheduler) {
	// Use the actual input, dispatch and framing code, substituting only exec.
	var starts, waits atomic.Int32
	var child *peanutProcess
	var unread *bytes.Reader
	old, oldW := peanutEnabled, walnutEnabled
	oldStart, oldOtherIdle := cpu.start, other.idle
	oldPolicy, oldLast, oldExpiry := cpu.policy, cpu.last, cpu.expires
	walnutEnabled = true
	oldIdle, oldNextCold := cpu.idle, cpu.nextCold
	peanutEnabled = true
	cpu.start = func(ctx context.Context, input []byte) (*peanutProcess, error) {
		starts.Add(1)
		ctx, cancel := context.WithCancel(ctx)
		data := binary.BigEndian.AppendUint32(nil, 12)
		data = binary.BigEndian.AppendUint32(data, 1)
		data = append(data, 'a')
		unread = bytes.NewReader(binary.BigEndian.AppendUint32(data, 0))
		child = &peanutProcess{ctx: ctx, cancel: cancel, stdout: unread, wait: func() error {
			waits.Add(1)
			return ctx.Err()
		}}
		return child, nil
	}
	defer func() {
		cpu.mu.Lock()
		defer cpu.mu.Unlock()
		if cpu.pending != nil {
			cpu.discardLocked()
		}
		peanutEnabled, walnutEnabled = old, oldW
		cpu.idle, cpu.nextCold = oldIdle, oldNextCold
		cpu.policy, cpu.last, cpu.expires = oldPolicy, oldLast, oldExpiry
		cpu.start, other.idle = oldStart, oldOtherIdle
		if starts.Load() != waits.Load() || len(peanutSlot) != 0 {
			t.Error("worker or slot leaked")
		}
	}()

	m := &multiClient{}
	req, option := peanutExample()
	req.Stream = true
	if cpu == walnutCPU {
		req.Model = trustedrouter.WalnutModel
		option.Model, option.UpstreamModel, option.EndpointID = req.Model, trustedrouter.WalnutNative, trustedrouter.WalnutEndpoint
	}
	run := func(ctx context.Context) {
		t.Helper()
		if err := m.InvokeStreaming(ctx, req, nil, io.Discard, option); err != nil {
			t.Fatal(err)
		}
	}
	prepare := func(key string, wantStart bool) (context.Context, func()) {
		t.Helper()
		before := starts.Load()
		ctx, discard := m.PreparePeanut(t.Context(), req, key)
		if (starts.Load() > before) != wantStart {
			t.Fatalf("wrong start decision: expected early=%t", wantStart)
		}
		return ctx, discard
	}
	cold, discard := prepare("a", false)
	run(cold)
	discard()
	_, discard = prepare("b", false)
	discard()
	pin := &qtypes.ProviderRouting{Only: []string{"other"}}
	denied := trustedrouter.WithRequestPrivacy(t.Context(), req.Model, nil, pin)
	_, discard = m.PreparePeanut(denied, req, "a")
	discard()
	// Nor before authorize has applied the standard-only rule.
	_, discard = m.PreparePeanut(trustedrouter.WithStandardOnly(t.Context()), req, "a")
	discard()
	if starts.Load() != 1 {
		t.Fatal("wrong pin or a standard-only request started local work")
	}

	warm, discard := prepare("a", true)
	if unread.Len() != 13 {
		t.Fatal("read a worker frame before authorization")
	}
	if job, err := other.claim(warm, cpu.pending.input); job != nil || !errors.Is(err, errPeanut) {
		t.Fatal("cross-model preview handoff")
	}
	run(warm)
	discard()
	if starts.Load() != 2 || unread.Len() != 0 {
		t.Fatal("dispatch did not reuse exactly the prepared child")
	}

	// Authorization denied: cancel, reap, never read and never grant another start.
	_, discard = prepare("a", true)
	discard()
	discard()
	if child.ctx.Err() == nil || unread.Len() != 13 || len(peanutSlot) != 0 {
		t.Fatal("denied work escaped cleanup")
	}
	cold, discard = prepare("a", false)
	run(cold)
	discard()

	warm, discard = prepare("a", true)
	req.Messages[0].Content = "different"
	if err := m.InvokeStreaming(warm, req, nil, io.Discard, option); !errors.Is(err, errPeanut) || unread.Len() != 13 {
		t.Fatal("adopted a mismatched prompt")
	}
	discard()

	cold, discard = prepare("a", false)
	run(cold)
	discard()
	_, discard = prepare("a", true)
	previous, pipe := child, unread
	run(t.Context())
	discard()
	if child == previous || previous.ctx.Err() == nil || pipe.Len() != 13 {
		t.Fatal("an authorized request must preempt, not consume, another request's worker")
	}

	cold, discard = prepare("a", false)
	run(cold)
	discard()
	_, discard = prepare("a", true)
	time.Sleep(250*time.Millisecond - time.Nanosecond)
	synctest.Wait()
	if child.ctx.Err() != nil {
		t.Fatal("worker canceled before its time")
	}
	time.Sleep(time.Nanosecond)
	synctest.Wait()
	if child.ctx.Err() == nil {
		t.Fatal("unclaimed worker not canceled")
	}
	discard()
	if unread.Len() != 13 {
		t.Fatal("timed-out worker drained")
	}

	// No previous success for this policy. Do not create a process on
	// demand, queue for the slot, or wait behind cleanup before billing.
	idle := false
	cpu.idle = func() bool { return idle }
	_, discard = prepare("first", false)
	discard()
	idle = true
	peanutSlot <- struct{}{}
	_, discard = prepare("first", false)
	discard()
	<-peanutSlot
	cpu.mu.Lock()
	_, discard = m.PreparePeanut(t.Context(), req, "first")
	cpu.mu.Unlock()
	discard()
	req.Messages[0].Content = strings.Repeat("x", 1024)
	_, discard = prepare("first", false)
	discard()
	req.Messages[0].Content = "short"
	for _, p := range []*qtypes.ProviderRouting{
		{Only: []string{"other"}}, {Ignore: []string{"hixtube"}},
		{Billing: "BYOK"}, {Usage: "byok"}, {UsageType: "pool"}, {Country: "ca"},
	} {
		req.Provider = p
		_, discard = prepare("first", false)
		discard()
	}
	req.Provider = &qtypes.ProviderRouting{Only: []string{"hixtube"}, Usage: "credits"}
	// Only the measured Linux GCP build registers this Trusted route.
	if trustedrouter.PrivateEndpointDispatchAllowed(trustedrouter.WithTrustedOnly(t.Context()),
		option.Provider, option.Model, option.UpstreamModel, option.EndpointID, option.UsageType, false) {
		req.Provider.MinPrivacy = "trusted"
	}
	_, discard = prepare("first", true)
	discard()
	if child.ctx.Err() == nil || unread.Len() != 13 || len(peanutSlot) != 0 {
		t.Fatal("denied first request returned data or leaked the worker")
	}
	other.idle = func() bool { return true }
	if cpu.previewBudget != other.previewBudget {
		t.Fatal("models must share one budget")
	}
	nextCold := cpu.nextCold
	_, deniedCold := other.prepare(t.Context(), "rotation", []byte("other"), true)
	deniedCold()
	if other.nextCold != nextCold || len(peanutSlot) != 0 {
		t.Fatal("preview budget differs across local models")
	}
	time.Sleep(10*time.Second - time.Nanosecond)
	_, discard = prepare("rotated", false)
	discard()
	time.Sleep(time.Nanosecond)
	cold, discard = prepare("rotated", true)
	before := starts.Load()
	time.Sleep(100 * time.Millisecond)
	if unread.Len() != 13 {
		t.Fatal("first request read from pipe before authorization")
	}
	run(cold)
	discard()
	if starts.Load() != before || unread.Len() != 0 {
		t.Fatal("first dispatch did not adopt its own worker")
	}
	// The first successful call still earns its usual repeat start.
	_, discard = prepare("rotated", true)
	discard()
	_, discard = prepare("different", false)
	discard()
	time.Sleep(10 * time.Second)
	_, discard = prepare("another", true)
	time.Sleep(250 * time.Millisecond)
	synctest.Wait()
	if child.ctx.Err() == nil || unread.Len() != 13 || len(peanutSlot) != 0 {
		t.Fatal("expired first request was not discarded unread")
	}
	discard()
}

// There is one slot for local work. A start or an end that panics gives it back.
func TestLocalWorkThatPanicsGivesTheSlotBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := func(context.Context, []byte) (*peanutProcess, error) { panic("a defect") }
		scheduler := func() *peanutScheduler {
			return &peanutScheduler{previewBudget: &previewBudget{}, idle: func() bool { return true }, start: func(ctx context.Context, input []byte) (*peanutProcess, error) { return start(ctx, input) }}
		}
		panics := func(work func()) {
			t.Helper()
			defer func() {
				if recover() == nil || len(peanutSlot) != 0 {
					t.Errorf("%d slots are taken, want none after a panic", len(peanutSlot))
				}
			}()
			work()
		}
		panics(func() { scheduler().prepare(t.Context(), "policy", nil, true) })
		panics(func() { _, _ = scheduler().claim(t.Context(), nil) })
		start = func(ctx context.Context, _ []byte) (*peanutProcess, error) {
			ctx, cancel := context.WithCancel(ctx)
			return &peanutProcess{ctx: ctx, cancel: cancel, wait: func() error { panic("a defect") }}, nil
		}
		s := scheduler()
		s.prepare(t.Context(), "policy", nil, true)
		if len(peanutSlot) != 1 {
			t.Fatal("no preview was started")
		}
		time.Sleep(time.Second) // past the timer that discards it
		synctest.Wait()
		if len(peanutSlot) != 0 || s.pending != nil || !s.mu.TryLock() {
			t.Fatal("the preview that could not be reaped keeps the slot")
		}
		s.mu.Unlock()
	})
}
