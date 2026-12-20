package main

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/privatemode"
)

func TestHealthReportsBoundedBootProbeEvidence(t *testing.T) {
	privatemodeProbeResults.Store(nil)
	privatemodeReleaseStatus.Store(nil)
	t.Cleanup(func() {
		privatemodeProbeResults.Store(nil)
		privatemodeReleaseStatus.Store(nil)
	})
	var initial bytes.Buffer
	writeHealthResponse(&initial, false, time.Now())
	_, initialBody := readRawHTTPResponse(t, initial.Bytes())
	if string(initialBody) != `{"status":"ok"}` {
		t.Fatalf("unconfigured health changed: %s", initialBody)
	}
	for i := 0; i < 4; i++ {
		recordPrivatemodeProbe(llm.PrivatemodeProbeResult{
			Event: "privatemode.encrypted_probe", Model: "glm-5.3", Success: true, Reason: "ok",
			InputTokens: 21, OutputTokens: 4,
		})
	}
	for i := 0; i < 2; i++ {
		var out bytes.Buffer
		writeHealthResponse(&out, false, time.Now())
		_, body := readRawHTTPResponse(t, out.Bytes())
		var result struct {
			Status string                       `json:"status"`
			Probes []llm.PrivatemodeProbeResult `json:"privatemode_probes"`
		}
		if err := json.Unmarshal(body, &result); err != nil {
			t.Fatal(err)
		}
		if result.Status != "ok" || len(result.Probes) != 3 || !result.Probes[0].Success {
			t.Fatalf("unexpected health metadata: %s", body)
		}
	}
}

func TestHealthReportsPrivatemodeReleaseStatus(t *testing.T) {
	privatemodeProbeResults.Store(nil)
	privatemodeReleaseStatus.Store(nil)
	t.Cleanup(func() {
		privatemodeProbeResults.Store(nil)
		privatemodeReleaseStatus.Store(nil)
	})

	for _, want := range []privatemode.ReleaseStatus{
		privatemode.CompiledReleaseStatus(),
		{Tag: "v1.70.0", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Source: privatemode.ReleaseSourceSigned},
	} {
		recordPrivatemodeReleaseStatus(want)
		var out bytes.Buffer
		writeHealthResponse(&out, false, time.Now())
		_, body := readRawHTTPResponse(t, out.Bytes())
		var parsed struct {
			Status  string                     `json:"status"`
			Release *privatemode.ReleaseStatus `json:"privatemode_release"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.Status != "ok" || parsed.Release == nil || *parsed.Release != want {
			t.Fatalf("got %+v (body=%s), want %+v", parsed.Release, body, want)
		}
	}
}

func TestPrivatemodeProbeRunnerRerunsOnSwitchAndDropsStaleResults(t *testing.T) {
	privatemodeProbeResults.Store(nil)
	t.Cleanup(func() { privatemodeProbeResults.Store(nil) })

	var mu sync.Mutex
	calls := 0
	firstStarted := make(chan struct{})
	firstCanceled := make(chan struct{})
	secondDone := make(chan struct{})

	runner := newPrivatemodeProbeRunner(t.Context(), "synthetic-key")
	runner.probeFn = func(ctx context.Context, _ string, emit func(llm.PrivatemodeProbeResult)) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		if call == 1 {
			emit(llm.PrivatemodeProbeResult{Event: "privatemode.encrypted_probe", Model: "old-model", Success: true, Reason: "ok"})
			close(firstStarted)
			<-ctx.Done()
			// A late stale result after switch must be ignored.
			emit(llm.PrivatemodeProbeResult{Event: "privatemode.encrypted_probe", Model: "stale-model", Success: false, Reason: "timeout_or_cancel"})
			close(firstCanceled)
			return
		}
		emit(llm.PrivatemodeProbeResult{Event: "privatemode.encrypted_probe", Model: "new-model", Success: true, Reason: "ok"})
		close(secondDone)
	}

	runner.trigger()
	<-firstStarted
	runner.trigger()
	<-firstCanceled
	<-secondDone

	got := privatemodeProbeResults.Load()
	if got == nil || len(*got) != 1 || (*got)[0].Model != "new-model" {
		t.Fatalf("probe results after switch = %+v, want only new-model", got)
	}
}

func TestPrivatemodeAutoReleaseOffSwitch(t *testing.T) {
	t.Setenv("QUILL_PRIVATEMODE_AUTO_RELEASE", "")
	if !privatemodeAutoReleaseEnabled() {
		t.Fatal("auto release should be enabled by default")
	}
	t.Setenv("QUILL_PRIVATEMODE_AUTO_RELEASE", "off")
	if privatemodeAutoReleaseEnabled() {
		t.Fatal("QUILL_PRIVATEMODE_AUTO_RELEASE=off did not disable auto release")
	}
}
