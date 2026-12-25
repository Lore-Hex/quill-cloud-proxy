//go:build linux && !cloud_aws

package maple

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func TestMapleMeasuredHelperPaidSynthetic(t *testing.T) {
	if os.Getenv("TR_MAPLE_PAID_IMAGE_TEST") != "1" {
		t.Skip("requires explicit paid synthetic probe with credential on stdin")
	}
	key, err := io.ReadAll(io.LimitReader(os.Stdin, 8193))
	if err != nil || len(key) == 0 || len(key) > 8192 {
		t.Fatal("missing or invalid bounded credential input")
	}
	defer clear(key)
	t.Cleanup(func() { stopShared(shared) })
	// More than Maple's front lets one address open sessions in a minute.
	for range 3 {
		var all sync.WaitGroup
		for range 10 {
			all.Go(func() { paidPong(t, string(key)) })
		}
		all.Wait()
	}
}

func paidPong(t *testing.T, key string) {
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	body := []byte(`{"model":"deepseek-v4-1-flash-1214-uncensored","messages":[{"role":"user","content":"Reply with exactly PONG."}],"max_tokens":1024,"temperature":0,"stream":true}`)
	status, response, err := Start(ctx, strings.TrimSpace(key), "", body)
	if err != nil {
		t.Errorf("measured helper failed: %v", err)
		return
	}
	defer response.Close()
	data, err := io.ReadAll(io.LimitReader(response, 1024*1024))
	if err != nil || status != 200 || !bytes.HasSuffix(data, []byte("data: [DONE]\n\n")) {
		t.Errorf("encrypted response did not complete: status=%d error=%v", status, err)
		return
	}
	var answer strings.Builder
	var input, output int64
	for _, line := range bytes.Split(data, []byte("\n")) {
		if !bytes.HasPrefix(line, []byte("data: {")) {
			continue
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *struct {
				Input  int64 `json:"prompt_tokens"`
				Output int64 `json:"completion_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(line[len("data: "):], &chunk) != nil {
			t.Error("invalid helper JSON")
			return
		}
		for _, choice := range chunk.Choices {
			answer.WriteString(choice.Delta.Content)
		}
		if chunk.Usage != nil {
			input, output = chunk.Usage.Input, chunk.Usage.Output
		}
	}
	if strings.Trim(answer.String(), " \n\t\".!'") != "PONG" || input <= 0 || output <= 0 {
		t.Error("synthetic response or integer usage did not match")
		return
	}
	t.Logf("authenticated synthetic completed with %d input and %d output tokens", input, output)
}

// Runs only in the isolated image harness with the actual launcher and helper
// installed at their measured paths. It needs no account credential or tokens.
func TestMapleMeasuredHelperRejectsFakeCredential(t *testing.T) {
	if os.Getenv("TR_MAPLE_IMAGE_TEST") != "1" {
		t.Skip("requires isolated image harness and live attestation endpoint")
	}
	t.Cleanup(func() { stopShared(shared) })
	for _, checked := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
		defer cancel()
		var asked atomic.Int32
		if checked {
			// This helper has to go through the tunnel, where the check is asked.
			ctx = sendcheck.With(ctx, func() error { asked.Add(1); return nil })
		}
		body := []byte(`{"model":"deepseek-v4-1-flash-1017-uncensored","messages":[{"role":"user","content":"PONG"}],"max_tokens":1,"stream":true}`)
		status, response, err := Start(ctx, "deliberately-invalid-maple-key", "isolated-image-test", body)
		if err != nil {
			t.Fatalf("checked %v: measured helper failed before authenticated status: %v", checked, err)
		}
		defer response.Close()
		content, err := io.ReadAll(response)
		if err != nil || status != 401 || len(content) != 0 {
			t.Fatalf("checked %v: expected empty authenticated 401, got status=%d length=%d error=%v", checked, status, len(content), err)
		}
		if questions := asked.Load(); checked && questions < 4 {
			t.Fatalf("the check was asked %d times; want it before the start, the connection, the keys and the request", questions)
		}
	}
}

// stopShared ends the helper of a, if any. Nothing of it is logged after that,
// and the next one may start at once.
func stopShared(a *sharedAdapter) {
	a.mu.Lock()
	helper := a.current
	a.retryAt = time.Time{}
	a.mu.Unlock()
	if helper != nil {
		helper.stop()
		<-helper.ended
	}
}

// TestMapleMeasuredHelperSharesOneSession: like the test above, but many requests
// at once and one after the other, with one helper that opens one session.
func TestMapleMeasuredHelperSharesOneSession(t *testing.T) {
	if os.Getenv("TR_MAPLE_IMAGE_TEST") != "1" {
		t.Skip("requires isolated image harness and live attestation endpoint")
	}
	previous, events := logShared, make(chan string, 64)
	logShared = func(event string) { events <- event }
	a := &sharedAdapter{launch: startShared}
	t.Cleanup(func() {
		stopShared(a)
		logShared = previous
	})
	ask := func() {
		body := []byte(`{"model":"deepseek-v4-1-flash-1017-uncensored","messages":[{"role":"user","content":"PONG"}],"max_tokens":1,"stream":true}`)
		status, response, err := a.start(t.Context(), "deliberately-invalid-maple-key", "isolated-image-test", body, noOther(t))
		if err != nil {
			t.Errorf("shared helper failed before authenticated status: %v", err)
			return
		}
		defer response.Close()
		if content, err := io.ReadAll(response); err != nil || status != 401 || len(content) != 0 {
			t.Errorf("expected empty authenticated 401, got status=%d length=%d error=%v", status, len(content), err)
		}
	}
	for range 3 {
		var all sync.WaitGroup
		for range 10 {
			all.Go(ask)
		}
		all.Wait()
	}
	if t.Failed() {
		return // and there may never be a session to wait for
	}
	// The helper reports a session within about a second, unless it ends first.
	next := func(count int) (got []string) {
		late := time.After(20 * time.Second)
		for range count {
			select {
			case event := <-events:
				got = append(got, event)
			case <-late:
				t.Fatalf("only the events %q", got)
			}
		}
		return got
	}
	if got := next(2); got[0] != "started" || got[1] != "session" {
		t.Fatalf("events %q, want one start and one session", got)
	}
	stopShared(a)
	ask()
	if t.Failed() {
		return
	}
	if got := next(3); got[0] != "ended" || got[1] != "started" || got[2] != "session" {
		t.Fatalf("events %q after the helper ended, want another start and session", got)
	}
	stopShared(a)
	if len(events) != 0 {
		t.Fatalf("%d more events, the first is %q", len(events), <-events)
	}
}
