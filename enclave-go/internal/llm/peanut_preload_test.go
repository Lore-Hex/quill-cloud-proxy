//go:build llm_multi

package llm

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

func TestWalnutNoIdleWorker(t *testing.T) {
	missing := errors.New("cold walnut")
	s := peanutScheduler{start: func(context.Context, []byte) (*peanutProcess, error) {
		return nil, missing
	}}
	s.preload(func() *unusedPeanut { return nil })
	if _, err := s.start(t.Context(), nil); !errors.Is(err, missing) {
		t.Fatal("empty preload must retain the selected model's own cold starter")
	}
}

// A real pipe and a fresh process per request, without the model weights.
func TestPeanutPipeChild(t *testing.T) {
	switch os.Getenv("PEANUT_TEST_CHILD") {
	case "echo":
		if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	case "fail":
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(1)
	case "block":
		time.Sleep(30 * time.Second)
		os.Exit(2)
	}
}

// brokenInput is the input of a worker to which nothing can be written.
type brokenInput struct{ io.WriteCloser }

func (brokenInput) Write([]byte) (int, error) { panic("a defect") }

// The slot has one request at a time: a wait that does not end keeps out every later one.
func TestAPeanutSlotOutlivesAPanic(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"input", "spare"} {
		t.Run(mode, func(t *testing.T) {
			var scheduler peanutScheduler
			spares := make(chan struct{}, 2)
			worker := func() *unusedPeanut {
				cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestPeanutPipeChild$")
				cmd.Env = []string{"PEANUT_TEST_CHILD=echo"}
				return launchPeanut(cmd)
			}
			first := true
			scheduler.preload(func() *unusedPeanut {
				if !first {
					spares <- struct{}{}
					panic("a defect")
				}
				first = false
				started := worker()
				if mode == "input" && started != nil {
					started.in = brokenInput{started.in}
				}
				return started
			})
			job, err := scheduler.start(t.Context(), []byte("first"))
			if err != nil {
				t.Fatal(err)
			}
			defer job.cancel()
			if mode == "spare" {
				select {
				case <-spares:
				case <-job.ctx.Done():
					t.Fatal("no spare was started while the worker ran")
				}
			}
			if _, err := io.ReadAll(job.stdout); err != nil {
				t.Fatal(err)
			}
			if err := job.wait(); (err != nil) != (mode == "input") {
				t.Errorf("the wait ended with %v", err)
			}
			if scheduler.idle() {
				t.Error("a spare is offered, and none was started")
			}
		})
	}
}

func TestPeanutPreloadHandoff(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"echo", "fail", "block", "missing"} {
		t.Run(mode, func(t *testing.T) {
			var scheduler peanutScheduler
			var count atomic.Int32
			next := make(chan *unusedPeanut, 1)
			scheduler.preload(func() *unusedPeanut {
				n := count.Add(1)
				if n > 2 {
					return nil
				}
				behavior := "echo"
				if n == 1 && mode != "missing" {
					behavior = mode
				}
				var worker *unusedPeanut
				if n != 2 || mode != "missing" {
					cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestPeanutPipeChild$")
					cmd.Env = []string{"PEANUT_TEST_CHILD=" + behavior}
					worker = launchPeanut(cmd)
				}
				if n == 2 {
					next <- worker
				}
				return worker
			})
			if !scheduler.idle() {
				t.Fatal("initial worker unavailable")
			}
			job, err := scheduler.start(t.Context(), []byte("first"))
			if err != nil {
				t.Fatal(err)
			}
			defer job.cancel()
			var spare *unusedPeanut
			select {
			case spare = <-next:
			case <-time.After(2 * time.Minute):
				t.Fatal("did not preload before the first result was read")
			}
			if scheduler.idle() || (spare == nil) != (mode == "missing") {
				t.Fatal("wrong spare or spare advertised before prior worker was reaped")
			}
			if mode == "block" {
				job.cancel()
				if job.ctx.Err() != context.Canceled {
					t.Fatalf("expected explicit cancellation, got %v", job.ctx.Err())
				}
			} else if data, err := io.ReadAll(job.stdout); err != nil ||
				(mode == "echo" || mode == "missing") && string(data) != "first" {
				t.Fatal("first worker lost its unread output")
			}
			err = job.wait()
			if mode == "fail" {
				if err == nil || scheduler.idle() || spare.cmd.ProcessState == nil {
					t.Fatal("failed worker left a spare running")
				}
				return
			}
			if (err != nil) != (mode == "block") {
				t.Fatalf("unexpected wait result: %v", err)
			}
			if mode == "missing" {
				if scheduler.idle() {
					t.Fatal("advertised a failed preload")
				}
				return
			}
			if !scheduler.idle() || count.Load() != 2 {
				t.Fatal("expected exactly one clean replacement")
			}
			second, err := scheduler.start(t.Context(), []byte("second"))
			if err != nil {
				t.Fatal(err)
			}
			defer second.cancel()
			data, err := io.ReadAll(second.stdout)
			if second.wait() != nil || err != nil || string(data) != "second" || spare.cmd.ProcessState == nil || scheduler.idle() {
				t.Fatal("replacement process was not isolated and reaped")
			}
		})
	}
}
