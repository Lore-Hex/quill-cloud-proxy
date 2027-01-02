//go:build llm_multi

package llm

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// The one-slot scheduler serializes checkout through Wait. A ready process
// contains only public weights; it never returns to the slot after use.
type unusedPeanut struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out io.ReadCloser
}

func (s *peanutScheduler) spawn() *unusedPeanut {
	return launchPeanut(s.command(context.Background()))
}

func launchPeanut(cmd *exec.Cmd) *unusedPeanut {
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		_ = in.Close()
		return nil
	}
	if cmd.Start() != nil {
		_ = in.Close()
		_ = out.Close()
		return nil
	}
	return &unusedPeanut{cmd, in, out}
}

func (s *peanutScheduler) preload(spawn func() *unusedPeanut) {
	cold := s.start
	idle := spawn()
	s.idle = func() bool { return idle != nil }
	s.start = func(parent context.Context, input []byte) (*peanutProcess, error) {
		child := idle
		idle = nil
		if child == nil {
			return cold(parent, input)
		}
		ctx, cancel := context.WithTimeout(parent, 15*time.Second)
		stop := context.AfterFunc(ctx, func() { _ = child.cmd.Process.Kill() })
		// Leave both siblings to prompt evaluation first. Then load one clean
		// replacement while authorization or a long decode is still in flight.
		// A fast completion or cancellation never waits for this head start.
		sent := make(chan error, 1)
		spare := make(chan *unusedPeanut, 1)
		var refill *time.Timer
		go func() {
			defer panicguard.Catch("peanut_input", "", func(err error) {
				_ = child.in.Close()
				sent <- err
			})
			n, err := child.in.Write(input)
			if n != len(input) && err == nil {
				err = io.ErrShortWrite
			}
			err = errors.Join(err, child.in.Close())
			if err == nil {
				refill = time.AfterFunc(35*time.Millisecond, func() {
					var next *unusedPeanut
					panicguard.Step("peanut_spare", "", func() { next = spawn() })
					spare <- next
				})
			}
			sent <- err
		}()
		wait := func() error {
			writeErr := <-sent
			err := errors.Join(writeErr, child.cmd.Wait())
			stop()
			reuseSlot := err == nil || ctx.Err() != nil
			if refill != nil && !refill.Stop() {
				// Only publish the spare after its predecessor is reaped.
				idle = <-spare
				if !reuseSlot && idle != nil {
					_ = idle.in.Close()
					_ = idle.cmd.Process.Kill()
					_ = idle.cmd.Wait()
					idle = nil
				}
			} else if reuseSlot {
				idle = spawn()
			}
			return err
		}
		return &peanutProcess{ctx: ctx, cancel: cancel, stdout: child.out, wait: wait}, nil
	}
}
