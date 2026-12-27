//go:build llm_multi

package llm

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"time"
)

// The one-slot scheduler serializes checkout through Wait. A ready process
// contains only public weights; it never returns to the slot after use.
type unusedPeanut struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out io.ReadCloser
}

func newUnusedPeanut() *unusedPeanut {
	cmd := exec.Command("/peanut")
	cmd.Env = []string{}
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

func preloadPeanut() {
	idle := newUnusedPeanut()
	peanutCPU.idle = func() bool { return idle != nil }
	peanutCPU.start = func(parent context.Context, input []byte) (*peanutProcess, error) {
		child := idle
		idle = nil
		if child == nil {
			return startPeanut(parent, input)
		}
		ctx, cancel := context.WithTimeout(parent, 15*time.Second)
		stop := context.AfterFunc(ctx, func() { _ = child.cmd.Process.Kill() })
		sent := make(chan error, 1)
		go func() {
			n, err := child.in.Write(input)
			if n != len(input) && err == nil {
				err = io.ErrShortWrite
			}
			sent <- errors.Join(err, child.in.Close())
		}()
		wait := func() error {
			writeErr := <-sent
			err := child.cmd.Wait()
			stop()
			err = errors.Join(err, writeErr)
			if err == nil || ctx.Err() != nil {
				idle = newUnusedPeanut()
			}
			return err
		}
		return &peanutProcess{ctx: ctx, cancel: cancel, stdout: child.out, wait: wait}, nil
	}
}
