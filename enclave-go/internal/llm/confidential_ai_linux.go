//go:build linux

package llm

import (
	"context"
	"io"
	"os/exec"
	"syscall"
)

// No listener or IPC carrying inference data. The verifier cannot inherit
// the enclave environment, caller headers, stdio or provider credentials.
func runConfAIVerifier(ctx context.Context, previous string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/confai-attest", previous)
	cmd.Env = []string{"GOMEMLIMIT=192MiB", "GOMAXPROCS=2"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65190, Gid: 65190, Groups: []uint32{}}}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(out, 1025))
	_ = out.Close()
	if err = cmd.Wait(); err != nil || readErr != nil || len(raw) > 1024 {
		return nil, errConfAI
	}
	return raw, nil
}
