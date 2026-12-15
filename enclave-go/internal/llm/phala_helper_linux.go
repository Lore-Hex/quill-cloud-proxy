//go:build llm_multi && cloud_gcp && !cloud_aws && !cloud_azure

package llm

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"syscall"
)

// The isolated child only receives public attestation and session records.
func runPhalaVerifier(ctx context.Context, proof []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/phala-attest")
	cmd.Env = []string{}
	cmd.Stdin = bytes.NewReader(proof)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65191, Gid: 65191, Groups: []uint32{}}}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, phalaLaunch
	}
	if err = cmd.Start(); err != nil {
		return nil, phalaLaunch
	}
	raw, readErr := io.ReadAll(io.LimitReader(out, 1025))
	_ = out.Close()
	if err = cmd.Wait(); err != nil || readErr != nil || len(raw) > 1024 {
		return nil, phalaAttestation
	}
	return raw, nil
}
