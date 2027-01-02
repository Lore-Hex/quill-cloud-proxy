//go:build linux

package privatemode

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// Start is non-fatal to other providers. The returned client exists only once
// the pinned child is ready; it never connects to the public plaintext API.
func Start(ctx context.Context) (*http.Client, error) {
	client, _, err := startProcess(ctx)
	return client, err
}

// ProxyEntrypoint is called before bootstrap. The trusted launcher drops its
// identity before exec, then disables privilege gains before running vendor code.
func ProxyEntrypoint() bool {
	if len(os.Args) < 2 || os.Args[1] != "--privatemode-proxy-child" {
		return false
	}
	if os.Geteuid() != 65532 || os.Getegid() != 65532 || unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil {
		os.Exit(1)
	}
	if err := disableCoreDumps(); err != nil {
		os.Exit(1)
	}
	// #nosec G204 -- fixed measured binary; only our launcher supplies these arguments, never a request or shell.
	if err := syscall.Exec(proxyBinary, append([]string{proxyBinary}, os.Args[2:]...), os.Environ()); err != nil {
		os.Exit(1)
	}
	return true
}

const proxyWaitDelay = 5 * time.Second

func startProcess(ctx context.Context) (*http.Client, <-chan struct{}, error) {
	client, _, done, _, err := startProcessOnPort(ctx, manifest, primaryProxyPort)
	return client, done, err
}

func startProcessWithManifest(ctx context.Context, expectedManifest []byte) (*http.Client, <-chan struct{}, error) {
	client, _, done, _, err := startProcessOnPort(ctx, expectedManifest, primaryProxyPort)
	return client, done, err
}

type processLaunchSpec struct {
	checkBinary bool
	isolateUID  bool
	command     func(ctx context.Context, workspace string, port int) *exec.Cmd
	environment func(ctx context.Context) ([]string, func(), error)
	readyTick   time.Duration
	waitDelay   time.Duration
}

func productionProcessLaunch() processLaunchSpec {
	return processLaunchSpec{
		checkBinary: true,
		isolateUID:  true,
		command: func(ctx context.Context, workspace string, port int) *exec.Cmd {
			// #nosec G204 -- fixed launcher and flags; workspace is a private MkdirTemp path, not caller input.
			return exec.CommandContext(ctx, "/quill-enclave", proxyArgumentsForPort(workspace, port)...)
		},
		environment: platformEnvironment,
		readyTick:   100 * time.Millisecond,
		waitDelay:   proxyWaitDelay,
	}
}

func startProcessOnPort(ctx context.Context, expectedManifest []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
	return startProcessOnPortWith(ctx, expectedManifest, port, productionProcessLaunch())
}

func startProcessOnPortWith(ctx context.Context, expectedManifest []byte, port int, spec processLaunchSpec) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
	if !validProxyPort(port) {
		return nil, nil, nil, nil, errors.New("privatemode: unexpected local port")
	}
	if spec.checkBinary {
		if _, err := os.Stat(proxyBinary); err != nil {
			return nil, nil, nil, nil, errors.New("privatemode: proxy binary unavailable")
		}
	}
	certPEM, keyPEM, cert, err := localIdentity(time.Now())
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var files []*os.File
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	for _, data := range [][]byte{certPEM, keyPEM, expectedManifest} {
		f, err := sealedFile(data)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		files = append(files, f)
	}
	// Only public attestation collateral goes in this cache. Prompt secrets and
	// local TLS keys stay in memory; request dumping is never enabled.
	workspace, err := os.MkdirTemp("", "privatemode-collateral-")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(workspace)
		}
	}()
	if spec.isolateUID {
		if err := os.Chown(workspace, 65532, 65532); err != nil {
			return nil, nil, nil, nil, errors.New("privatemode: cannot isolate collateral directory")
		}
	}
	childCtx, cancelChild := context.WithCancel(ctx)
	env, stopNetwork, err := spec.environment(childCtx)
	if err != nil {
		cancelChild()
		return nil, nil, nil, nil, err
	}
	client := localClientForPort(cert, port)
	cmd := spec.command(childCtx, workspace, port)
	cmd.Env = env // Do not inherit provider keys, proxy settings, or debug flags.
	cmd.ExtraFiles = files
	if spec.isolateUID {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65532, Gid: 65532, Groups: []uint32{}}}
	}
	// Bound cmd.Wait() if an inherited stdout/stderr descriptor stays open
	// after the child exits. Upstream error bodies are untrusted.
	waitDelay := spec.waitDelay
	if waitDelay <= 0 {
		waitDelay = proxyWaitDelay
	}
	cmd.WaitDelay = waitDelay
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		cancelChild()
		stopNetwork()
		return nil, nil, nil, nil, errors.New("privatemode: proxy start failed")
	}
	exited := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer panicguard.Catch("privatemode_proxy", "", nil)
		_ = cmd.Wait()
		close(exited)
		client.Transport.(restrictedTransport).base.CloseIdleConnections()
		cancelChild()
		stopNetwork()
		_ = os.RemoveAll(workspace)
		fmt.Fprintf(os.Stderr, "privatemode.proxy_exit port=%d exit_code=%d\n", port, cmd.ProcessState.ExitCode())
	}()
	// A proxy that is not handed over has ended, with its port free, before this returns.
	ready := false
	defer func() {
		if !ready {
			cancelChild()
			<-done
		}
	}()
	readyTick := spec.readyTick
	if readyTick <= 0 {
		readyTick = 100 * time.Millisecond
	}
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(readyTick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, nil, nil, nil, ctx.Err()
		case <-exited:
			return nil, nil, nil, nil, errors.New("privatemode: proxy exited before ready")
		case <-deadline.C:
			return nil, nil, nil, nil, errors.New("privatemode: proxy readiness timed out")
		case <-tick.C:
			probeCtx, cancel := context.WithTimeout(childCtx, time.Second)
			req, _ := http.NewRequestWithContext(probeCtx, http.MethodGet, "https://"+proxyAuthority+"/readyz", nil)
			resp, err := client.Do(req)
			cancel()
			if err != nil {
				continue
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				continue
			}
			fmt.Fprintf(os.Stderr, "privatemode.proxy_listening version=v1.64.0 port=%d manifest=%x\n", port, sha256.Sum256(expectedManifest))
			ready, cleanup = true, false
			return client, exited, done, cancelChild, nil
		}
	}
}

func disableCoreDumps() error {
	return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
}

func proxyArguments(workspace string) []string {
	return proxyArgumentsForPort(workspace, primaryProxyPort)
}

func proxyArgumentsForPort(workspace string, port int) []string {
	return []string{
		"--privatemode-proxy-child",
		"--listen-address=127.0.0.1", "--port=" + strconv.Itoa(port),
		"--api-endpoint=api.privatemode.ai",
		"--tls-cert-path=/proc/self/fd/3", "--tls-key-path=/proc/self/fd/4",
		"--manifest-path=/proc/self/fd/5", "--workspace=" + workspace,
		"--nvidia-ocsp-allow-unknown=false", "--nvidia-ocsp-revoked-grace-period=0",
		"--insecure-api-connection=false", "--dump-requests=false",
		"--log-level=error",
	}
}

func sealedFile(data []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("privatemode", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "privatemode")
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
