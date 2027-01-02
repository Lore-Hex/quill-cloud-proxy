//go:build linux

package maple

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

const (
	helperBinary   = "/maple-transport"
	childArgument  = "--maple-transport-child"
	sharedArgument = "--maple-transport-shared"
)

// HelperEntrypoint requires an explicit launcher argument. It never probes or
// closes arbitrary inherited descriptors such as the Go runtime's poller.
func HelperEntrypoint() bool {
	if len(os.Args) != 2 || os.Args[1] != childArgument && os.Args[1] != sharedArgument {
		return false
	}
	uid, args := os.Geteuid(), []string{helperBinary}
	allowed := uid >= childUID && uid < childUID+concurrency
	if os.Args[1] == sharedArgument {
		allowed, args = uid == sharedUID, append(args, "--serve")
	}
	if !allowed || os.Getegid() != uid ||
		unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil ||
		unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}) != nil {
		os.Exit(1)
	}
	// #nosec G204 -- immutable measured executable, no caller arguments.
	if syscall.Exec(helperBinary, args, os.Environ()) != nil {
		os.Exit(1)
	}
	return true
}

func startProcess(ctx context.Context, input []byte, uid uint32) (process, error) {
	env, stopNetwork, err := platformEnvironment(ctx, false)
	if err != nil {
		return process{}, err
	}
	cmd := helperCommand(ctx, childArgument, env, uid)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		stopNetwork()
		return process{}, errors.New("maple: adapter input unavailable")
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		stopNetwork()
		return process{}, errors.New("maple: adapter output unavailable")
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		stopNetwork()
		return process{}, errors.New("maple: adapter start failed")
	}
	// Complete the bounded pipe write before the caller wipes its envelope.
	_, writeErr := stdin.Write(input)
	closeErr := stdin.Close()
	if writeErr != nil || closeErr != nil {
		_ = cmd.Process.Kill()
		_ = stdout.Close()
		_ = cmd.Wait()
		stopNetwork()
		return process{}, errors.New("maple: adapter input failed")
	}
	return process{stdout: stdout, wait: func() error {
		err := cmd.Wait()
		stopNetwork()
		return err
	}}, nil
}

// startShared starts the helper that requests share (sharedAdapter). It listens
// on a socket that it gets as its stdin. The socket has no file, only a random
// name, and the helper answers this process's user alone.
func startShared() (*sharedHelper, error) {
	name := make([]byte, 16)
	if _, err := rand.Read(name); err != nil {
		return nil, errors.New("maple: shared adapter has no name")
	}
	address := &net.UnixAddr{Net: "unix", Name: "@quill-maple-" + hex.EncodeToString(name)}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		return nil, errors.New("maple: shared adapter socket unavailable")
	}
	defer listener.Close()
	socket, err := listener.File()
	if err != nil {
		return nil, errors.New("maple: shared adapter socket unavailable")
	}
	defer socket.Close()
	ctx, stop := context.WithCancel(context.Background())
	env, stopNetwork, err := platformEnvironment(ctx, true)
	if err != nil {
		stop()
		return nil, err
	}
	cmd := helperCommand(ctx, sharedArgument, append(env, "MAPLE_GATEWAY_UID="+strconv.Itoa(os.Geteuid())), sharedUID)
	cmd.Stdin = socket
	stdout, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		stop()
		stopNetwork()
		return nil, errors.New("maple: shared adapter start failed")
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		defer panicguard.Catch("maple_helper", "", nil)
		defer stopNetwork()
		defer stop()
		panicguard.Step("maple_reports", "", func() { logSessions(stdout) })
		// Nobody reads its reports any more, so it ends (stop, below).
		_ = stdout.Close()
		_ = cmd.Wait()
	}()
	return &sharedHelper{
		dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", address.Name)
		},
		// The helper has a user id of its own, so to kill it takes a capability
		// that this process may lack. It ends by itself, too, within a second
		// after nobody reads its reports any more.
		stop:  func() { stop(); _ = stdout.Close() },
		ended: ended,
	}, nil
}

func helperCommand(ctx context.Context, argument string, env []string, uid uint32) *exec.Cmd {
	// Distinct live child identities prevent one concurrent request's helper
	// from inspecting another's credentials or plaintext through /proc/ptrace.
	// #nosec G204 -- fixed launcher and arguments, never request-controlled.
	cmd := exec.CommandContext(ctx, "/quill-enclave", argument)
	cmd.Env = append([]string{}, env...)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
		Uid: uid, Gid: uid, Groups: []uint32{},
	}}
	cmd.WaitDelay = 2 * time.Second
	cmd.Stderr = io.Discard
	return cmd
}
