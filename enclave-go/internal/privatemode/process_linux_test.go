//go:build linux

package privatemode

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTLSPrivateKeyMemfdCannotBeMutated(t *testing.T) {
	f, err := sealedFile([]byte("synthetic-private-key"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte("replacement"), 0); err == nil {
		t.Fatal("memfd is writable")
	}
	if err := f.Truncate(0); err == nil {
		t.Fatal("memfd can be truncated")
	}
	got, err := io.ReadAll(f)
	if err != nil || string(got) != "synthetic-private-key" {
		t.Fatal("sealed bytes changed")
	}
}

func TestProxyExplicitSecureArguments(t *testing.T) {
	args := proxyArguments("/tmp/synthetic-collateral")
	for _, required := range []string{
		"--privatemode-proxy-child", "--listen-address=127.0.0.1", "--port=18489",
		"--api-endpoint=api.privatemode.ai", "--manifest-path=/proc/self/fd/5",
		"--tls-cert-path=/proc/self/fd/3", "--tls-key-path=/proc/self/fd/4",
		"--nvidia-ocsp-allow-unknown=false", "--nvidia-ocsp-revoked-grace-period=0",
		"--insecure-api-connection=false", "--dump-requests=false", "--log-level=error",
	} {
		if !slices.Contains(args, required) {
			t.Errorf("missing required flag %q", required)
		}
	}
	secondary := proxyArgumentsForPort("/tmp/synthetic-collateral", secondaryProxyPort)
	if !slices.Contains(secondary, "--port=18490") {
		t.Errorf("secondary proxy arguments missing --port=18490: %v", secondary)
	}
}

func TestCoreDumpsDisabled(t *testing.T) {
	if os.Getenv("TR_TEST_CORE_LIMIT_CHILD") == "1" {
		if err := disableCoreDumps(); err != nil {
			t.Fatal(err)
		}
		var limit unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_CORE, &limit); err != nil {
			t.Fatal(err)
		}
		if limit.Cur != 0 || limit.Max != 0 {
			t.Fatal("core dump limit is not zero")
		}
		return
	}
	// The hard limit cannot be raised again: isolate this assertion from other tests.
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestCoreDumpsDisabled$")
	cmd.Env = append(os.Environ(), "TR_TEST_CORE_LIMIT_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child failed: %v %s", err, out)
	}
}

func runPrivatemodeTestChild(t *testing.T) {
	t.Helper()
	var childArgs []string
	for i, arg := range os.Args {
		if arg == "--" {
			childArgs = os.Args[i+1:]
			break
		}
	}
	flags := make(map[string]string)
	for _, arg := range childArgs {
		if k, v, ok := strings.Cut(arg, "="); ok {
			flags[k] = v
		}
	}
	certPEM, err := os.ReadFile(flags["--tls-cert-path"])
	if err != nil {
		os.Exit(2)
	}
	keyPEM, err := os.ReadFile(flags["--tls-key-path"])
	if err != nil {
		os.Exit(3)
	}
	manifestBytes, err := os.ReadFile(flags["--manifest-path"])
	if err != nil {
		os.Exit(4)
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		os.Exit(5)
	}
	sum := sha256.Sum256(manifestBytes)
	manifestSHA := hex.EncodeToString(sum[:])
	listenAddr := net.JoinHostPort(flags["--listen-address"], flags["--port"])
	ln, err := tls.Listen("tcp4", listenAddr, &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		os.Exit(6)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "port=%s sha256=%s workspace=%s", flags["--port"], manifestSHA, flags["--workspace"])
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Minute}
	_ = srv.Serve(ln)
}

// TestStartProcessOnPortRunsTwoRealChildProcesses exercises startProcessOnPort's
// fixed-port binding, sealed memfd handoff, ephemeral pinned TLS, /readyz
// readiness loop, concurrent dual-port coexistence, stop/reap, and workspace
// cleanup using two real re-execed child processes without requiring root.
func TestStartProcessOnPortRunsTwoRealChildProcesses(t *testing.T) {
	if os.Getenv("TR_TEST_PRIVATEMODE_CHILD") == "1" {
		runPrivatemodeTestChild(t)
		return
	}

	spec := processLaunchSpec{
		checkBinary: false,
		isolateUID:  false,
		command: func(ctx context.Context, workspace string, port int) *exec.Cmd {
			args := append(
				[]string{"-test.run=^TestStartProcessOnPortRunsTwoRealChildProcesses$", "--"},
				proxyArgumentsForPort(workspace, port)...,
			)
			return exec.CommandContext(ctx, "/proc/self/exe", args...)
		},
		environment: func(context.Context) ([]string, func(), error) {
			return []string{"TR_TEST_PRIVATEMODE_CHILD=1"}, func() {}, nil
		},
		readyTick: 10 * time.Millisecond,
	}

	// Reject any port outside the two fixed loopback ports (18489, 18490).
	if _, _, _, _, err := startProcessOnPortWith(t.Context(), []byte("m"), 18491, spec); err == nil {
		t.Fatal("startProcessOnPortWith accepted unexpected port 18491")
	}

	m1 := []byte(`{"synthetic":"manifest-v1"}`)
	m2 := []byte(`{"synthetic":"manifest-v2"}`)
	m3 := []byte(`{"synthetic":"manifest-v3"}`)
	sum1 := sha256.Sum256(m1)
	sum2 := sha256.Sum256(m2)
	sum3 := sha256.Sum256(m3)

	// Start child 1 on 18489 and child 2 on 18490 concurrently.
	c1, exited1, done1, stop1, err := startProcessOnPortWith(t.Context(), m1, primaryProxyPort, spec)
	if err != nil {
		t.Fatalf("start child 1 on %d: %v", primaryProxyPort, err)
	}
	defer func() {
		stop1()
		<-done1
	}()

	c2, exited2, done2, stop2, err := startProcessOnPortWith(t.Context(), m2, secondaryProxyPort, spec)
	if err != nil {
		t.Fatalf("start child 2 on %d: %v", secondaryProxyPort, err)
	}
	defer func() {
		stop2()
		<-done2
	}()

	callProxy := func(client *http.Client) (port, sha, workspace string, err error) {
		req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodPost, BaseURL+"/chat/completions", nil)
		if reqErr != nil {
			return "", "", "", reqErr
		}
		resp, doErr := client.Do(req)
		if doErr != nil {
			return "", "", "", doErr
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return "", "", "", readErr
		}
		fields := make(map[string]string)
		for _, part := range strings.Fields(string(body)) {
			if k, v, ok := strings.Cut(part, "="); ok {
				fields[k] = v
			}
		}
		return fields["port"], fields["sha256"], fields["workspace"], nil
	}

	// Both clients use the exact same BaseURL (privatemode.internal:18489) yet
	// dial their respective child's fixed port with independent sealed manifests.
	port1, sha1, ws1, err := callProxy(c1)
	if err != nil {
		t.Fatalf("call child 1: %v", err)
	}
	if port1 != "18489" || sha1 != hex.EncodeToString(sum1[:]) || ws1 == "" {
		t.Fatalf("child 1 returned port=%q sha=%q ws=%q", port1, sha1, ws1)
	}

	port2, sha2, ws2, err := callProxy(c2)
	if err != nil {
		t.Fatalf("call child 2: %v", err)
	}
	if port2 != "18490" || sha2 != hex.EncodeToString(sum2[:]) || ws2 == "" || ws2 == ws1 {
		t.Fatalf("child 2 returned port=%q sha=%q ws=%q (ws1=%q)", port2, sha2, ws2, ws1)
	}

	// Stop child 1: exited1 and done1 close, ws1 is removed, child 2 keeps serving cleanly.
	stop1()
	<-exited1
	<-done1
	if _, statErr := os.Stat(ws1); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("child 1 workspace %q not cleaned up: %v", ws1, statErr)
	}
	if _, _, _, err := callProxy(c1); err == nil {
		t.Fatal("stopped child 1 still answered requests")
	}
	if p2, s2, _, err := callProxy(c2); err != nil || p2 != "18490" || s2 != hex.EncodeToString(sum2[:]) {
		t.Fatalf("child 2 disturbed when child 1 stopped: port=%q sha=%q err=%v", p2, s2, err)
	}

	// Port 18489 is now reusable for a replacement child 3 while child 2 runs.
	c3, exited3, done3, stop3, err := startProcessOnPortWith(t.Context(), m3, primaryProxyPort, spec)
	if err != nil {
		t.Fatalf("start child 3 on reused port %d: %v", primaryProxyPort, err)
	}
	defer func() {
		stop3()
		<-done3
	}()
	port3, sha3, ws3, err := callProxy(c3)
	if err != nil || port3 != "18489" || sha3 != hex.EncodeToString(sum3[:]) {
		t.Fatalf("child 3 returned port=%q sha=%q err=%v", port3, sha3, err)
	}

	// Stop both remaining children and verify their workspaces are removed.
	stop2()
	<-exited2
	<-done2
	stop3()
	<-exited3
	<-done3
	for name, ws := range map[string]string{"child 2": ws2, "child 3": ws3} {
		if _, statErr := os.Stat(ws); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("%s workspace %q not cleaned up: %v", name, ws, statErr)
		}
	}
}

func TestStartProcessOnPortSignalsExitedBeforeCleanupAndSetsWaitDelay(t *testing.T) {
	if os.Getenv("TR_TEST_PRIVATEMODE_CHILD") == "1" {
		runPrivatemodeTestChild(t)
		return
	}

	if got := productionProcessLaunch().waitDelay; got != 5*time.Second {
		t.Fatalf("productionProcessLaunch().waitDelay = %s, want 5s", got)
	}

	var capturedCmd *exec.Cmd
	cleanupStarted := make(chan struct{})
	allowCleanup := make(chan struct{})
	spec := processLaunchSpec{
		checkBinary: false,
		isolateUID:  false,
		command: func(ctx context.Context, workspace string, port int) *exec.Cmd {
			args := append(
				[]string{"-test.run=^TestStartProcessOnPortSignalsExitedBeforeCleanupAndSetsWaitDelay$", "--"},
				proxyArgumentsForPort(workspace, port)...,
			)
			capturedCmd = exec.CommandContext(ctx, "/proc/self/exe", args...)
			return capturedCmd
		},
		environment: func(context.Context) ([]string, func(), error) {
			return []string{"TR_TEST_PRIVATEMODE_CHILD=1"}, func() {
				close(cleanupStarted)
				<-allowCleanup
			}, nil
		},
		readyTick: 10 * time.Millisecond,
	}

	_, exited, done, stop, err := startProcessOnPortWith(t.Context(), []byte(`{"synthetic":"exit-signal"}`), primaryProxyPort, spec)
	if err != nil {
		t.Fatalf("startProcessOnPortWith: %v", err)
	}
	if capturedCmd == nil || capturedCmd.WaitDelay != 5*time.Second {
		t.Fatalf("cmd.WaitDelay = %v, want 5s", capturedCmd)
	}

	stop()
	<-exited
	<-cleanupStarted
	select {
	case <-done:
		t.Fatal("done closed before cleanup completed")
	default:
	}

	close(allowCleanup)
	<-done
}
