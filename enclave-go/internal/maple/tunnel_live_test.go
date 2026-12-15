package maple

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

// Opt in with the locally built, locked trustedrouter-maple-pilot binary.
// Replace only the parent socket pair with TCP. The real SDK has to use both
// CONNECT destinations and verify the live front with no usable static pin.
func TestMapleSignedHistoryViaTunnel(t *testing.T) {
	pilot := os.Getenv("TR_TEST_MAPLE_PILOT")
	if pilot == "" {
		t.Skip("requires a local Maple pilot and public provider connectivity")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	var front, history atomic.Int32
	proxy := httptest.NewServer(tunnelHandler(ctx, func(port uint32) (net.Conn, error) {
		var d net.Dialer
		switch port {
		case 8136:
			front.Add(1)
			return d.DialContext(ctx, "tcp", "enclave.trymaple.ai:443")
		case 8146:
			history.Add(1)
			return d.DialContext(ctx, "tcp", "raw.githubusercontent.com:443")
		}
		return nil, net.ErrClosed
	}))
	defer proxy.Close()
	cmd := exec.CommandContext(ctx, pilot, "attest-history")
	cmd.Env = []string{"HTTPS_PROXY=" + proxy.URL}
	output, err := cmd.Output()
	var result struct {
		Check string
		OK    bool
	}
	if err != nil || json.Unmarshal(output, &result) != nil || !result.OK || result.Check != "attest-history" ||
		front.Load() == 0 || history.Load() == 0 {
		t.Fatalf("history handshake: %v; front=%d history=%d", err, front.Load(), history.Load())
	}
}
