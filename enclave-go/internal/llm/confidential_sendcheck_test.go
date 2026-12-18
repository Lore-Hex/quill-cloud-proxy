//go:build llm_multi

package llm

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// Observe the actual mutex wait before ending the permission. A signal
// from GotConn alone could end it before either check begins.
func waitForProofCache(t *testing.T, id string) {
	t.Helper()
	buf := make([]byte, 1<<20)
	end := time.Now().Add(5 * time.Second)
	for time.Now().Before(end) {
		n := runtime.Stack(buf, true)
		for _, stack := range strings.Split(string(buf[:n]), "\n\n") {
			if strings.HasPrefix(stack, "goroutine "+id+" ") &&
				strings.Contains(stack, "Cache).valid(") && strings.Contains(stack, "(*Mutex).") {
				return
			}
		}
		runtime.Gosched()
	}
	t.Fatal("send did not wait for the proof cache")
}

func TestConfAISendPermissionDuringCacheWait(t *testing.T) {
	for _, ends := range []bool{false, true} {
		t.Run(fmt.Sprintf("permission ends=%t", ends), func(t *testing.T) {
			var sends atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				sends.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			p := confAITestProof()
			p.Leaf = fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw))
			cache := &confAICache{last: p}
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			tr := &confAITransport{
				cache: cache,
				roots: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "example.com"},
				dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
				},
			}
			var ended atomic.Bool
			refused := errors.New("permission ended")
			ctx := sendcheck.With(t.Context(), func() error {
				if ended.Load() {
					return refused
				}
				return nil
			})
			holding := make(chan string)
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
				cache.mu.Lock()
				holding <- currentGoroutineID()
			}})
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, confAIBase+"/chat/completions", nil)
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				res, err := tr.RoundTrip(req)
				if res != nil {
					_ = res.Body.Close()
				}
				result <- err
			}()
			select {
			case id := <-holding:
				func() {
					defer cache.mu.Unlock()
					waitForProofCache(t, id)
					ended.Store(ends)
				}()
			case err := <-result:
				t.Fatalf("transport returned before GotConn: %v", err)
			}
			err = <-result
			if ends {
				if !errors.Is(err, refused) || sends.Load() != 0 {
					t.Fatalf("permission ended: sends=%d err=%v", sends.Load(), err)
				}
			} else if err != nil || sends.Load() != 1 {
				t.Fatalf("permission lasted: sends=%d err=%v", sends.Load(), err)
			}
		})
	}
}
