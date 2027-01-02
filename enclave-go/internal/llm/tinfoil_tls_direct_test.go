//go:build !cloud_aws

package llm

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"
)

// The direct dialer has ten seconds for the connection and its handshake together.
func TestTheDirectDialHasOneLimitForBothSteps(t *testing.T) {
	after := func(wait time.Duration, raw net.Conn) func(context.Context, string, string) (net.Conn, error) {
		return func(context.Context, string, string) (net.Conn, error) { time.Sleep(wait); return raw, nil }
	}
	t.Run("silent", onTestClock(func(t *testing.T) {
		raw, stop := silentPeer()
		defer stop()
		began := time.Now()
		conn, err := dialTinfoilTLSWith(context.Background(), "tcp", tinfoilEnclaveHost+":443", &tls.Config{ServerName: tinfoilEnclaveHost, MinVersion: tls.VersionTLS13}, after(6*time.Second, raw))
		if conn != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(began) != 10*time.Second || !isClosed(raw) {
			t.Errorf("conn=%v err=%v after %v, closed=%t", conn, err, time.Since(began), isClosed(raw))
		}
	}))
	t.Run("slow", onTestClock(func(t *testing.T) {
		raw, trusting, stop := slowPeer(t, 9*time.Second)
		defer stop()
		conn, err := dialTinfoilTLSWith(context.Background(), "tcp", tinfoilEnclaveHost+":443", trusting, after(6*time.Second, raw))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if _, err := conn.Write([]byte("a")); err != nil {
			t.Errorf("the connection ended with its dial: %v", err)
		}
	}))
}
