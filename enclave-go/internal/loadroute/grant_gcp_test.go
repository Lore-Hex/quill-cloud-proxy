//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadroute

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
)

func TestGrantReader(t *testing.T) {
	if s, err := newStubReading("example", nil, nil, nil, nil); s != nil || err != loadrun.ErrDenied {
		t.Fatal("missing reader accepted")
	}
	for _, name := range []string{
		"error", "commitment", "absent", "length", "item", "order", "shape", "boot", "sequence", "end",
		"storage-before", "storage-after", "stop", "cancel", "missing-context",
	} {
		t.Run(name, func(t *testing.T) {
			w := exampleStubWork(t, "pool")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var reads int
			read := func(item loadrun.Item) (loadAssignment, error) {
				reads++
				if item != w.item {
					t.Fatal("read another item")
				}
				r, _ := exampleAssignment(item)
				switch name {
				case "error":
					return r, errors.New("reader unavailable")
				case "commitment":
					r.commitment = fixturePin(fixture("unit.invalid", loadProvider))
				case "absent":
					r.commitment = ""
				case "length":
					r.commitment += "x"
				case "item":
					r.item.Index--
				case "order":
					r.item.OrderID = ""
				case "shape":
					r.item.Batch.Shape.MaxTokens++
				case "boot":
					r.permission.BootID = strings.Repeat("1", 32)
				case "sequence":
					r.permission.Sequence++
				case "end":
					r.end--
				case "stop":
					w.boot.Stop()
				case "cancel":
					cancel()
				}
				return r, nil
			}
			s, err := newStubReading("example", read, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer s.closeIdle()
			ctx = sendcheck.With(ctx, func() error {
				if name == "storage-before" || name == "storage-after" && reads > 0 {
					return errors.New("storage refused")
				}
				return nil
			})
			want := 1
			if name == "storage-before" {
				want = 0
			}
			if name == "missing-context" {
				want = 0
				ctx = nil
			}
			g, err := s.acquire(ctx, w.binding, w.item)
			if g.check != nil || err != loadrun.ErrDenied || reads != want {
				t.Fatal("assignment accepted, consulted prematurely or exposed a cause")
			}
		})
	}
}

func TestGrantBound(t *testing.T) {
	blocked := stubResolve(func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("unexpected resolution")
	})
	s, err := newLoadStubWith("example", blocked, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.closeIdle()
	w := exampleStubWork(t, "managed")
	record, _ := exampleAssignment(w.item)
	if fmt.Sprintf("%#v", record) != "stand-in assignment" {
		t.Fatal("assignment fields exposed")
	}
	grant, err := w.acquire(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"other-adapter", "other-item", "other-binding", "missing", "lost-storage", "canceled"} {
		t.Run(name, func(t *testing.T) {
			target, item, binding, g := s, w.item, w.binding, grant
			body, custom := w.normalized, "trload-s1-1"
			switch name {
			case "other-adapter":
				other, err := newLoadStubWith("example", blocked, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer other.closeIdle()
				target = other
			case "other-item":
				item.Index--
				body = strings.Replace(body, "item=1 ", "item=0 ", 1)
				custom = "trload-s1-0"
			case "other-binding":
				p := record.permission
				boot, err := loadrun.NewBoot(p.BootID, loadrun.Source{
					Lookup: func(string, string) (loadrun.Admission, error) {
						return loadrun.Admission{TestWorkspace: true, Batch: item.Batch}, nil
					},
					Permission: func(string) (loadrun.Permission, error) { return p, nil },
				})
				if err != nil {
					t.Fatal(err)
				}
				binding, err = boot.Bind(item.Batch)
				if err != nil {
					t.Fatal(err)
				}
			case "missing":
				g = loadGrant{}
			case "lost-storage", "canceled":
				var expired atomic.Bool
				base, cancel := context.WithCancel(t.Context())
				defer cancel()
				scope := sendcheck.With(base, func() error {
					if expired.Load() {
						return loadrun.ErrDenied
					}
					return nil
				})
				var err error
				g, err = target.acquire(scope, binding, item)
				if err != nil {
					t.Fatal(err)
				}
				if name == "lost-storage" {
					expired.Store(true)
				} else {
					cancel()
				}
			}
			if _, err := binding.Wire(item, custom, []byte(body)); err != nil {
				t.Fatal("independent body check failed")
			}
			ctx, watch := upstreamtrace.WithConnectionWatch(t.Context())
			r, err := target.post(ctx, loadProvider, g, binding, item, custom, []byte(body))
			want := loadrun.ErrDenied
			if name == "canceled" {
				want = context.Canceled
			}
			if r != nil || !errors.Is(err, want) || watch.Asked() {
				t.Fatal("foreign or absent grant reached transport")
			}
		})
	}
}

func TestGrantRenewal(t *testing.T) {
	for _, tc := range []struct {
		kind, stage string
		reuse       bool
	}{
		{"managed", "retry", false}, {"pool", "new", false}, {"managed", "reused", true}, {"pool", "queued", true},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := exampleStubWork(t, tc.kind)
				r, _ := exampleAssignment(w.item)
				r.end = time.Now().Unix() + 1
				if tc.stage == "queued" {
					r.leaseUntil = r.end
				} else {
					r.permission.ValidUntil = r.end
				}
				current := r.permission
				boot, err := loadrun.NewBoot(current.BootID, loadrun.Source{
					Lookup: func(string, string) (loadrun.Admission, error) {
						return loadrun.Admission{TestWorkspace: true, Batch: w.item.Batch}, nil
					},
					Permission: func(string) (loadrun.Permission, error) { return current, nil },
				})
				if err != nil {
					t.Fatal(err)
				}
				b, err := boot.Bind(w.item.Batch)
				if err != nil {
					t.Fatal(err)
				}
				var reads atomic.Int32
				p := newPipeReading(t, loadHost, true, stubSuccess, func(loadrun.Item) (loadAssignment, error) {
					reads.Add(1)
					return r, nil
				})
				g, err := p.adapter.acquire(t.Context(), b, w.item)
				if err != nil {
					t.Fatal(err)
				}
				current.Sequence++
				current.ValidUntil = current.Run.WorkDeadline
				if err := boot.Renew(); err != nil {
					t.Fatal(err)
				}
				// A later cache value cannot change a queued or retried grant.
				r.permission = current
				r.leaseUntil, r.end = current.ValidUntil, current.ValidUntil
				send := func(ctx context.Context) (*loadReply, error) {
					return p.adapter.post(ctx, loadProvider, g, b, w.item, "trload-s1-1", []byte(w.normalized))
				}
				var want int32
				if tc.reuse || tc.stage == "retry" {
					reply, err := send(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					if _, err := io.Copy(io.Discard, reply); err != nil {
						t.Fatal(err)
					}
					if err := reply.Close(); err != nil {
						t.Fatal(err)
					}
					want++
				}
				var reached atomic.Bool
				expire := func() { time.Sleep(time.Second); reached.Store(true) }
				trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
					if tc.stage == "retry" || tc.reuse != info.Reused {
						t.Error("unexpected connection")
					}
					if tc.stage != "queued" {
						expire()
					}
				}}
				if tc.stage == "retry" {
					expire()
				}
				if tc.stage == "queued" {
					trace.WroteHeaders = expire
				}
				reply, err := send(httptrace.WithClientTrace(t.Context(), trace))
				if reply != nil {
					_ = reply.Close()
				}
				p.close()
				if !reached.Load() || b.Check(w.item) != nil || reply != nil || !errors.Is(err, loadrun.ErrDenied) || p.starts.Load() != want || reads.Load() != 1 {
					t.Fatal("fixed end lost under renewed permission")
				}
			})
		})
	}
}

func TestGrantLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := exampleStubWork(t, "pool")
		s, err := newStubReading("example", func(item loadrun.Item) (loadAssignment, error) {
			r, _ := exampleAssignment(item)
			r.end = time.Now().Unix() + 1
			r.leaseUntil = r.end
			time.Sleep(time.Second)
			return r, nil
		}, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s.closeIdle()
		g, err := w.acquire(s)
		if g.check != nil || err != loadrun.ErrDenied || w.binding.Check(w.item) != nil {
			t.Fatal("late acquisition admitted or live boot closed")
		}
	})
}

type grantOutput struct {
	net.Conn
	wire bytes.Buffer
}

func (c *grantOutput) Write(p []byte) (int, error) { return c.wire.Write(p) }

func TestGrantWriteCancellation(t *testing.T) {
	for _, name := range []string{"attempt", "bounded"} {
		t.Run(name, func(t *testing.T) {
			// Keep the timeout child live when the attempt is canceled
			// to model forwarding that has not yet completed.
			attempt, stop := context.WithCancel(t.Context())
			defer stop()
			bounded, expire := context.WithCancel(t.Context())
			defer expire()
			s, err := newLoadStubWith("example", nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer s.closeIdle()
			w := exampleStubWork(t, "pool")
			var writing, consulted bool
			lifetime := sendcheck.With(t.Context(), func() error {
				if writing {
					consulted = true
					if name == "attempt" {
						stop()
					} else {
						expire()
					}
				}
				return nil
			})
			grant, err := s.acquire(lifetime, w.binding, w.item)
			if err != nil {
				t.Fatal(err)
			}
			check := loadSendCheck(attempt, bounded, s, grant, w.binding, w.item)
			ctx := sendcheck.With(bounded, check)
			out := new(grantOutput)
			socket := &loadSocket{Conn: out}
			socket.active.Store(&ctx)
			writing = true
			n, err := socket.Write([]byte{1})
			if !consulted || (attempt.Err() != nil) != (name == "attempt") || (bounded.Err() != nil) != (name == "bounded") {
				t.Fatal("expected one cancellation during the retained check")
			}
			if n != 0 || out.wire.Len() != 0 || err != context.Canceled {
				t.Fatal("write after cancellation during grant check")
			}
		})
	}
}
