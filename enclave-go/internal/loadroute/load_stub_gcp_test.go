//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadroute

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/textproto"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamcert"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
)

// A disposable subdomain of a suffix already denied to configurable
// endpoints. All successful requests use a private in-memory peer.
const loadHost = "example.invalid.allyrouter.com"
const loadProvider = "test-one"

func exampleInventory() loadInventory {
	return loadInventory{[]string{"other.example", "*.unit.invalid"}, []string{"another", "other"}}
}

func exampleAssignment(item loadrun.Item) (loadAssignment, error) {
	end := item.Batch.Run.WorkDeadline
	p := loadrun.Permission{Run: item.Batch.Run, BootID: strings.Repeat("3", 32), Sequence: 1, ValidUntil: end}
	return loadAssignment{item, p, fixturePin(fixture(loadHost, loadProvider)), end, end}, nil
}

func newLoadStubWith(value string, resolver llm.IPResolver, dial loadDial, roots *x509.CertPool) (*loadStub, error) {
	return newStubReading(value, exampleAssignment, resolver, dial, roots)
}

func newStubReading(value string, read loadGrantReader, resolver llm.IPResolver, dial loadDial, roots *x509.CertPool) (*loadStub, error) {
	var adapter *loadStub
	opening := fixture(loadHost, loadProvider)
	err := verify(opening, fixturePin(opening), loadConsumer(&adapter, value, exampleInventory(), read, resolver, dial, roots))
	if err != nil || adapter == nil {
		return nil, loadrun.ErrDenied
	}
	return adapter, nil
}

type stubWork struct {
	boot             loadrun.Boot
	binding          loadrun.Binding
	item             loadrun.Item
	normalized, wire string
	acquire          func(*loadStub) (loadGrant, error)
}

func exampleStubWork(t *testing.T, kind string) stubWork {
	t.Helper()
	run := loadrun.Run{WorkspaceID: "sample", OwnerHash: strings.Repeat("1", 64), Name: "demo", Generation: 1, WorkDeadline: time.Now().Add(time.Hour).Unix()}
	shape := loadrun.Shape{Phase: "example", Job: "s1", TextBytes: 96, MaxTokens: 17}
	batch := loadrun.Batch{Run: run, Kind: kind, Quantity: 2, Shape: shape, BatchID: "batch_" + strings.Repeat("2", 32)}
	model, order := loadrun.HiddenModel, ""
	if kind == "pool" {
		model = loadrun.PoolGrade
		order = "pool_" + strings.Repeat("2", 32)
		batch.BatchID = "batch_" + order
		batch.Shape.FinishSeconds = 180
		batch.Shape.MaxPrice = "2%"
	}
	boot, err := loadrun.NewBoot(strings.Repeat("3", 32), loadrun.Source{
		Lookup: func(string, string) (loadrun.Admission, error) {
			return loadrun.Admission{TestWorkspace: true, Batch: batch}, nil
		},
		Permission: func(id string) (loadrun.Permission, error) {
			return loadrun.Permission{Run: run, BootID: id, Sequence: 1, ValidUntil: run.WorkDeadline}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := boot.Bind(batch)
	if err != nil {
		t.Fatal(err)
	}
	marker := "trload/1 run=demo phase=example kind=" + kind + " job=s1 item=1 pad="
	prefix := `{"max_tokens":17,"messages":[{"role":"user","content":"` + marker + strings.Repeat("x", shape.TextBytes-len(marker)) + `"}],"model":"`
	item := loadrun.Item{Batch: batch, OrderID: order, Index: 1}
	// Retain the original fixture independently of any later edit to
	// the attempted send so the existing transport refusals still run.
	acquire := func(s *loadStub) (loadGrant, error) { return s.acquire(t.Context(), binding, item) }
	return stubWork{boot, binding, item, prefix + model + `"}`, prefix + `trustedrouter/stand-in-chat","stream":true}`, acquire}
}

func (w stubWork) send(ctx context.Context, s *loadStub) (*loadReply, error) {
	grant, err := w.acquire(s)
	if err != nil {
		return nil, err
	}
	return s.post(ctx, loadProvider, grant, w.binding, w.item, "trload-s1-1", []byte(w.normalized))
}

type stubResolve func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (r stubResolve) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return r(ctx, network, host)
}

func TestLoadStubScope(t *testing.T) {
	for _, value := range []string{"", "x ", " x", "x\ny", "x\ty", "x\x00", "\x7f", "é", strings.Repeat("x", 8193)} {
		if s, err := newLoadStubWith(value, nil, nil, nil); s != nil || !errors.Is(err, loadrun.ErrDenied) {
			t.Fatal("invalid provider material accepted")
		}
	}
	const example = "synthetic-value"
	s, err := newLoadStubWith(example, nil, nil, nil)
	if err != nil || strings.Contains(fmt.Sprintf("%v %#v", s, s), example) {
		t.Fatal("valid value refused or exposed")
	}
	s.closeIdle()
	var looked atomic.Bool
	resolve := stubResolve(func(context.Context, string, string) ([]netip.Addr, error) {
		looked.Store(true)
		return nil, errors.New("unexpected resolution")
	})
	s, err = newLoadStubWith(example, resolve, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.closeIdle()
	w := exampleStubWork(t, "pool")
	ctx, watch := upstreamtrace.WithConnectionWatch(t.Context())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaderField: func(string, []string) {}})
	refused := errors.New("storage unavailable")
	for _, tc := range []struct {
		name   string
		change func(*stubWork)
		ctx    context.Context
		want   error
	}{
		{"unbound", func(w *stubWork) { w.binding = loadrun.Binding{} }, ctx, loadrun.ErrDenied},
		{"different order", func(w *stubWork) { w.item.OrderID = "" }, ctx, loadrun.ErrDenied},
		{"different generation", func(w *stubWork) { w.item.Batch.Run.Generation++ }, ctx, loadrun.ErrDenied},
		{"other item", func(w *stubWork) { w.item.Index = 0 }, ctx, loadrun.ErrDenied},
		{"changed text", func(w *stubWork) { w.normalized = strings.Replace(w.normalized, "pad=x", "pad=y", 1) }, ctx, loadrun.ErrDenied},
		{"prewritten model", func(w *stubWork) {
			w.normalized = strings.Replace(w.normalized, loadrun.PoolGrade, loadrun.HiddenModel, 1)
		}, ctx, loadrun.ErrDenied},
		{"extra fields", func(w *stubWork) { w.normalized = strings.TrimSuffix(w.normalized, "}") + `,"stream":true}` }, ctx, loadrun.ErrDenied},
		{"missing context", nil, nil, loadrun.ErrDenied},
		{"canceled", nil, canceled, context.Canceled},
		{"storage", nil, sendcheck.With(ctx, func() error { return refused }), refused},
		{"header trace", nil, traced, loadrun.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := w
			if tc.change != nil {
				tc.change(&copy)
			}
			if r, err := copy.send(tc.ctx, s); r != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	grant, err := w.acquire(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range []string{"", "other", strings.ToUpper(loadProvider), loadProvider + " "} {
		if r, err := s.post(ctx, provider, grant, w.binding, w.item, "trload-s1-1", []byte(w.normalized)); r != nil || !errors.Is(err, loadrun.ErrDenied) {
			t.Fatal("provider mismatch admitted")
		}
	}
	for _, empty := range []*loadStub{nil, {}} {
		if r, err := empty.post(ctx, loadProvider, grant, w.binding, w.item, "trload-s1-1", []byte(w.normalized)); r != nil || !errors.Is(err, loadrun.ErrDenied) {
			t.Fatal("unavailable adapter accepted a grant")
		}
		if r, err := w.send(ctx, empty); r != nil || !errors.Is(err, loadrun.ErrDenied) {
			t.Fatal("unavailable adapter admitted")
		}
	}
	if r, err := s.post(ctx, loadProvider, grant, w.binding, w.item, "other", []byte(w.normalized)); r != nil || !errors.Is(err, loadrun.ErrDenied) {
		t.Fatal("custom ID mismatch admitted")
	}
	w.boot.Stop()
	if r, err := s.post(ctx, loadProvider, grant, w.binding, w.item, "trload-s1-1", []byte(w.normalized)); r != nil || !errors.Is(err, loadrun.ErrDenied) {
		t.Fatal("preexisting grant sent after stop")
	}
	if r, err := w.send(ctx, s); r != nil || !errors.Is(err, loadrun.ErrDenied) {
		t.Fatal("stopped work admitted")
	}
	if watch.Asked() || looked.Load() {
		t.Fatal("local refusal attempted network")
	}
}

const stubIPv4 = "192.0.0.9"
const stubIPv6 = "2001:1::1"

func TestLoadStubDial(t *testing.T) {
	target := loadHost + ":443"
	for _, tc := range []struct{ network, addr string }{
		{"udp", target}, {"tcp", loadHost}, {"tcp", loadHost + ":80"}, {"tcp", loadHost + ":0443"},
		{"tcp", "other.example:443"}, {"tcp", strings.ToUpper(target)}, {"tcp", loadHost + ".:443"}, {"tcp", "api.openai.com:443"},
	} {
		resolver := stubResolve(func(context.Context, string, string) ([]netip.Addr, error) {
			t.Fatal("resolved wrong authority")
			return nil, nil
		})
		if _, err := dialLoadStub(t.Context(), tc.network, tc.addr, loadHost, resolver, nil); !llm.IsProviderEgressDenied(err) {
			t.Fatal("destination admitted")
		}
	}
	for _, invalid := range []string{"127.0.0.1", "::ffff:10.0.0.1", "169.254.169.254", "2001:db8::1", "::1", stubIPv6 + "%zone", ""} {
		var ip netip.Addr
		if invalid != "" {
			ip = netip.MustParseAddr(invalid)
		}
		resolver := stubResolve(func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(stubIPv4), ip}, nil
		})
		if _, err := dialLoadStub(t.Context(), "tcp", target, loadHost, resolver, func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("dialed mixed answers")
			return nil, nil
		}); !llm.IsProviderEgressDenied(err) {
			t.Fatal("non-public answer admitted")
		}
	}
	for _, lookupErr := range []error{nil, errors.New("unavailable")} {
		resolver := stubResolve(func(context.Context, string, string) ([]netip.Addr, error) {
			if lookupErr != nil {
				return []netip.Addr{netip.MustParseAddr(stubIPv4)}, lookupErr
			}
			return nil, nil
		})
		if _, err := dialLoadStub(t.Context(), "tcp", target, loadHost, resolver, func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("dialed without valid DNS")
			return nil, nil
		}); err == nil {
			t.Fatal("missing DNS admitted")
		}
	}
	for _, end := range []string{"before", "resolved", "first", "connected", "never"} {
		t.Run(end, func(t *testing.T) {
			w := exampleStubWork(t, "managed")
			if end == "before" {
				w.boot.Stop()
			}
			lookups := 0
			resolver := stubResolve(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				lookups++
				if _, ok := ctx.Deadline(); !ok || network != "ip" || host != loadHost {
					t.Fatal("unbounded or unexpected DNS")
				}
				if end == "resolved" {
					w.boot.Stop()
				}
				return []netip.Addr{netip.MustParseAddr("::ffff:" + stubIPv4), netip.MustParseAddr(stubIPv6)}, nil
			})
			var attempts []string
			client, server := net.Pipe()
			defer server.Close()
			defer client.Close()
			conn, err := dialLoadStub(w.binding.ForSend(t.Context(), w.item), "tcp", target, loadHost, resolver, func(ctx context.Context, network, addr string) (net.Conn, error) {
				if _, ok := ctx.Deadline(); !ok || network != "tcp" {
					t.Fatal("unbounded or wrong dial")
				}
				attempts = append(attempts, addr)
				if len(attempts) == 1 {
					if end == "first" {
						w.boot.Stop()
					}
					return nil, errors.New("first unavailable")
				}
				if end == "connected" {
					w.boot.Stop()
				}
				return client, nil
			})
			if end == "never" {
				if conn != client || err != nil {
					t.Fatalf("fallback failed: %v", err)
				}
			} else if conn != nil || !errors.Is(err, loadrun.ErrDenied) {
				t.Fatal("revoked dial succeeded")
			}
			want := map[string]int{"before": 0, "resolved": 0, "first": 1, "connected": 2, "never": 2}[end]
			if (end == "before" && lookups != 0) || (end != "before" && lookups != 1) || len(attempts) != want ||
				!reflect.DeepEqual(append([]string{}, attempts...), []string{stubIPv4 + ":443", "[" + stubIPv6 + "]:443"}[:want]) {
				t.Fatalf("unexpected lookup or pinned attempts %v", attempts)
			}
		})
	}
}

// The peer is an in-memory pipe with a disposable certificate and no
// listening socket. Count even a single byte of application data.
type stubPipe struct {
	adapter             *loadStub
	cert                string
	connections, starts atomic.Int32
	last                atomic.Pointer[string]
	wg                  sync.WaitGroup
}

func newStubPipe(t *testing.T, host string, trusted bool, reply string) *stubPipe {
	t.Helper()
	return newPipeReading(t, host, trusted, reply, exampleAssignment)
}

func newPipeReading(t *testing.T, host string, trusted bool, reply string, read loadGrantReader) *stubPipe {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if trusted {
		roots.AddCert(cert)
	}
	sum := sha256.Sum256(der)
	p := &stubPipe{cert: base64.RawURLEncoding.EncodeToString(sum[:])}
	config := &tls.Config{
		MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
	}
	resolver := stubResolve(func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip" || host != loadHost {
			t.Error("unexpected DNS request")
		}
		return []netip.Addr{netip.MustParseAddr(stubIPv4)}, nil
	})
	managed, pool := exampleStubWork(t, "managed"), exampleStubWork(t, "pool")
	p.adapter, err = newStubReading("example", read, resolver, func(_ context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != stubIPv4+":443" {
			t.Error("unexpected dial")
		}
		client, peer := net.Pipe()
		p.connections.Add(1)
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer peer.Close()
			_ = peer.SetDeadline(time.Now().Add(2 * time.Minute))
			server := tls.Server(peer, config)
			if err := server.Handshake(); err != nil {
				return
			}
			state := server.ConnectionState()
			if state.ServerName != loadHost || state.NegotiatedProtocol != "http/1.1" {
				t.Error("unexpected TLS state")
			}
			br := bufio.NewReader(server)
			for {
				if _, err := br.Peek(1); err != nil {
					return
				}
				p.starts.Add(1)
				req, err := http.ReadRequest(br)
				if err != nil {
					t.Error("partial request")
					return
				}
				raw, err := io.ReadAll(req.Body)
				_ = req.Body.Close()
				if err != nil || req.Method != "POST" || req.RequestURI != "/v1/chat/completions" || req.Host != loadHost || req.Proto != "HTTP/1.1" ||
					req.ContentLength != int64(len(raw)) || len(req.TransferEncoding) != 0 || len(req.Trailer) != 0 {
					t.Error("unexpected request framing")
				}
				headers := http.Header{"Authorization": {"Bearer example"}, "Content-Type": {"application/json"}, "Accept": {"text/event-stream"}, "Content-Length": {fmt.Sprint(len(raw))}}
				if !reflect.DeepEqual(req.Header, headers) {
					t.Error("unexpected request headers")
				}
				text := string(raw)
				p.last.Store(&text)
				if text != managed.wire && text != pool.wire {
					t.Error("unexpected synthetic item")
				}
				if reply == "" {
					return
				}
				if _, err := io.WriteString(server, reply); err != nil {
					return
				}
			}
		}()
		return client, nil
	}, roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.close)
	return p
}

func (p *stubPipe) close() {
	p.adapter.closeIdle()
	p.wg.Wait()
}

const stubSuccess = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 14\r\n\r\ndata: [DONE]\n\n"

func (p *stubPipe) success(t *testing.T, w stubWork) {
	t.Helper()
	ctx, watch := upstreamtrace.WithConnectionWatch(upstreamcert.WithCarrier(t.Context()))
	r, err := w.send(ctx, p.adapter)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if last := p.last.Load(); last == nil || *last != w.wire {
		t.Fatal("different synthetic body")
	}
	if r.status != 200 || r.contentType != "text/event-stream" || !watch.Asked() {
		t.Fatal("missing status, stream or connection evidence")
	}
	if cert, ok := upstreamcert.FromContext(ctx); !ok || cert != p.cert {
		t.Fatal("wrong serving certificate")
	}
	body, err := io.ReadAll(r)
	if err != nil || string(body) != "data: [DONE]\n\n" {
		t.Fatal("stream changed")
	}
}

func TestLoadStubWire(t *testing.T) {
	p := newStubPipe(t, loadHost, true, stubSuccess)
	p.success(t, exampleStubWork(t, "managed"))
	p.success(t, exampleStubWork(t, "pool"))
	p.close()
	if p.connections.Load() != 1 || p.starts.Load() != 2 {
		t.Fatal("checked pool failed to reuse")
	}
}

func TestLoadStubConnectionCheck(t *testing.T) {
	for _, reuse := range []bool{false, true} {
		for _, loss := range []string{"permission", "storage", "canceled"} {
			t.Run(fmt.Sprintf("reuse-%t/%s", reuse, loss), func(t *testing.T) {
				p := newStubPipe(t, loadHost, true, stubSuccess)
				want := int32(0)
				if reuse {
					p.success(t, exampleStubWork(t, "managed"))
					want++
				}
				w := exampleStubWork(t, "pool")
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var atConn atomic.Bool
				refused := errors.New("storage unavailable")
				ctx = sendcheck.With(ctx, func() error {
					if atConn.Load() && loss == "storage" {
						return refused
					}
					return nil
				})
				ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
					if info.Reused != reuse {
						t.Error("wrong connection state")
					}
					atConn.Store(true)
					if loss == "permission" {
						w.boot.Stop()
					}
					if loss == "canceled" {
						cancel()
					}
				}})
				response, err := w.send(ctx, p.adapter)
				if response != nil {
					_ = response.Close()
				}
				expected := map[string]error{"permission": loadrun.ErrDenied, "storage": refused, "canceled": context.Canceled}[loss]
				p.close()
				if !atConn.Load() || response != nil || !errors.Is(err, expected) || p.starts.Load() != want {
					t.Fatalf("send after loss: err=%v, starts=%d", err, p.starts.Load())
				}
			})
		}
	}
}

func TestLoadStubTLS(t *testing.T) {
	for _, tc := range []struct {
		name, host string
		trusted    bool
	}{
		{"untrusted", loadHost, false}, {"different name", "other.example", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newStubPipe(t, tc.host, tc.trusted, stubSuccess)
			ctx := upstreamcert.WithCarrier(t.Context())
			r, err := exampleStubWork(t, "managed").send(ctx, p.adapter)
			if r != nil {
				_ = r.Close()
			}
			p.close()
			_, attributed := upstreamcert.FromContext(ctx)
			var verify *tls.CertificateVerificationError
			if r != nil || !errors.As(err, &verify) || attributed || p.starts.Load() != 0 {
				t.Fatal("certificate failure not enforced")
			}
		})
	}
}

func TestLoadStubResponses(t *testing.T) {
	const scheduledLimitBody = `{"error":{"message":"scheduled stand-in error","type":"invalid_request_error","code":"scheduled_error"}}`
	scheduledLimitReply := fmt.Sprintf(
		"HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: keep-alive\r\nRetry-After: 3\r\nX-Stub-Extra: ignored\r\n\r\n%s",
		len(scheduledLimitBody), scheduledLimitBody,
	)
	for _, tc := range []struct {
		name, reply        string
		want               int
		wantType, wantBody string
	}{
		{"redirect", "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://other.example/\r\nContent-Length: 0\r\n\r\n", 0, "", ""},
		{"upgrade", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: example\r\n\r\n", 0, "", ""},
		{"unattributed", stubSuccess, 0, "", ""},
		{"limited", "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n", 429, "", ""},
		{"scheduled-limit", scheduledLimitReply, 429, "application/json", scheduledLimitBody},
		{"unavailable", "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n", 503, "", ""},
		{"lost", "", -1, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newStubPipe(t, loadHost, true, tc.reply)
				parent := upstreamcert.WithCarrier(t.Context())
				ctx := parent
				if tc.name == "unattributed" {
					ctx = httptrace.WithClientTrace(parent, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { upstreamcert.Reset(parent) }})
				}
				sent := time.Now()
				r, err := exampleStubWork(t, "managed").send(ctx, p.adapter)
				var body []byte
				var readErr error
				if r != nil {
					body, readErr = io.ReadAll(r)
					_ = r.Close()
				}
				if took := time.Since(sent); took != 0 { // not even for a Retry-After
					t.Errorf("the reply took %s, want it at once", took)
				}
				p.close()
				if p.starts.Load() != 1 || p.connections.Load() != 1 {
					t.Fatal("followed, retried or skipped")
				}
				if tc.want > 0 {
					if err != nil || r == nil || r.status != tc.want {
						t.Fatal("provider status lost")
					}
					if readErr != nil || r.contentType != tc.wantType || string(body) != tc.wantBody {
						t.Fatalf("reply metadata or body changed: read=%v type=%q body=%q", readErr, r.contentType, body)
					}
					if tc.name == "scheduled-limit" {
						var fields []string
						for i := range reflect.TypeOf(*r).NumField() {
							fields = append(fields, reflect.TypeOf(*r).Field(i).Name)
						}
						if !reflect.DeepEqual(fields, []string{"status", "contentType", "body", "cancel"}) {
							t.Fatalf("unexpected reply fields %v", fields)
						}
					}
				} else if r != nil || err == nil || tc.want == 0 && !errors.Is(err, loadrun.ErrDenied) {
					t.Fatal("invalid response accepted")
				}
			})
		})
	}
}

// Go has assigned the connection and buffered these small headers. A
// permission check in GotConn alone cannot cover this later transition.
func TestLoadStubQueued(t *testing.T) {
	for _, failure := range []string{"stop", "storage"} {
		t.Run(failure, func(t *testing.T) {
			p := newStubPipe(t, loadHost, true, stubSuccess)
			p.success(t, exampleStubWork(t, "managed"))
			w := exampleStubWork(t, "pool")
			var buffered atomic.Bool
			refused := errors.New("storage unavailable")
			want := loadrun.ErrDenied
			if failure == "storage" {
				want = refused
			}
			ctx := sendcheck.With(t.Context(), func() error {
				if failure == "storage" && buffered.Load() {
					return refused
				}
				return nil
			})
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() {
				buffered.Store(true)
				if failure == "stop" {
					w.boot.Stop()
				}
			}})
			r, err := w.send(ctx, p.adapter)
			if r != nil {
				_ = r.Close()
			}
			p.close()
			if !buffered.Load() || p.starts.Load() != 1 || !errors.Is(err, want) {
				t.Fatalf("starts=%d err=%v", p.starts.Load(), err)
			}
		})
	}
}

// A response can release a pooled connection at EOF before its caller
// closes the old body. That close must leave the new item's check intact.
func TestLoadStubSocketOwnership(t *testing.T) {
	sockets := &loadSockets{}
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	raw := &loadSocket{Conn: conn}
	sockets.byTLS.Store(conn, raw)
	bind := func(w stubWork) (context.Context, context.CancelFunc) {
		parent, cancel := context.WithCancel(t.Context())
		ctx, release := sockets.bind(w.binding.ForSend(parent, w.item), cancel)
		httptrace.ContextClientTrace(ctx).GotConn(httptrace.GotConnInfo{Conn: conn})
		return ctx, release
	}
	_, first := bind(exampleStubWork(t, "managed"))
	w := exampleStubWork(t, "pool")
	_, second := bind(w)
	first()
	if raw.active.Load() == nil {
		t.Fatal("late close removed the new check")
	}
	w.boot.Stop()
	_ = conn.SetWriteDeadline(time.Now())
	if n, err := raw.Write([]byte{1}); n != 0 || !errors.Is(err, loadrun.ErrDenied) {
		t.Fatal("write after stop")
	}
	second()
	if raw.active.Load() != nil {
		t.Fatal("idle socket retained the old check")
	}
	if n, err := raw.Write([]byte{1}); n != 0 || !errors.Is(err, loadrun.ErrDenied) {
		t.Fatal("write without binding")
	}
	sockets.byTLS.Delete(conn)
	ctx, end := bind(exampleStubWork(t, "managed"))
	defer end()
	if ctx.Err() == nil {
		t.Fatal("unregistered connection admitted")
	}
}

func TestLoadStubReplacedReceipt(t *testing.T) {
	first := newStubPipe(t, loadHost, true, stubSuccess)
	second := newStubPipe(t, loadHost, true, stubSuccess)
	common := upstreamcert.WithCarrier(t.Context())
	wrapped := httptrace.WithClientTrace(common, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) {
			upstreamcert.Reset(common)
			other, err := exampleStubWork(t, "pool").send(common, second.adapter)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, other)
			_ = other.Close()
		},
	})
	result, err := exampleStubWork(t, "managed").send(wrapped, first.adapter)
	if result != nil {
		_ = result.Close()
	}
	got, ok := upstreamcert.FromContext(common)
	if !ok || got != second.cert || got == first.cert {
		t.Fatal("second receipt missing")
	}
	if result != nil || !errors.Is(err, loadrun.ErrDenied) {
		t.Error("reset first attempt accepted using second attempt's certificate")
	}
}

func TestLoadStubMalformedReply(t *testing.T) {
	pipe := newStubPipe(t, loadHost, true, "example\r\n\r\n")
	context, redact := upstreamerror.WithCredentialRedaction(t.Context())
	result, err := exampleStubWork(t, "managed").send(context, pipe.adapter)
	if result != nil {
		_ = result.Close()
	}
	if err == nil {
		t.Fatal("reply accepted")
	}
	safe := redact(err)
	if safe != errLoadResponse || errors.Unwrap(safe) != nil || strings.Contains(safe.Error(), "example") {
		t.Error("untrusted status text containing the synthetic value survived standard redaction")
	}
}

type stubBrokenBody struct{ err error }

func (r stubBrokenBody) Read([]byte) (int, error) { return 0, r.err }
func (r stubBrokenBody) Close() error             { return r.err }

func TestLoadStubFailureClasses(t *testing.T) {
	raw := errors.New("example value")
	r := &loadReply{body: stubBrokenBody{raw}, cancel: func() {}}
	if _, err := r.Read(make([]byte, 32)); err != errLoadResponse {
		t.Fatal("raw stream read error")
	}
	if r.Close() != errLoadResponse {
		t.Fatal("raw stream close error")
	}
	var refusal loadRefusal
	for _, safe := range []error{loadrun.ErrDenied, errProviderEgress, context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF} {
		if err := refusal.failure(fmt.Errorf("example: %w", safe)); err != safe {
			t.Fatal("lost typed error or exposed wrapper")
		}
	}
	setup := &upstreamcert.SetupError{Phase: "tls", Err: &tls.CertificateVerificationError{Err: raw}}
	err := refusal.failure(setup)
	var cleaned *upstreamcert.SetupError
	var verify *tls.CertificateVerificationError
	if !errors.As(err, &cleaned) || cleaned.Phase != "tls" || !errors.As(err, &verify) || errors.Is(err, raw) || strings.Contains(err.Error(), "example") {
		t.Fatal("unsafe certificate error")
	}
	for _, phase := range []string{"dial", "tls"} {
		timeout := &upstreamcert.SetupError{Phase: phase, Err: fmt.Errorf("example: %w", context.DeadlineExceeded)}
		err := refusal.failure(timeout)
		if !errors.As(err, &cleaned) || cleaned.Phase != phase || cleaned.Err != context.DeadlineExceeded {
			t.Fatal("lost setup timeout class")
		}
	}
}

func TestLoadStubResponseMetadata(t *testing.T) {
	p := newStubPipe(t, loadHost, true, "HTTP/1.1 429 Limited\r\nContent-Type: example\r\nContent-Length: 0\r\n\r\n")
	r, err := exampleStubWork(t, "managed").send(t.Context(), p.adapter)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.contentType != "" || r.status != 429 {
		t.Fatal("unrecognized peer metadata retained")
	}
}

func TestLoadStubSource(t *testing.T) {
	opening := fixture(loadHost, loadProvider)
	if adapter, err := newLoadStub(opening, "example", exampleInventory(), exampleAssignment); adapter != nil || err != loadrun.ErrDenied {
		t.Fatal("source accepted a mismatched synthetic opening")
	}
	for _, tc := range []struct{ id, host, provider string }{
		{"name", "other." + loadHost, loadProvider},
		{"slug", loadHost, "another-test"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			var adapter *loadStub
			input := fixture(tc.host, tc.provider)
			err := verify(input, fixturePin(opening), loadConsumer(&adapter, "example", exampleInventory(), exampleAssignment, nil, nil, nil))
			if err != errUnavailable || adapter != nil {
				t.Fatal("changed identity reached transport")
			}
		})
	}
}

// A correct commitment alone cannot establish disjointness. Recompute
// one for each synthetic input so a mismatch cannot explain a refusal.
func TestLoadStubInventory(t *testing.T) {
	for _, tc := range []struct {
		id         string
		host, slug string
		edit       func(*loadInventory)
	}{
		{"missing-hosts", loadHost, loadProvider, func(i *loadInventory) { i.hosts = nil }},
		{"missing-providers", loadHost, loadProvider, func(i *loadInventory) { i.providers = nil }},
		{"exact", loadHost, loadProvider, func(i *loadInventory) { i.hosts = append(i.hosts, loadHost) }},
		{"suffix", loadHost, loadProvider, func(i *loadInventory) { i.hosts = append(i.hosts, "*."+strings.TrimPrefix(loadHost, "example.")) }},
		{"unknown-pattern", loadHost, loadProvider, func(i *loadInventory) { i.hosts = append(i.hosts, "*oops.invalid") }},
		{"catalog", loadHost, loadProvider, func(i *loadInventory) { i.providers = append(i.providers, loadProvider) }},
		{"alias", loadHost, loadProvider, func(i *loadInventory) { i.providers = append(i.providers, " TEST_ONE ") }},
		{"malformed", loadHost, loadProvider, func(i *loadInventory) { i.providers = append(i.providers, "/") }},
		{"configurable", "unit.example", loadProvider, nil},
		{"filter", loadHost, "chatgpt", nil},
		{"direct", loadHost, "xai", nil},
		{"registry", loadHost, "juice", nil},
	} {
		t.Run(tc.id, func(t *testing.T) {
			ordinary := exampleInventory()
			if tc.edit != nil {
				tc.edit(&ordinary)
			}
			input := fixture(tc.host, tc.slug)
			var adapter *loadStub
			if err := verify(input, fixturePin(input), loadConsumer(&adapter, "example", ordinary, exampleAssignment, nil, nil, nil)); err != nil {
				t.Fatal("inventory case failed before verified consumer")
			}
			if adapter != nil {
				t.Fatal("missing inventory or collision accepted")
			}
		})
	}
}

func TestLoadStubDiagnostics(t *testing.T) {
	pipe := newStubPipe(t, loadHost, true, stubSuccess)
	var exposure, got, wrote atomic.Bool
	parent, watch := upstreamtrace.WithConnectionWatch(upstreamcert.WithCarrier(t.Context()))
	parent, redact := upstreamerror.WithCredentialRedaction(parent)
	parent = httptrace.WithClientTrace(parent, &httptrace.ClientTrace{
		GetConn: func(string) { exposure.Store(true) },
		GotConn: func(info httptrace.GotConnInfo) {
			got.Store(true)
			if info.Conn != nil {
				exposure.Store(true)
			}
		},
		WroteHeaders:     func() { wrote.Store(true) },
		WroteRequest:     func(httptrace.WroteRequestInfo) { exposure.Store(true) },
		DNSStart:         func(httptrace.DNSStartInfo) { exposure.Store(true) },
		TLSHandshakeDone: func(tls.ConnectionState, error) { exposure.Store(true) },
		Got1xxResponse:   func(int, textproto.MIMEHeader) error { exposure.Store(true); return nil },
	})
	work := exampleStubWork(t, "pool")
	r, err := work.send(parent, pipe.adapter)
	if err != nil {
		t.Fatal("private send failed")
	}
	defer r.Close()
	if _, err = io.Copy(io.Discard, r); err != nil {
		t.Fatal("response read failed")
	}
	if exposure.Load() || !watch.Asked() || !got.Load() || !wrote.Load() {
		t.Fatal("private trace boundary lost")
	}
	if got, ok := upstreamcert.FromContext(parent); !ok || got != pipe.cert {
		t.Fatal("attribution lost")
	}
	if fmt.Sprintf("%#v", pipe.adapter) != "stand-in adapter" || fmt.Sprintf("%+v", r) != "stand-in reply" {
		t.Fatal("unexpected diagnostic output")
	}
	for _, value := range []any{pipe.adapter, r} {
		if data, err := json.Marshal(value); err != nil || string(data) != "{}" {
			t.Fatal("unexpected serialized data")
		}
	}
	// The parent must not retain the private bearer even for redaction.
	var detail *upstreamerror.Error
	if !errors.As(redact(&upstreamerror.Error{Status: 400, Body: "before example after"}), &detail) || detail.Body != "before example after" {
		t.Fatal("private value registered on parent")
	}
	if pipe.starts.Load() != 1 {
		t.Fatal("unexpected send count")
	}
}

func TestLoadStubRefusalPrivacy(t *testing.T) {
	p := newStubPipe(t, loadHost, true, stubSuccess)
	decision := errors.New("artificial refusal")
	parent := sendcheck.With(t.Context(), func() error { return fmt.Errorf("%s %s: %w", loadHost, loadProvider, decision) })
	reply, err := exampleStubWork(t, "managed").send(parent, p.adapter)
	if reply != nil || !errors.Is(err, decision) || errors.Unwrap(err) != nil || err.Error() != "stand-in: permission refused" || p.connections.Load() != 0 {
		t.Fatal("local refusal exposed a cause or lost its classification")
	}
}

func TestLoadStubLateDial(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	client, peer := net.Pipe()
	defer peer.Close()
	defer client.Close()
	resolver := stubResolve(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(stubIPv4)}, nil
	})
	conn, err := dialLoadStub(parent, "tcp", loadHost+":443", loadHost, resolver, func(context.Context, string, string) (net.Conn, error) {
		cancel()
		return client, nil
	})
	if conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("late dial accepted")
	}
	if err := client.SetDeadline(time.Now()); err == nil {
		t.Fatal("late connection retained")
	}
}
