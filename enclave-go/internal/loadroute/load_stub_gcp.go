//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadroute

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamcert"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
)

var errProviderEgress = llm.ProviderEgressRefusal()

// The caller supplies a complete authenticated inventory of ordinary
// destinations, provider names and aliases, frozen for the lifetime of
// this adapter. Hosts are exact canonical names or entire DNS suffixes
// written as *.example.invalid. An unknown pattern cannot be ignored.
type loadInventory struct {
	hosts, providers []string
}

func (i loadInventory) excludes(host, slug string) bool {
	if len(i.hosts) == 0 || len(i.providers) == 0 {
		return false
	}
	for _, raw := range i.hosts {
		name, suffix := strings.CutPrefix(raw, "*.")
		if !validName([]byte(name)) || name == host || suffix && strings.HasSuffix(host, "."+name) {
			return false
		}
	}
	canonical := strings.NewReplacer("_", "-", " ", "-")
	for _, raw := range i.providers {
		name := canonical.Replace(strings.ToLower(strings.TrimSpace(raw)))
		if !validLabel([]byte(name)) || name == slug {
			return false
		}
	}
	return true
}

// loadStub owns its connection pool. Neither a caller-supplied HTTP request
// nor a raw client is part of the interface. Keep the bearer in a closure.
type loadStub struct {
	read      loadGrantReader
	send      func(context.Context, string, loadGrant, loadrun.Binding, loadrun.Item, string, []byte) (*loadReply, error)
	closeIdle func()
}

// No response.Request, request headers or replay function escape the transport.
type loadReply struct {
	status      int
	contentType string
	body        io.ReadCloser
	cancel      context.CancelFunc
}

// Keep transport internals out of ordinary formatting, including %#v.
func (loadStub) Format(f fmt.State, _ rune)  { _, _ = io.WriteString(f, "stand-in adapter") }
func (loadReply) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "stand-in reply") }

// Errors from the HTTP parser can contain arbitrary peer text. Preserve
// local decisions, cancellation and TLS failure classes without returning
// any remote message, certificate data or wrapped parser error.
var errLoadResponse = errors.New("stand-in: response unavailable")

func loadFailure(err error) error {
	if err == nil || err == io.EOF {
		return err
	}
	for _, safe := range []error{loadrun.ErrDenied, errProviderEgress, context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF} {
		if errors.Is(err, safe) {
			return safe
		}
	}
	var verify *tls.CertificateVerificationError
	if errors.As(err, &verify) {
		return &tls.CertificateVerificationError{Err: errLoadResponse}
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return context.DeadlineExceeded
	}
	return errLoadResponse
}

func (r *loadReply) Read(p []byte) (int, error) {
	n, err := r.body.Read(p)
	return n, loadFailure(err)
}

func (r *loadReply) Close() error {
	defer r.cancel()
	return loadFailure(r.body.Close())
}

// Keep a local policy refusal separate from transport errors, including
// one returned by the final socket write.
type loadRefusal struct{ first atomic.Pointer[error] }

func (r *loadRefusal) watch(scoped context.Context) context.Context {
	return sendcheck.With(scoped, func() error {
		if err := r.first.Load(); err != nil {
			return *err
		}
		if err := sendcheck.Check(scoped); err != nil {
			r.first.CompareAndSwap(nil, &err)
			return err
		}
		return nil
	})
}

// Retain local errors.Is decisions without publishing text or a cause.
type loadPolicyError struct{ matches func(error) bool }

func (loadPolicyError) Error() string          { return "stand-in: permission refused" }
func (e loadPolicyError) Is(target error) bool { return e.matches(target) }

func (r *loadRefusal) failure(err error) error {
	if refused := r.first.Load(); refused != nil {
		return loadPolicyError{matches: func(target error) bool { return errors.Is(*refused, target) }}
	}
	var setup *upstreamcert.SetupError
	if errors.As(err, &setup) && (setup.Phase == "dial" || setup.Phase == "tls") {
		return &upstreamcert.SetupError{Phase: setup.Phase, Err: loadFailure(setup.Err)}
	}
	return loadFailure(err)
}

// post is one attempt, after route, order and lease validation. Even a
// retry must supply the original normalized item and a live dispatch
// context. A local refusal is terminal. Never select another provider.
func (s *loadStub) post(ctx context.Context, provider string, grant loadGrant, binding loadrun.Binding, item loadrun.Item, custom string, normalized []byte) (*loadReply, error) {
	if s == nil || s.send == nil {
		return nil, loadrun.ErrDenied
	}
	return s.send(ctx, provider, grant, binding, item, custom, normalized)
}

// Dormant. Before calling this, a trusted bootstrap must establish origin
// ownership and bind authenticated, private material and the complete
// inventory to this measured release and boot. There is no serving caller.
// The only production verifier input for the pin is the source constant.
func newLoadStub(opening []byte, value string, ordinary loadInventory, read loadGrantReader) (*loadStub, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var adapter *loadStub
	err := verify(opening, sourcePin, loadConsumer(&adapter, value, ordinary, read, net.DefaultResolver, dialer.DialContext, nil))
	if err != nil || adapter == nil {
		return nil, loadrun.ErrDenied
	}
	return adapter, nil
}

type loadDial func(context.Context, string, string) (net.Conn, error)

// The verifier supplies both names and the matched commitment together.
// The opening is never retained.
func loadConsumer(result **loadStub, value string, ordinary loadInventory, read loadGrantReader, resolver llm.IPResolver, dial loadDial, roots *x509.CertPool) func(string, string, string) {
	return func(loadHost, loadProvider, verified string) {
		if read == nil || !llm.LoadDestinationDistinct(loadHost, loadProvider) || !ordinary.excludes(loadHost, loadProvider) {
			return
		}
		loadURL := "https://" + loadHost + "/v1/chat/completions"
		// Match the stub's single printable ASCII value. Never trim or choose
		// a different provider's material.
		if len(value) == 0 || len(value) > 8192 {
			return
		}
		for i := range len(value) {
			if value[i] < '!' || value[i] > '~' {
				return
			}
		}

		sockets := &loadSockets{}
		config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: loadHost, RootCAs: roots, NextProtos: []string{"http/1.1"}}
		base := &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, errProviderEgress
			},
			DialTLSContext:        sockets.tlsDial(loadHost, resolver, dial, config),
			DisableCompression:    true,
			MaxIdleConnsPerHost:   128,
			IdleConnTimeout:       90 * time.Second,
			ResponseHeaderTimeout: 5 * time.Minute,
		}
		// The checked HTTP/1 pool owns a connection exclusively until the
		// reply is consumed. GotConn runs after TLS, attribution and caller
		// hooks, checking the current item even on a previously used socket.
		transport := &upstreamcert.Transport{Registry: &sockets.registry, Base: sendcheck.NewTransport(base)}
		adapter := &loadStub{read: forRoute(read, verified), closeIdle: transport.CloseIdleConnections}
		adapter.send = func(parent context.Context, provider string, grant loadGrant, binding loadrun.Binding, item loadrun.Item, custom string, normalized []byte) (*loadReply, error) {
			if parent == nil || provider != loadProvider || grant.check == nil {
				return nil, loadrun.ErrDenied
			}
			// Keep the Pool connection watch. Do not expose authorization
			// headers to a request trace.
			if trace := httptrace.ContextClientTrace(parent); trace != nil && trace.WroteHeaderField != nil {
				return nil, loadrun.ErrDenied
			}
			wire, err := binding.Wire(item, custom, normalized)
			if err != nil {
				return nil, err
			}
			bounded, cancel := context.WithTimeout(loadContext{parent}, 10*time.Minute)
			ctx := upstreamcert.WithAttemptCarrier(bounded, parent)
			ctx = loadTrace(ctx, parent)
			ctx, redact := upstreamerror.WithCredentialRedaction(ctx)
			ctx = sendcheck.With(ctx, loadSendCheck(parent, bounded, adapter, grant, binding, item))
			var refusal loadRefusal
			ctx, cancel = sockets.bind(refusal.watch(ctx), cancel)
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, loadURL, bytes.NewReader(wire))
			if err != nil {
				cancel()
				return nil, loadrun.ErrDenied
			}
			request.GetBody = nil
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Accept", "text/event-stream")
			request.Header.Set("User-Agent", "")
			request.Header.Set("Authorization", "Bearer "+value)
			upstreamerror.RecordCredential(ctx, request.Header.Get("Authorization"))

			// RoundTrip never follows redirects. Return neither the original
			// request nor a redirect or upgrade to the stream handler.
			response, leaf, err := transport.RoundTripAttributed(request)
			if err != nil {
				safe := refusal.failure(redact(err))
				cancel()
				return nil, safe
			}
			if leaf == "" || response.StatusCode < 200 || response.StatusCode/100 == 3 {
				_ = response.Body.Close()
				cancel()
				return nil, loadrun.ErrDenied
			}
			media := response.Header.Get("Content-Type")
			if media != "application/json" && media != "text/event-stream" {
				media = ""
			}
			return &loadReply{response.StatusCode, media, response.Body, cancel}, nil
		}
		*result = adapter
	}
}

func loadSendCheck(parent, bounded context.Context, adapter *loadStub, grant loadGrant, binding loadrun.Binding, item loadrun.Item) func() error {
	check := binding.ForSend(parent, item)
	return func() error {
		if err := sendcheck.Check(check); err != nil {
			return err
		}
		if err := grant.check(adapter, binding, item); err != nil {
			return err
		}
		// The retained permission can wait. Cancellation can take
		// time to reach the timeout child through loadContext.
		if err := parent.Err(); err != nil {
			return err
		}
		return bounded.Err()
	}
}

// Keep deadlines and cancellation while isolating both HTTP and DNS hooks.
// Retain the Pool watch and the two timing boundaries without supplying
// caller code a connection, authority, header, peer error or TLS state.
type loadContext struct{ context.Context }

func (loadContext) Value(any) any { return nil }

func loadTrace(ctx, parent context.Context) context.Context {
	trace := &httptrace.ClientTrace{GetConn: func(string) { upstreamtrace.MarkAsked(parent) }}
	if caller := httptrace.ContextClientTrace(parent); caller != nil {
		trace.WroteHeaders = caller.WroteHeaders
		if got := caller.GotConn; got != nil {
			trace.GotConn = func(info httptrace.GotConnInfo) { got(httptrace.GotConnInfo{Reused: info.Reused}) }
		}
	}
	return httptrace.WithClientTrace(ctx, trace)
}

// Keep the native *tls.Conn and its registered leaf visible to both
// sendcheck and upstreamcert. Bind the underlying socket to the selected
// item on each GotConn. HTTP/1 gives that item exclusive use of the
// connection. A stop can arrive after GotConn, while the first write
// is queued, or while a large body is being sent.
type loadSocket struct {
	net.Conn
	active atomic.Pointer[context.Context]
	forget func()
}

func (s *loadSocket) Write(p []byte) (int, error) {
	current := s.active.Load()
	if current == nil {
		return 0, loadrun.ErrDenied
	}
	if err := sendcheck.Check(*current); err != nil {
		return 0, err
	}
	return s.Conn.Write(p)
}

func (s *loadSocket) Close() error {
	if s.forget != nil {
		s.forget()
	}
	return s.Conn.Close()
}

type loadSockets struct {
	registry upstreamcert.Registry
	byTLS    sync.Map // map[net.Conn]*loadSocket
}

func (p *loadSockets) tlsDial(loadHost string, resolver llm.IPResolver, dial loadDial, config *tls.Config) loadDial {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		var socket *loadSocket
		connect := p.registry.DialTLSContext(func(ctx context.Context, network, address string) (net.Conn, error) {
			raw, err := dialLoadStub(ctx, network, address, loadHost, resolver, dial)
			if err != nil {
				return nil, err
			}
			socket = &loadSocket{Conn: raw}
			socket.active.Store(&ctx)
			return socket, nil
		}, config, 10*time.Second)
		conn, err := connect(ctx, network, address)
		if err != nil {
			return nil, err
		}
		socket.active.Store(nil)
		socket.forget = func() { p.byTLS.Delete(conn) }
		p.byTLS.Store(conn, socket)
		return conn, nil
	}
}

func (p *loadSockets) bind(ctx context.Context, cancel context.CancelFunc) (context.Context, context.CancelFunc) {
	var selected atomic.Pointer[loadSocket]
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		raw, ok := p.byTLS.Load(info.Conn)
		if !ok {
			cancel()
			_ = info.Conn.Close()
			return
		}
		socket := raw.(*loadSocket)
		socket.active.Store(&ctx)
		selected.Store(socket)
	}}
	return httptrace.WithClientTrace(ctx, trace), func() {
		// A later request may already have acquired the connection.
		if socket := selected.Load(); socket != nil {
			socket.active.CompareAndSwap(&ctx, nil)
		}
		cancel()
	}
}

// dialLoadStub uses the provider address policy without permitting the
// host on any ordinary path. Check every answer before dialing even one.
// TLS still verifies the fixed host. Recheck on every setup attempt.
func dialLoadStub(ctx context.Context, network, address, loadHost string, resolver llm.IPResolver, dial loadDial) (net.Conn, error) {
	if network != "tcp" || address != loadHost+":443" {
		return nil, errProviderEgress
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := sendcheck.Check(ctx); err != nil {
		return nil, err
	}
	ips, err := resolver.LookupNetIP(ctx, "ip", loadHost)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("stand-in: DNS lookup failed")
	}
	for _, ip := range ips {
		if ip.Zone() != "" || !llm.AllowedPublicIP(ip) {
			return nil, errProviderEgress
		}
	}
	perAddress := max(2*time.Second, 10*time.Second/time.Duration(len(ips)))
	for _, ip := range ips {
		if err := sendcheck.Check(ctx); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt, stop := context.WithTimeout(ctx, perAddress)
		conn, dialErr := dial(attempt, network, net.JoinHostPort(ip.Unmap().String(), "443"))
		late := attempt.Err()
		stop()
		if late != nil && dialErr == nil {
			_ = conn.Close()
			return nil, late
		}
		if dialErr == nil {
			if err := sendcheck.Check(ctx); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("stand-in: approved endpoint unavailable")
}
