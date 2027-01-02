package guardcheck

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUnguarded(t *testing.T) {
	folder := t.TempDir()
	const source = `package p
func (t *T) guarded() {
	go func() { defer close(done); defer panicguard.Catch("a", "", nil); work() }()
	go func() { var err error; failed := func(error) {}; mu.Lock(); defer mu.Unlock(); defer panicguard.Catch("a", id, failed); work() }()
	time.AfterFunc(d, func() { defer func() { end(work()) }(); defer panicguard.Catch("a", "", nil) })
}
func (t T) named() { go t.work() }
func late() { go func() { work(); defer panicguard.Catch("a", "", nil) }() }
func declares() { go func() { var x = work(); defer panicguard.Catch("a", "", nil) }() }
func defers() { go func() { defer end(work()); defer panicguard.Catch("a", "", nil) }() }
func argues() { go func() { defer panicguard.Catch("a", id(), nil) }() }
func timer() { time.AfterFunc(d, func() { work() }) }
func other() { go func() { defer recovery.Catch("a", "", nil) }() }
func shared() { group.DoChan("a", func() (any, error) { return work() }) }
func sharesGuarded() { group.DoChan("a", func() (v any, err error) { defer panicguard.Catch("a", "", nil); return work() }) }
var (
	nothing = 1
	held = &http.Transport{DialContext: dial}
)
func dials() { _ = &http.Transport{DialTLSContext: func() { work() }} }
func dialsLater() { transport.DialContext = dial }
func dialsNames() { resolver.Dial = dial }
func dialsOld() { transport.DialTLS = dial }
func dialsOneOfTwo() { transport.DialContext, err = dialer() }
func checks() { config.VerifyConnection = work }
func checksOne() { config.VerifyPeerCertificate = work }
func dialsGuarded() {
	registry := &upstreamcert.Registry{}
	_ = &http.Transport{DialContext: panicguard.Dial(dial), DialTLSContext: registry.DialTLSContext(dial, nil, 0)}
	transport.DialTLSContext = panicguard.Dial(dial)
}
func dialsPlainly() { _ = &http.Transport{DialContext: (&net.Dialer{}).DialContext} }
func dialsOther() { _ = &http.Transport{DialContext: recovery.Dial(dial)} }
func dialsUnknown() { registry := factory(); _ = &http.Transport{DialTLSContext: registry.DialTLSContext(dial, nil, 0)} }
func checksGuarded() {
	registry := new(upstreamcert.Registry)
	config := &tls.Config{VerifyConnection: work}
	_ = &http.Transport{DialTLSContext: registry.DialTLSContext(dial, config, 0)}
}
func checksGuardedLater() {
	registry := &upstreamcert.Registry{}
	config := base.Clone()
	config.VerifyConnection = work
	_ = &http.Transport{DialTLSContext: registry.DialTLSContext(dial, config, 0), TLSClientConfig: config}
}
func checksPlainly() {
	_ = &http.Transport{DialContext: panicguard.Dial(dial), TLSClientConfig: &tls.Config{VerifyConnection: work}}
}
func checksAnother() {
	registry := new(upstreamcert.Registry)
	config, other := &tls.Config{}, &tls.Config{VerifyConnection: work}
	_ = &http.Transport{DialTLSContext: registry.DialTLSContext(dial, config, 0)}
	_ = &http.Transport{DialContext: panicguard.Dial(dial), TLSClientConfig: other}
}
func checksTwice() {
	registry := new(upstreamcert.Registry)
	config := &tls.Config{VerifyConnection: work}
	_ = &http.Transport{DialTLSContext: registry.DialTLSContext(dial, config, 0)}
	_ = &http.Transport{DialContext: panicguard.Dial(dial), TLSClientConfig: config}
}
func handshakes() { conn := tls.Client(raw, config); conn.Handshake() }
func handshakesByDialer() { dialer := &tls.Dialer{Config: config}; dialer.Dial("tcp", "a") }
func dialsReplaced() {
	registry := &upstreamcert.Registry{}
	registry = factory()
	_ = &http.Transport{DialTLSContext: registry.DialTLSContext(dial, nil, 0)}
}
func dialsGiven(registry *factory) { _ = &http.Transport{DialTLSContext: registry.DialTLSContext(dial, nil, 0)} }
func dialsHolder() {
	registry := &holder{upstreamcert.Registry{}}
	_ = &http.Transport{DialTLSContext: registry.DialTLSContext(dial, nil, 0)}
}
`
	for name, text := range map[string]string{"p.go": source, "p_test.go": "package p\nfunc inATest() { go work() }\n"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Unguarded(folder)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"T.named", "late", "declares", "defers", "argues", "timer", "other", "shared", "held", "dials", "dialsLater", "dialsNames", "dialsOld", "dialsOneOfTwo", "checks", "checksOne", "dialsPlainly", "dialsOther", "dialsUnknown", "dialsHolder", "dialsReplaced", "dialsGiven", "handshakes", "handshakesByDialer", "checksPlainly", "checksAnother", "checksTwice"} {
		if len(got[name]) != 1 {
			t.Errorf("%s: %v", name, got[name])
		}
		delete(got, name)
	}
	if len(got) != 0 {
		t.Errorf("also %v", got)
	}
}
