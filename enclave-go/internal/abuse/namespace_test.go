package abuse

import (
	"context"
	"math/rand"
	"net"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The only characters the canonical text of an IP address can hold.
var canonicalIPText = regexp.MustCompile(`^[0-9a-f.:]+$`)

func directKey(address net.Addr) string {
	return clientIP(WithDirectClientIP(context.Background(), address))
}

func proxiedKey(address net.Addr) string {
	return clientIP(WithProxiedClientIP(context.Background(), address))
}

func TestProxiedNamespaceCannotBeACanonicalAddress(t *testing.T) {
	if canonicalIPText.MatchString(proxiedNamespace) || proxiedNamespace == "" {
		t.Fatalf("namespace %q could be the start of an IP address", proxiedNamespace)
	}
	for _, r := range "0123456789abcdef.:" {
		if strings.HasPrefix(proxiedNamespace, string(r)) {
			t.Fatalf("namespace %q begins like an IP address", proxiedNamespace)
		}
	}
}

func TestProxiedAndDirectKeysForOneAddressDiffer(t *testing.T) {
	for _, address := range []net.Addr{
		testAddr("203.0.113.7:44321"),
		testAddr("203.0.113.7"),
		testAddr("[2001:db8::7]:44321"),
		testAddr("2001:db8::7"),
		&net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1},
		&net.TCPAddr{IP: net.ParseIP("203.0.113.7").To4(), Port: 1},
		&net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 1},
		&net.TCPAddr{IP: net.ParseIP("::ffff:203.0.113.7"), Port: 1},
	} {
		direct, proxied := directKey(address), proxiedKey(address)
		if direct == "" || !canonicalIPText.MatchString(direct) {
			t.Fatalf("direct key for %v = %q, want a canonical address", address, direct)
		}
		if proxied != proxiedNamespace+direct {
			t.Fatalf("proxied key for %v = %q, want %q", address, proxied, proxiedNamespace+direct)
		}
		if proxied == direct {
			t.Fatalf("%v has the same key in both namespaces: %q", address, direct)
		}
	}
}

// One address has one key in each namespace, whatever its spelling: an
// IPv4-mapped IPv6 address is the IPv4 address it carries.
func TestIPv4MappedAddressIsKeyedAsItsIPv4Address(t *testing.T) {
	for _, address := range []net.Addr{
		testAddr("203.0.113.7:1"),
		testAddr("[::ffff:203.0.113.7]:1"),
		testAddr("[::ffff:cb00:7107]:1"),
		testAddr("[0:0:0:0:0:FFFF:CB00:7107]:1"),
		&net.TCPAddr{IP: net.ParseIP("::ffff:203.0.113.7"), Port: 1},
		&net.TCPAddr{IP: net.IPv4(203, 0, 113, 7).To4(), Port: 1},
	} {
		if got := directKey(address); got != "203.0.113.7" {
			t.Errorf("direct key for %v = %q, want 203.0.113.7", address, got)
		}
		if got := proxiedKey(address); got != proxiedNamespace+"203.0.113.7" {
			t.Errorf("proxied key for %v = %q, want %s203.0.113.7", address, got, proxiedNamespace)
		}
	}
	if got := directKey(testAddr("[2001:DB8:0:0::7]:1")); got != "2001:db8::7" {
		t.Errorf("direct key = %q, want the canonical 2001:db8::7", got)
	}
}

// No text a peer could present as its address reaches the proxied namespace
// through WithDirectClientIP, or escapes it through WithProxiedClientIP.
func TestNoAddressSpellingForgesOrEscapesANamespace(t *testing.T) {
	spellings := []string{
		proxiedNamespace + "203.0.113.7",
		proxiedNamespace + "203.0.113.7:443",
		"[" + proxiedNamespace + "203.0.113.7]:443",
		proxiedNamespace + "::1",
		"[" + proxiedNamespace + "::1]:443",
		strings.ToUpper(proxiedNamespace) + "203.0.113.7",
		"203.0.113.7%" + proxiedNamespace,
		"[2001:db8::7%" + proxiedNamespace + "]:443",
		"[2001:db8::7%eth0]:443",
		"203.0.113.7/" + proxiedNamespace,
		"203.0.113.7:443:" + proxiedNamespace,
		" 203.0.113.7",
		"203.0.113.7 ",
		"203.0.113.7\x00",
		"203.000.113.007",
		"0xcb.0.113.7",
		"3405803783",
		"203.0.113",
		"localhost:443",
		"",
		":",
		"[]:443",
		"<nil>",
		"203.0.113.7:443",
		"[::ffff:203.0.113.7]:443",
		"[2001:DB8::7]:443",
	}
	for _, spelling := range spellings {
		direct := directKey(testAddr(spelling))
		if direct != "" && !canonicalIPText.MatchString(direct) {
			t.Errorf("direct key for %q = %q, which is not a canonical address", spelling, direct)
		}
		if strings.HasPrefix(direct, proxiedNamespace) {
			t.Errorf("address text %q put a direct peer in the proxied namespace: %q", spelling, direct)
		}
		proxied := proxiedKey(testAddr(spelling))
		if proxied != "" && (!strings.HasPrefix(proxied, proxiedNamespace) ||
			!canonicalIPText.MatchString(strings.TrimPrefix(proxied, proxiedNamespace))) {
			t.Errorf("proxied key for %q = %q, want the namespace and a canonical address", spelling, proxied)
		}
		if (direct == "") != (proxied == "") {
			t.Errorf("%q is an address in one namespace only: %q, %q", spelling, direct, proxied)
		}
	}
	// A typed nil address and a nil interface are no address at all.
	for _, address := range []net.Addr{nil, (*net.TCPAddr)(nil), &net.TCPAddr{}} {
		if direct, proxied := directKey(address), proxiedKey(address); direct != "" || proxied != "" {
			t.Errorf("%#v produced keys %q and %q, want none", address, direct, proxied)
		}
	}
}

func TestEveryParsedAddressHasACanonicalKey(t *testing.T) {
	random := rand.New(rand.NewSource(20261202)) // #nosec G404 -- fixed test inputs, not a secret.
	seen := make(map[string]string)
	for i := 0; i < 20000; i++ {
		raw := make(net.IP, []int{net.IPv4len, net.IPv6len}[i%2])
		for j := range raw {
			raw[j] = byte(random.Intn(256)) // #nosec G115 -- Intn(256) fits a byte.
		}
		if i%7 == 0 && len(raw) == net.IPv6len {
			// Exercise sparse addresses, whose text is compressed.
			for j := 2; j < 14; j++ {
				raw[j] = 0
			}
		}
		address := &net.TCPAddr{IP: raw, Port: i % 65536}
		direct, proxied := directKey(address), proxiedKey(address)
		if !canonicalIPText.MatchString(direct) || proxied != proxiedNamespace+direct {
			t.Fatalf("%v: keys %q and %q", raw, direct, proxied)
		}
		// Distinct addresses never share a key. An IPv4-mapped address is its
		// IPv4 address by design.
		identity := string(raw.To16())
		if previous, ok := seen[direct]; ok && previous != identity {
			t.Fatalf("two addresses share the key %q", direct)
		}
		seen[direct] = identity
	}
}

// Failed sign-ins counted against an address a load balancer stated never
// refuse that address connecting directly, and the reverse.
func TestFailuresInOneNamespaceNeverRefuseTheOther(t *testing.T) {
	address := testAddr("203.0.113.7:44321")
	namespaces := []struct {
		name string
		with func(context.Context, net.Addr) context.Context
	}{
		{"direct", WithDirectClientIP},
		{"proxied", WithProxiedClientIP},
	}
	for i, burnt := range namespaces {
		other := namespaces[1-i]
		t.Run(burnt.name+" burnt", func(t *testing.T) {
			protector, _ := testProtector(t, 2)
			invalid := &trustedrouter.ControlPlaneError{StatusCode: http.StatusUnauthorized, Type: "invalid_api_key"}
			for attempt := 0; attempt < 5; attempt++ {
				ctx := WithRequestState(burnt.with(t.Context(), address), &RequestState{})
				protector.AfterCredentialCheck(ctx, trustedrouter.LookupHash("wrong-key"), invalid)
			}
			burntCtx := WithRequestState(burnt.with(t.Context(), address), &RequestState{})
			if err := protector.BeforeCredentialCheck(burntCtx, trustedrouter.LookupHash("good-key")); err == nil {
				t.Fatalf("the %s caller was not refused after five failures", burnt.name)
			}
			otherCtx := WithRequestState(other.with(t.Context(), address), &RequestState{})
			if err := protector.BeforeCredentialCheck(otherCtx, trustedrouter.LookupHash("good-key")); err != nil {
				t.Fatalf("failures of the %s caller refused the same address as a %s caller: %v", burnt.name, other.name, err)
			}
			if got := protector.Stats().BucketOccupancy; got != 1 {
				t.Fatalf("limiter holds %d buckets, want only the %s caller's", got, burnt.name)
			}
		})
	}
}
