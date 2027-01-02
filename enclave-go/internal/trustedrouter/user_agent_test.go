package trustedrouter

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// The router tells a gateway's settle and heartbeat from a stray caller's by
// Go's own user agent, in one case: when the balancer itself answered a 5xx
// with statusDetails "internal_error". The deploy gate (quill-router,
// scripts/deploy/assert_no_billing_5xx.sh) and the alert "TR Gateway: billing
// path 5xx" leave that answer out for a caller with another name, so a gateway
// with another name would hide it from both: change the two there first. The
// server speaks HTTP/2, as Google's balancer does to a gateway.
func TestSettleAndHeartbeatNameGoAsTheirUserAgent(t *testing.T) {
	type call struct {
		path  string
		major int
		names []string
	}
	var mu sync.Mutex
	var got []call
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var names []string
		for _, value := range r.Header.Values("User-Agent") {
			name, _, _ := strings.Cut(value, "/")
			names = append(names, value[:min(len(name)+1, len(value))])
		}
		mu.Lock()
		got = append(got, call{r.URL.Path, r.ProtoMajor, names})
		mu.Unlock()
		answer := `{"data":{"settled":true,"cost_microdollars":2}}`
		if r.URL.Path == HeartbeatPath {
			answer = `{"accepted":true,"seq":1}`
		}
		_, _ = io.WriteString(w, answer)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client, _ := stageDTestClient(t, nil)
	client.httpc = server.Client()
	client.baseURLs = []string{server.URL}
	auth := &Authorization{AuthorizationID: "auth_once", Model: "model"}
	auth.pinControlPlaneEndpoint(0)

	if _, err := client.Heartbeat(t.Context(), auth, HeartbeatRequest{Seq: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Settle(t.Context(), auth, Usage{RequestID: "request_once", InputTokens: 3, OutputTokens: 4}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	goOnly := []string{"Go-http-client/"}
	if want := []call{{HeartbeatPath, 2, goOnly}, {settlePath, 2, goOnly}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}
