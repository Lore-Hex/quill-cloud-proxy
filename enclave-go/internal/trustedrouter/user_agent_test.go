package trustedrouter

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// The router tells a gateway's settle and heartbeat from a stray caller's by
// Go's own user agent, when the balancer answered with an error of its own
// (quill-router, scripts/deploy/assert_no_billing_5xx.sh and the alert "TR
// Gateway: billing path 5xx"). Another name here would hide such an error from
// both: change the two there first.
func TestSettleAndHeartbeatNameGoAsTheirUserAgent(t *testing.T) {
	type call struct{ path, product string }
	calls := make(chan call, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		product, _, _ := strings.Cut(r.UserAgent(), "/")
		calls <- call{r.URL.Path, product}
		answer := `{"data":{"settled":true,"cost_microdollars":2}}`
		if r.URL.Path == HeartbeatPath {
			answer = `{"accepted":true,"seq":1}`
		}
		_, _ = io.WriteString(w, answer)
	}))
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
	close(calls)
	var got []call
	for c := range calls {
		got = append(got, c)
	}
	if want := []call{{HeartbeatPath, "Go-http-client"}, {settlePath, "Go-http-client"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}
