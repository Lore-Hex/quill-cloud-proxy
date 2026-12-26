//go:build pq_required

package enclavetls

import (
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
)

// Named TestPQ so CI's pq_required job runs it.
func TestPQRequiredRefusesTLS12(t *testing.T) {
	for _, protocol := range []string{"http/1.1", pqtransport.Protocol} {
		g := newTLS12Gateway(t)
		client := tls12Client()
		client.NextProtos = []string{protocol}
		if got := g.dial(t, client); got.clientErr == nil || got.serverErr == nil {
			t.Errorf("%s: accepted TLS 1.2", protocol)
		}
		if n := g.cache.gets.Load(); n != 0 {
			t.Errorf("%s: %d certificate lookups for a refused client", protocol, n)
		}
	}
}
