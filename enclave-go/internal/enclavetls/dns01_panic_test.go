package enclavetls

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

// panicsOnce is a cache without the name's certificate, whose first read panics.
type panicsOnce struct {
	autocert.Cache
	reads int
}

func (c *panicsOnce) Get(context.Context, string) ([]byte, error) {
	if c.reads++; c.reads == 1 {
		panic("a defect")
	}
	return nil, autocert.ErrCacheMiss
}

// A certificate that is not renewed ends the service for everyone weeks later: one panic
// must not end the renewals.
func TestTheRenewerOutlivesAPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registered := 0
		previous := registerCA
		registerCA = func(context.Context, DNS01Config, DNS01CA) error {
			if registered++; registered == 1 {
				panic("a defect")
			}
			return nil
		}
		defer func() { registerCA = previous }()
		cache := &panicsOnce{}
		ctx, stop := context.WithCancel(t.Context())
		StartDNS01Renewer(ctx, DNS01Config{
			DNSName: "api.trustedrouter.com", Cache: cache, DirectoryURL: unroutableACME, CheckEvery: time.Hour,
			FallbackCAs: []DNS01CA{{DirectoryURL: unroutableACME}},
		})
		time.Sleep(2*time.Hour + time.Minute)
		stop()
		synctest.Wait()
		// At once and after each hour; an account is registered once.
		if cache.reads != 3 || registered != 2 {
			t.Errorf("%d checks and %d registrations, want 3 and 2", cache.reads, registered)
		}
	})
}
